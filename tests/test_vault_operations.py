"""End-to-end tests for file/folder locking, .lockerignore, Tar-Slip defense, and recovery."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import unittest

sys.dont_write_bytecode = True

from secure_locker.constants import CONTAINER_MAGIC, FORMAT_ID, GZIP_COMPRESS_LEVEL, SALT_LEN
from secure_locker.crypto_core import (
    build_chunk_aad,
    current_totp_code,
    derive_dek,
    derive_pass_key,
    encrypt_chunk,
)
from secure_locker.dpapi import VaultStateStore, utc_now_iso
from secure_locker.exceptions import DpapiError, PathSafetyError, RecoveryError
from secure_locker.vault import VaultEngine


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class VaultOperationsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.engine = VaultEngine(state_root=self.state_dir)
        self.passphrase = "vault-operations-passphrase-2026!"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        self._tmp.cleanup()

    def _pair(self, target: Path, base_ts: float = 1_700_001_000.0):
        pending = self.engine.begin_pairing(
            passphrase=self.passphrase, target_path=target, label=target.name
        )
        otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
        res = self.engine.complete_pairing(pending, otp, now=base_ts)
        return pending, res

    def test_folder_roundtrip_git_readonly_and_lockerignore(self) -> None:
        repo = self.root / "my_repo"
        (repo / "src").mkdir(parents=True)
        (repo / "build").mkdir()
        (repo / ".git" / "objects" / "pack").mkdir(parents=True)

        (repo / ".lockerignore").write_text("build/\n*.log\n!keep.log\n", encoding="utf-8")
        (repo / ".env").write_text("API_KEY=secret123\n", encoding="utf-8")
        (repo / ".htaccess").write_text("Deny from all\n", encoding="utf-8")
        (repo / "src" / "main.py").write_text("print('hello vault')\n", encoding="utf-8")
        (repo / "keep.log").write_text("important audit log\n", encoding="utf-8")
        (repo / "debug.log").write_text("ephemeral debug\n", encoding="utf-8")
        (repo / "build" / "artifact.bin").write_bytes(b"\x01\x02\x03")

        pack_idx = repo / ".git" / "objects" / "pack" / "pack-abc.idx"
        pack_idx.write_bytes(b"GITIDX\x00\x01\x02\x03")
        os.chmod(pack_idx, stat.S_IREAD)  # Windows read-only attribute

        expected_hashes = {
            ".lockerignore": _sha256_file(repo / ".lockerignore"),
            ".env": _sha256_file(repo / ".env"),
            ".htaccess": _sha256_file(repo / ".htaccess"),
            "src/main.py": _sha256_file(repo / "src" / "main.py"),
            "keep.log": _sha256_file(repo / "keep.log"),
            ".git/objects/pack/pack-abc.idx": _sha256_file(pack_idx),
        }

        base_ts = 1_700_001_000.0
        pending, _ = self._pair(repo, base_ts=base_ts)
        lock_res = self.engine.lock(
            repo, passphrase=self.passphrase, create_folder_artifacts=True, now=base_ts
        )

        container = Path(lock_res["container_path"])
        self.assertTrue(container.is_file())
        self.assertTrue((repo / "LOCKED_README.txt").is_file())
        self.assertTrue((repo / "Open SecureLocker.lnk").is_file())

        # Protected files (including read-only .git pack idx) were removed
        for rel in expected_hashes:
            self.assertFalse((repo / rel).exists(), f"{rel} should have been sealed and removed")

        # Ignored files remained untouched
        self.assertTrue((repo / "debug.log").is_file())
        self.assertTrue((repo / "build" / "artifact.bin").is_file())

        # Unlock and verify byte-for-byte SHA-256 parity
        t1 = base_ts + 30
        otp1 = current_totp_code(pending.totp_secret_b32, timestamp=t1)
        self.engine.unlock(container, passphrase=self.passphrase, otp_code=otp1, now=t1)

        self.assertFalse(container.exists())
        self.assertFalse((repo / "LOCKED_README.txt").exists())
        self.assertFalse((repo / "Open SecureLocker.lnk").exists())
        for rel, expected_sha in expected_hashes.items():
            restored = repo / rel
            self.assertTrue(restored.is_file(), f"Missing restored file: {rel}")
            self.assertEqual(_sha256_file(restored), expected_sha)

        # Ensure read-only .idx can be cleaned up in tearDown
        os.chmod(repo / ".git" / "objects" / "pack" / "pack-abc.idx", stat.S_IWRITE)

    def test_single_file_and_multichunk_parity(self) -> None:
        # 4.5 MiB random payload exercises 2 chunks (4 MiB + 0.5 MiB) with AAD is_last chaining
        big_file = self.root / "confidential_dump.bin"
        payload = os.urandom(4 * 1024 * 1024 + 512 * 1024)
        big_file.write_bytes(payload)
        expected_sha = hashlib.sha256(payload).hexdigest()

        base_ts = 1_700_002_000.0
        pending, _ = self._pair(big_file, base_ts=base_ts)
        lock_res = self.engine.lock(big_file, passphrase=self.passphrase, now=base_ts)
        self.assertEqual(lock_res["target_mode"], "file")
        self.assertEqual(lock_res["entry_count"], 1)
        self.assertGreaterEqual(lock_res["chunk_count"], 2)
        self.assertFalse(big_file.exists())

        container = Path(lock_res["container_path"])
        self.assertEqual(container.name, "confidential_dump.bin.vlslock")

        t1 = base_ts + 30
        otp1 = current_totp_code(pending.totp_secret_b32, timestamp=t1)
        unlock_res = self.engine.unlock(
            container, passphrase=self.passphrase, otp_code=otp1, now=t1
        )
        self.assertEqual(Path(unlock_res["restored_path"]).resolve(), big_file.resolve())
        self.assertEqual(_sha256_file(big_file), expected_sha)

    def test_synthetic_tarslip_and_symlink_blocked(self) -> None:
        base_ts = 1_700_003_000.0
        target_dir = self.root / "normal_folder"
        target_dir.mkdir()
        (target_dir / "ok.txt").write_text("ok", encoding="utf-8")
        pending, res = self._pair(target_dir, base_ts=base_ts)
        vid = res["vault_id"]
        state = self.engine.store.load_secret_state(vid)
        pepper = base64.b64decode(state.vault_pepper_b64)

        for evil_case in ("traversal", "symlink"):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=GZIP_COMPRESS_LEVEL) as tf:
                if evil_case == "traversal":
                    ti = tarfile.TarInfo(name="../../escaped_evil.txt")
                    data = b"pwned"
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
                else:
                    ti = tarfile.TarInfo(name="evil_link")
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = "../outside"
                    tf.addfile(ti)
            tar_bytes = buf.getvalue()
            manifest_sha = hashlib.sha256(tar_bytes).hexdigest()
            salt = os.urandom(SALT_LEN)
            pass_key = derive_pass_key(self.passphrase.encode("utf-8"), salt)
            dek = derive_dek(pass_key, pepper, salt, vid)
            header = {
                "format": FORMAT_ID,
                "vault_id": vid,
                "created_utc": utc_now_iso(),
                "target_mode": "folder",
                "kdf": {
                    "alg": "Scrypt",
                    "n": 131072,
                    "r": 8,
                    "p": 1,
                    "salt_b64": base64.b64encode(salt).decode("ascii"),
                },
                "cipher": "AES-256-GCM",
                "chunk_size": 4 * 1024 * 1024,
                "chunk_count": 1,
                "entry_count": 1,
                "manifest_sha256": manifest_sha,
                "recovery_wrap": state.recovery_wrap,
            }
            header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
            header_sha = hashlib.sha256(header_bytes).digest()
            aad = build_chunk_aad(header_sha, 0, True)
            nonce, ct = encrypt_chunk(dek, tar_bytes, aad)

            evil_container = self.root / f"evil_{evil_case}.vlslock"
            with open(evil_container, "wb") as fh:
                fh.write(CONTAINER_MAGIC)
                fh.write(struct.pack(">I", len(header_bytes)))
                fh.write(header_bytes)
                fh.write(nonce)
                fh.write(struct.pack(">I", len(ct)))
                fh.write(ct)

            base_ts += 30
            otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
            dest = self.root / f"extract_{evil_case}"
            with self.assertRaises(PathSafetyError):
                self.engine.unlock(
                    evil_container,
                    passphrase=self.passphrase,
                    otp_code=otp,
                    dest_dir=dest,
                    now=base_ts,
                )
            self.assertFalse((self.root / "escaped_evil.txt").exists())

        from secure_locker.archive import validate_tar_member_name

        with self.assertRaises(PathSafetyError):
            validate_tar_member_name("subdir/doc.txt:evil_ads.exe", self.root / "dest")

    def test_os_profile_wipe_recovery(self) -> None:
        folder = self.root / "critical_vault"
        folder.mkdir()
        secret = folder / "keys.json"
        secret.write_text('{"token": "abc-123-xyz"}', encoding="utf-8")
        expected_sha = _sha256_file(secret)

        base_ts = 1_700_004_000.0
        _, pair_res = self._pair(folder, base_ts=base_ts)
        recovery_key = pair_res["recovery_key"]

        lock_res = self.engine.lock(
            folder, passphrase=self.passphrase, create_folder_artifacts=False, now=base_ts
        )
        container = Path(lock_res["container_path"])

        # Simulate complete Windows OS profile / DPAPI wipe
        VaultStateStore(self.state_dir).unprotect_all_backups()
        shutil.rmtree(self.state_dir)
        fresh_engine = VaultEngine(state_root=self.state_dir)

        with self.assertRaises(DpapiError):
            fresh_engine.unlock(
                container, passphrase=self.passphrase, otp_code="123456", now=base_ts + 30
            )

        with self.assertRaises(RecoveryError):
            fresh_engine.begin_recovery(
                container, recovery_key="SLK-REC-AAAA-BBBB-CCCC", passphrase=self.passphrase
            )

        rec_pending = fresh_engine.begin_recovery(
            container, recovery_key=recovery_key, passphrase=self.passphrase
        )
        rec_ts = base_ts + 60
        new_otp = current_totp_code(rec_pending.totp_secret_b32, timestamp=rec_ts)
        fresh_engine.complete_recovery(rec_pending, new_otp, now=rec_ts)

        unlock_ts = rec_ts + 30
        unlock_otp = current_totp_code(rec_pending.totp_secret_b32, timestamp=unlock_ts)
        fresh_engine.unlock(
            container, passphrase=self.passphrase, otp_code=unlock_otp, now=unlock_ts
        )
        self.assertTrue(secret.is_file())
        self.assertEqual(_sha256_file(secret), expected_sha)


if __name__ == "__main__":
    unittest.main()
