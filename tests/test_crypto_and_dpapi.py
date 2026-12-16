"""Adversarial tests for Windows DPAPI, TOTP anti-replay, lockout, and container tamper checks."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

from secure_locker.archive import read_container_header
from secure_locker.crypto_core import current_totp_code, verify_totp_code
from secure_locker.dpapi import VaultStateStore, dpapi_protect, dpapi_unprotect
from secure_locker.exceptions import AuthenticationError, DpapiError, LockoutError, TamperError
from secure_locker.vault import VaultEngine


class CryptoAndDpapiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.engine = VaultEngine(state_root=self.state_dir)
        self.passphrase = "correct-horse-battery-staple-99"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        self._tmp.cleanup()

    def _pair_default(self, target: Path, base_ts: float = 1_700_000_010.0):
        pending = self.engine.begin_pairing(passphrase=self.passphrase, target_path=target, label="Test")
        otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
        res = self.engine.complete_pairing(pending, otp, now=base_ts)
        return pending, res

    def test_dpapi_roundtrip_and_tamper_rejection(self) -> None:
        secret = b"sensitive-dpapi-payload-256bit"
        sealed = dpapi_protect(secret, description="unit-test")
        self.assertNotIn(secret, sealed)
        unsealed = dpapi_unprotect(sealed)
        self.assertEqual(bytes(unsealed), secret)

        tampered = bytearray(sealed)
        tampered[len(tampered) // 2] ^= 0xFF
        with self.assertRaises(DpapiError):
            dpapi_unprotect(bytes(tampered))

    def test_totp_skew_and_strict_anti_replay(self) -> None:
        base_ts = 1_700_000_010.0  # step = 56666667
        target = self.root / "secret.txt"
        target.write_text("hello", encoding="utf-8")
        pending, _ = self._pair_default(target, base_ts=base_ts)

        # Previous step (-1 skew) is rejected because pairing already matched current step
        prev_otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts - 30)
        ok, _ = verify_totp_code(
            pending.totp_secret_b32,
            prev_otp,
            last_matched_step=int(base_ts // 30),
            now=base_ts,
        )
        self.assertFalse(ok)

        # Same step replay must be rejected
        same_otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts)
        ok_same, _ = verify_totp_code(
            pending.totp_secret_b32,
            same_otp,
            last_matched_step=int(base_ts // 30),
            now=base_ts,
        )
        self.assertFalse(ok_same)

        # Next step (+30s) succeeds, and +1 skew works when last_matched_step is older
        next_ts = base_ts + 30
        next_otp = current_totp_code(pending.totp_secret_b32, timestamp=next_ts)
        ok_next, matched = verify_totp_code(
            pending.totp_secret_b32,
            next_otp,
            last_matched_step=int(base_ts // 30),
            now=next_ts,
        )
        self.assertTrue(ok_next)
        self.assertEqual(matched, int(next_ts // 30))

    def test_zero_plaintext_and_ciphertext_bitflip_and_trailing_byte(self) -> None:
        folder = self.root / "confidential_project"
        folder.mkdir()
        secret_file = folder / "top_secret_payroll_2026.csv"
        secret_file.write_text("alice,999999\nbob,888888\n", encoding="utf-8")
        env_file = folder / ".env"
        env_file.write_text("DB_PASS=super_secret_token_xyz\n", encoding="utf-8")

        base_ts = 1_700_000_010.0
        pending, _ = self._pair_default(folder, base_ts=base_ts)
        lock_res = self.engine.lock(
            folder, passphrase=self.passphrase, create_folder_artifacts=False, now=base_ts
        )
        container = Path(lock_res["container_path"])
        self.assertTrue(container.is_file())
        self.assertFalse(secret_file.exists())
        self.assertFalse(env_file.exists())

        raw_container = container.read_bytes()
        self.assertNotIn(b"top_secret_payroll_2026.csv", raw_container)
        self.assertNotIn(b"super_secret_token_xyz", raw_container)
        self.assertNotIn(b"alice,999999", raw_container)

        # Verify succeeds at next TOTP step
        t1 = base_ts + 30
        otp1 = current_totp_code(pending.totp_secret_b32, timestamp=t1)
        self.engine.verify(container, passphrase=self.passphrase, otp_code=otp1, now=t1)

        # Append 1 trailing byte -> TamperError
        t2 = base_ts + 60
        otp2 = current_totp_code(pending.totp_secret_b32, timestamp=t2)
        tampered_eof = self.root / "tampered_eof.vlslock"
        tampered_eof.write_bytes(raw_container + b"\x00")
        with self.assertRaises(TamperError):
            self.engine.verify(tampered_eof, passphrase=self.passphrase, otp_code=otp2, now=t2)

        # Flip 1 bit in encrypted chunk payload -> TamperError (InvalidTag)
        t3 = base_ts + 90
        otp3 = current_totp_code(pending.totp_secret_b32, timestamp=t3)
        tampered_bit = bytearray(raw_container)
        tampered_bit[-10] ^= 0x01
        tampered_bit_path = self.root / "tampered_bit.vlslock"
        tampered_bit_path.write_bytes(bytes(tampered_bit))
        with self.assertRaises(TamperError):
            self.engine.verify(tampered_bit_path, passphrase=self.passphrase, otp_code=otp3, now=t3)

        # Original container still unlocks cleanly
        t4 = base_ts + 120
        otp4 = current_totp_code(pending.totp_secret_b32, timestamp=t4)
        self.engine.unlock(container, passphrase=self.passphrase, otp_code=otp4, now=t4)
        self.assertTrue(secret_file.is_file())
        self.assertTrue(env_file.is_file())

    def test_five_attempt_exponential_lockout(self) -> None:
        doc = self.root / "notes.txt"
        doc.write_text("private notes", encoding="utf-8")
        base_ts = 1_700_000_010.0
        pending, _ = self._pair_default(doc, base_ts=base_ts)
        lock_res = self.engine.lock(doc, passphrase=self.passphrase, now=base_ts)
        container = Path(lock_res["container_path"])

        # 4 failed attempts do not trigger lockout yet
        for i in range(4):
            with self.assertRaises(AuthenticationError):
                self.engine.unlock(
                    container, passphrase=self.passphrase, otp_code="000000", now=base_ts + 30 + i
                )

        # 5th failed attempt records 60s lockout
        with self.assertRaises(AuthenticationError):
            self.engine.unlock(
                container, passphrase=self.passphrase, otp_code="000000", now=base_ts + 35
            )

        # 6th attempt even with valid OTP within 60s is blocked by LockoutError
        valid_otp = current_totp_code(pending.totp_secret_b32, timestamp=base_ts + 60)
        with self.assertRaises(LockoutError) as ctx:
            self.engine.unlock(
                container, passphrase=self.passphrase, otp_code=valid_otp, now=base_ts + 60
            )
        self.assertGreater(ctx.exception.remaining_seconds, 0)

        # After 60s cooldown expires, valid OTP unlocks
        unlock_ts = base_ts + 120
        valid_otp_after = current_totp_code(pending.totp_secret_b32, timestamp=unlock_ts)
        self.engine.unlock(
            container, passphrase=self.passphrase, otp_code=valid_otp_after, now=unlock_ts
        )
        self.assertTrue(doc.is_file())


if __name__ == "__main__":
    unittest.main()
