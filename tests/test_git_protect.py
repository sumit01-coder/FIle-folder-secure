"""Tests for Encrypted Repo Mode (git-protect), leak-guard hooks, and simulated clone attacks."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True

from secure_locker.crypto_core import current_totp_code
from secure_locker.dpapi import VaultStateStore
from secure_locker.git_protect import (
    audit_git_repo,
    install_git_guard_hooks,
    seal_repo_for_git_push,
    unlock_repo_from_git,
)
from secure_locker.vault import VaultEngine


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


class GitProtectTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.engine = VaultEngine(state_root=self.state_dir)
        self.passphrase = "git-protect-passphrase-strong-2026!"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        self._tmp.cleanup()

    def _init_git_repo(self, repo: Path) -> None:
        repo.mkdir(parents=True, exist_ok=True)
        res = _git(repo, "init")
        self.assertEqual(res.returncode, 0, res.stderr)
        _git(repo, "config", "user.email", "owner@example.com")
        _git(repo, "config", "user.name", "Owner")

    def test_encrypted_repo_clone_exposes_zero_plaintext_and_hooks_block_leaks(self) -> None:
        if not shutil.which("git"):
            self.skipTest("git executable not installed")

        repo = self.root / "public_repo"
        self._init_git_repo(repo)
        src_dir = repo / "src"
        src_dir.mkdir()
        app_py = src_dir / "secret_algorithm.py"
        app_py.write_text("SECRET_FORMULA = '42-alpha-beta'\n", encoding="utf-8")
        env_file = repo / ".env"
        env_file.write_text("DB_PASSWORD=super_private_value\n", encoding="utf-8")
        exp_app_sha = _sha256(app_py)
        exp_env_sha = _sha256(env_file)

        ts = time.time() - 60.0
        pending = self.engine.begin_pairing(
            passphrase=self.passphrase, target_path=repo, label="PublicRepo"
        )
        self.engine.complete_pairing(
            pending, current_totp_code(pending.totp_secret_b32, timestamp=ts), now=ts
        )

        # Install guardrails and seal working tree into vault.vlslock (preserving .git/)
        lock_res = seal_repo_for_git_push(
            self.engine, repo, passphrase=self.passphrase, now=ts + 10.0
        )
        self.assertTrue((repo / ".git").is_dir())
        self.assertTrue((repo / "vault.vlslock").is_file())
        self.assertFalse(app_py.exists())
        self.assertFalse(env_file.exists())
        self.assertTrue(lock_res["git_audit"]["gitignore_ok"])
        self.assertTrue(lock_res["git_audit"]["pre_commit_installed"])
        self.assertTrue(lock_res["git_audit"]["pre_push_installed"])

        # Commit ONLY encrypted artifacts
        self.assertEqual(
            _git(repo, "add", ".gitignore", "LOCKED_README.txt", "vault.vlslock").returncode, 0
        )
        cm = _git(repo, "commit", "-m", "chore: push encrypted vault")
        self.assertEqual(cm.returncode, 0, cm.stdout + cm.stderr)

        audit_clean = audit_git_repo(repo)
        self.assertTrue(audit_clean["safe_for_public_push"])
        self.assertEqual(audit_clean["tracked_plaintext"], [])
        self.assertEqual(audit_clean["historical_plaintext"], [])

        # Simulate unauthorized attacker running `git clone`
        clone_dir = self.root / "attacker_clone"
        cl = _git(self.root, "clone", str(repo), str(clone_dir))
        self.assertEqual(cl.returncode, 0, cl.stderr)
        cloned_files = sorted(
            p.relative_to(clone_dir).as_posix()
            for p in clone_dir.rglob("*")
            if p.is_file() and ".git/" not in p.relative_to(clone_dir).as_posix()
        )
        self.assertEqual(cloned_files, [".gitignore", "LOCKED_README.txt", "vault.vlslock"])
        raw_vault = (clone_dir / "vault.vlslock").read_bytes()
        self.assertNotIn(b"secret_algorithm.py", raw_vault)
        self.assertNotIn(b"SECRET_FORMULA", raw_vault)
        self.assertNotIn(b"super_private_value", raw_vault)

        # Unlock back into owner repo (preserving .git/ & vault.vlslock)
        unlock_otp = current_totp_code(pending.totp_secret_b32, timestamp=ts + 60.0)
        un_res = unlock_repo_from_git(
            self.engine, repo, passphrase=self.passphrase, otp_code=unlock_otp, now=ts + 60.0
        )
        self.assertTrue((repo / ".git").is_dir())
        self.assertTrue(app_py.is_file())
        self.assertTrue(env_file.is_file())
        self.assertEqual(_sha256(app_py), exp_app_sha)
        self.assertEqual(_sha256(env_file), exp_env_sha)
        self.assertTrue(un_res["git_audit"]["pre_commit_installed"])

        # Attempting to force-stage & commit a plaintext file MUST be blocked by pre-commit hook!
        _git(repo, "add", "-f", "src/secret_algorithm.py")
        blocked_cm = _git(repo, "commit", "-m", "oops leaked plaintext")
        self.assertNotEqual(blocked_cm.returncode, 0)
        self.assertIn("BLOCKED commit", blocked_cm.stderr + blocked_cm.stdout)

    def test_audit_detects_prior_plaintext_history_leak(self) -> None:
        if not shutil.which("git"):
            self.skipTest("git executable not installed")

        repo = self.root / "legacy_repo"
        self._init_git_repo(repo)
        (repo / "leaked_keys.txt").write_text("old plaintext commit", encoding="utf-8")
        _git(repo, "add", "leaked_keys.txt")
        _git(repo, "commit", "-m", "legacy plaintext commit")

        audit = install_git_guard_hooks(repo, overwrite_gitignore=True)
        self.assertFalse(audit["safe_for_public_push"])
        self.assertIn("leaked_keys.txt", audit["tracked_plaintext"])
        self.assertIn("leaked_keys.txt", audit["historical_plaintext"])


if __name__ == "__main__":
    unittest.main()
