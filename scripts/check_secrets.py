"""Repository guardrail scanner for literal tokens, private keys, and high-entropy Base32 secrets."""

from __future__ import annotations

import math
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True

_ALLOW_PATTERNS_FILES = {"secure_locker/crash_guard.py", "scripts/check_secrets.py"}
_PAT_B32_SECRET = re.compile(r"(?i)(?:secret\s*=|build_otpauth_uri\(\s*[\"'])([A-Z2-7]{16,64})")
_PAT_TOKENS = re.compile(
    r"(?:\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{10,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{12,}\b"
    r"|\bAIza[0-9A-Za-z\-_]{20,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)"
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    length = len(s)
    return -sum((s.count(ch) / length) * math.log2(s.count(ch) / length) for ch in set(s))


def scan_repo() -> list[str]:
    files = subprocess.check_output(["git", "ls-files"], text=True).splitlines()
    findings: list[str] = []
    for rel in files:
        norm = rel.replace("\\", "/")
        if norm in _ALLOW_PATTERNS_FILES:
            continue
        p = Path(rel)
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for match in _PAT_B32_SECRET.finditer(line):
                val = match.group(1)
                if _shannon_entropy(val) >= 3.0:
                    findings.append(f"{norm}:{lineno}: high-entropy Base32 secret literal detected")
            if _PAT_TOKENS.search(line):
                findings.append(f"{norm}:{lineno}: credential or private-key literal detected")
    return findings


def main() -> int:
    findings = scan_repo()
    if findings:
        for item in findings:
            print(f"[SECRET-SCAN-FAIL] {item}", file=sys.stderr)
        return 1
    print("Secret scan passed (0 exposed tokens or high-entropy Base32 literals).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
