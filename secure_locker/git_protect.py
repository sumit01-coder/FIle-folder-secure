"""Zero-Plaintext GitHub Repo Protection Mode using SecureLocker VLSVLT01 containers."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
from typing import Any

from .constants import CONTAINER_EXT, LOCKED_README_NAME, LOCKER_IGNORE_NAME
from .exceptions import ValidationError
from .vault import VaultEngine

GIT_PRESERVED_ROOT_NAMES = frozenset(
    {
        ".git",
        ".gitignore",
        ".gitattributes",
        LOCKER_IGNORE_NAME,
    }
)
ALLOWED_GIT_ROOT_FILES = frozenset(
    {
        ".gitignore",
        ".gitattributes",
        LOCKER_IGNORE_NAME,
        LOCKED_README_NAME,
    }
)

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_HOOK_MARKER = "SecureLocker Encrypted Repo Guard"

_ALLOWLIST_GITIGNORE = f"""# Managed by SecureLocker Encrypted Repo Mode
# Default-deny: NEVER commit plaintext project files to a public repository.
*
!.gitignore
!.gitattributes
!{LOCKER_IGNORE_NAME}
!{LOCKED_README_NAME}
!*{CONTAINER_EXT}
"""

_PRE_COMMIT_HOOK = """#!/bin/sh
# SecureLocker Encrypted Repo Guard (pre-commit)
set -e
bad=""
files=$(git diff --cached --name-only --diff-filter=ACMR)
if [ -z "$files" ]; then
  exit 0
fi
old_ifs="$IFS"
IFS='
'
for f in $files; do
  case "$f" in
    .gitignore|.gitattributes|.lockerignore|LOCKED_README.txt|*.vlslock)
      ;;
    *)
      bad="${bad}  - ${f}
"
      ;;
  esac
done
IFS="$old_ifs"
if [ -n "$bad" ]; then
  echo "[SecureLocker] BLOCKED commit — plaintext or non-allowlisted file(s) staged:" >&2
  printf "%s" "$bad" >&2
  echo "Lock the repository first with: python -B -m secure_locker.cli git-protect lock ." >&2
  exit 1
fi
exit 0
"""

_PRE_PUSH_HOOK = """#!/bin/sh
# SecureLocker Encrypted Repo Guard (pre-push)
set -e
bad=""
files=$(git ls-files)
old_ifs="$IFS"
IFS='
'
for f in $files; do
  case "$f" in
    .gitignore|.gitattributes|.lockerignore|LOCKED_README.txt|*.vlslock)
      ;;
    *)
      bad="${bad}  - ${f}
"
      ;;
  esac
done
IFS="$old_ifs"
if [ -n "$bad" ]; then
  echo "[SecureLocker] BLOCKED push — tracked plaintext file(s) found in Git:" >&2
  printf "%s" "$bad" >&2
  echo "Remove plaintext from Git tracking and lock with SecureLocker before pushing." >&2
  exit 1
fi
exit 0
"""


def _is_allowed_repo_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip()
    if not norm:
        return True
    if "/" not in norm and norm in ALLOWED_GIT_ROOT_FILES:
        return True
    if norm.lower().endswith(CONTAINER_EXT.lower()) and "/" not in norm:
        return True
    return False


def _run_git(repo_dir: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=False,
        creationflags=_CREATE_NO_WINDOW,
    )


def generate_repo_gitignore() -> str:
    """Return default-deny .gitignore template allowing only encrypted vault artifacts."""
    return _ALLOWLIST_GITIGNORE


def _require_git_repo(repo_path: str | os.PathLike[str]) -> Path:
    repo = Path(repo_path).resolve()
    if not repo.is_dir():
        raise ValidationError(f"Repository directory not found: {repo}")
    if not (repo / ".git").exists():
        raise ValidationError(
            f"Not a Git repository (missing .git folder): {repo}. Run 'git init' first."
        )
    return repo


def audit_git_repo(repo_path: str | os.PathLike[str]) -> dict[str, Any]:
    """Inspect a Git repository for guardrail status, tracked plaintext, and history leaks."""
    repo = _require_git_repo(repo_path)
    gitignore_path = repo / ".gitignore"
    gitignore_ok = False
    if gitignore_path.is_file():
        txt = gitignore_path.read_text(encoding="utf-8", errors="replace")
        has_deny_all = any(line.strip() == "*" for line in txt.splitlines())
        has_allow_vault = any(
            line.strip().lower() == f"!*{CONTAINER_EXT.lower()}" for line in txt.splitlines()
        )
        gitignore_ok = has_deny_all and has_allow_vault

    hooks_dir = repo / ".git" / "hooks"
    pre_commit = hooks_dir / "pre-commit"
    pre_push = hooks_dir / "pre-push"
    pre_commit_ok = pre_commit.is_file() and _HOOK_MARKER in pre_commit.read_text(
        encoding="utf-8", errors="replace"
    )
    pre_push_ok = pre_push.is_file() and _HOOK_MARKER in pre_push.read_text(
        encoding="utf-8", errors="replace"
    )

    tracked_res = _run_git(repo, ["ls-files"])
    tracked_files = [
        ln.strip() for ln in (tracked_res.stdout or "").splitlines() if ln.strip()
    ]
    tracked_plaintext = [f for f in tracked_files if not _is_allowed_repo_path(f)]

    hist_res = _run_git(repo, ["log", "--all", "--name-only", "--pretty=format:"])
    hist_seen: set[str] = set()
    historical_plaintext: list[str] = []
    if hist_res.returncode == 0:
        for ln in (hist_res.stdout or "").splitlines():
            item = ln.strip()
            if item and item not in hist_seen and not _is_allowed_repo_path(item):
                hist_seen.add(item)
                historical_plaintext.append(item)

    container_path = repo / f"vault{CONTAINER_EXT}"
    return {
        "repo_path": str(repo),
        "gitignore_ok": gitignore_ok,
        "pre_commit_installed": pre_commit_ok,
        "pre_push_installed": pre_push_ok,
        "container_exists": container_path.is_file(),
        "container_path": str(container_path),
        "tracked_plaintext": tracked_plaintext,
        "historical_plaintext": historical_plaintext,
        "safe_for_public_push": (
            gitignore_ok
            and pre_commit_ok
            and pre_push_ok
            and not tracked_plaintext
            and not historical_plaintext
        ),
    }


def _write_executable_hook(hook_path: Path, content: str) -> None:
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    # Write LF line endings so POSIX sh / Git Bash runs hooks cleanly on Windows.
    with open(hook_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    try:
        cur = hook_path.stat().st_mode
        hook_path.chmod(cur | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass


def install_git_guard_hooks(
    repo_path: str | os.PathLike[str],
    *,
    overwrite_gitignore: bool = True,
) -> dict[str, Any]:
    """Install default-deny .gitignore plus pre-commit/pre-push plaintext-leak guard hooks."""
    repo = _require_git_repo(repo_path)
    gitignore_path = repo / ".gitignore"
    if overwrite_gitignore or not gitignore_path.is_file():
        with open(gitignore_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(_ALLOWLIST_GITIGNORE)

    hooks_dir = repo / ".git" / "hooks"
    _write_executable_hook(hooks_dir / "pre-commit", _PRE_COMMIT_HOOK)
    _write_executable_hook(hooks_dir / "pre-push", _PRE_PUSH_HOOK)
    return audit_git_repo(repo)


def seal_repo_for_git_push(
    engine: VaultEngine,
    repo_path: str | os.PathLike[str],
    *,
    passphrase: str,
    vault_id: str | None = None,
    keep_plaintext: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Seal working files into vault.vlslock while preserving .git/ and allowlisted dotfiles."""
    repo = _require_git_repo(repo_path)
    install_git_guard_hooks(repo, overwrite_gitignore=True)
    lock_res = engine.lock(
        repo,
        passphrase=passphrase,
        vault_id=vault_id,
        keep_plaintext=keep_plaintext,
        create_folder_artifacts=True,
        enable_delete_guard=False,  # Keep vault.vlslock replaceable by git pull/checkout
        enable_shadow_backup=True,
        extra_skip_names=set(GIT_PRESERVED_ROOT_NAMES),
        now=now,
    )
    audit = audit_git_repo(repo)
    return {**lock_res, "git_audit": audit}


def unlock_repo_from_git(
    engine: VaultEngine,
    repo_path: str | os.PathLike[str],
    *,
    passphrase: str,
    otp_code: str,
    keep_vault: bool = True,
    now: float | None = None,
) -> dict[str, Any]:
    """Decrypt vault.vlslock back into repo working tree while keeping .git/ intact."""
    repo = _require_git_repo(repo_path)
    container = repo / f"vault{CONTAINER_EXT}"
    if not container.is_file():
        raise ValidationError(f"No encrypted repository container found: {container}")
    res = engine.unlock(
        container,
        passphrase=passphrase,
        otp_code=otp_code,
        dest_dir=repo,
        keep_vault=keep_vault,
        now=now,
    )
    return {**res, "git_audit": audit_git_repo(repo)}
