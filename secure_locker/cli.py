"""Command-line interface for SecureLocker."""

from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True

from .app_lock import AppLockManager
from .constants import MIN_PASSPHRASE_LEN
from .crash_guard import install_crash_handlers, record_exception, uninstall_crash_handlers
from .diagnostics import apply_diagnostic_fix, run_diagnostics
from .exceptions import VaultError
from .qr_pure import render_qr_ascii
from .shortcuts import (
    install_start_menu_shortcut,
    pin_to_desktop,
    sync_runtime_to_appdata,
)
from .vault import VaultEngine


def _read_passphrase(*, confirm: bool = False, from_stdin: bool = False) -> str:
    if from_stdin:
        line = sys.stdin.readline()
        return line.rstrip("\r\n")
    pw = getpass.getpass("Master Passphrase (min 12 chars): ")
    if confirm:
        if len(pw) < MIN_PASSPHRASE_LEN:
            raise VaultError(
                f"Master passphrase must be at least {MIN_PASSPHRASE_LEN} characters."
            )
        pw2 = getpass.getpass("Confirm Master Passphrase: ")
        if pw != pw2:
            raise VaultError("Passphrases do not match.")
    return pw


def _read_otp(explicit_otp: str | None = None) -> str:
    if explicit_otp:
        return explicit_otp.strip()
    return input("Google Authenticator 6-digit code: ").strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secure-locker",
        description="SecureLocker: File & Folder Locker with AES-256-GCM, Scrypt, DPAPI, and TOTP 2FA.",
    )
    parser.add_argument(
        "--state-dir",
        default=None,
        help="Override out-of-folder DPAPI state directory (default: %%LOCALAPPDATA%%\\SecureLocker).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Pair Google Authenticator and create a vault identity.")
    p_init.add_argument("--target", default=None, help="Optional default file or folder path.")
    p_init.add_argument("--label", default=None, help="Human-readable vault label.")
    p_init.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin.")

    p_lock = sub.add_parser("lock", help="Compress, encrypt, and verify a file or folder.")
    p_lock.add_argument("target", help="File or folder path to lock.")
    p_lock.add_argument("--vault-id", default=None, help="Explicit vault ID if multiple exist.")
    p_lock.add_argument("--out", default=None, help="Custom output .vlslock container path.")
    p_lock.add_argument(
        "--keep-plaintext", action="store_true", help="Keep original plaintext after sealing."
    )
    p_lock.add_argument(
        "--no-readme",
        action="store_true",
        help="Do not write LOCKED_README.txt or Open SecureLocker.lnk inside locked folders.",
    )
    p_lock.add_argument(
        "--no-delete-guard",
        action="store_true",
        help="Disable NTFS Deny-Delete ACL protection on locked container/folder.",
    )
    p_lock.add_argument(
        "--no-backup",
        action="store_true",
        help="Disable out-of-folder encrypted shadow backup in %%LOCALAPPDATA%%.",
    )
    p_lock.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin.")

    p_unlock = sub.add_parser("unlock", help="Verify 2FA + passphrase and restore locked files.")
    p_unlock.add_argument("container", help="Path to .vlslock container.")
    p_unlock.add_argument("--dest", default=None, help="Destination directory for restored files.")
    p_unlock.add_argument("--keep-vault", action="store_true", help="Keep .vlslock after unlock.")
    p_unlock.add_argument("--otp", default=None, help="6-digit TOTP code.")
    p_unlock.add_argument(
        "--passphrase-stdin", action="store_true", help="Read passphrase from stdin."
    )

    p_verify = sub.add_parser("verify", help="Verify 2FA, GCM tags, EOF, and SHA-256 without extracting.")
    p_verify.add_argument("container", help="Path to .vlslock container.")
    p_verify.add_argument("--otp", default=None, help="6-digit TOTP code.")
    p_verify.add_argument(
        "--passphrase-stdin", action="store_true", help="Read passphrase from stdin."
    )

    p_recover = sub.add_parser(
        "recover", help="Recover DPAPI state & re-pair 2FA using Emergency Recovery Key."
    )
    p_recover.add_argument("container", help="Path to .vlslock container.")
    p_recover.add_argument("--recovery-key", default=None, help="Emergency Recovery Key (SLK-REC-...).")
    p_recover.add_argument("--label", default=None, help="Optional vault label.")
    p_recover.add_argument(
        "--passphrase-stdin", action="store_true", help="Read passphrase from stdin."
    )

    p_restore = sub.add_parser(
        "restore-backup",
        help="Restore deleted files or full vault from %%LOCALAPPDATA%% 15-day backup.",
    )
    p_restore.add_argument("vault_id", help="Vault ID of the deleted folder/file.")
    p_restore.add_argument("--snapshot", default=None, help="Specific snapshot_id to restore.")
    p_restore.add_argument(
        "--files",
        nargs="+",
        default=None,
        help="Optional relative file path(s) to restore selectively.",
    )
    p_restore.add_argument("--dest", default=None, help="Destination directory for restored files.")
    p_restore.add_argument(
        "--keep-backup", action="store_true", help="Keep encrypted shadow backup after restore."
    )
    p_restore.add_argument("--otp", default=None, help="6-digit TOTP code.")
    p_restore.add_argument(
        "--passphrase-stdin", action="store_true", help="Read passphrase from stdin."
    )

    p_backups = sub.add_parser("backups", help="List active 15-day encrypted backup snapshots.")
    p_backups.add_argument("--vault-id", default=None, help="Optional filter by vault_id.")

    p_deleted = sub.add_parser(
        "deleted", help="Show deleted files recoverable from active 15-day backup snapshots."
    )
    p_deleted.add_argument("--vault-id", default=None, help="Optional filter by vault_id.")

    sub.add_parser(
        "prune-backups", help="Automatically remove backup snapshots past 15-day retention."
    )

    p_status = sub.add_parser("status", help="List paired vaults or inspect container header.")
    p_status.add_argument("container", nargs="?", default=None, help="Optional .vlslock container.")

    p_sc = sub.add_parser("shortcut", help="Sync app to %%LOCALAPPDATA%% and create Windows .lnk shortcuts.")
    p_sc.add_argument("--desktop", action="store_true", help="Create SecureLocker.lnk on Desktop.")
    p_sc.add_argument("--start-menu", action="store_true", help="Create SecureLocker.lnk in Start Menu.")
    p_sc.add_argument("--sync-only", action="store_true", help="Only sync runtime to %%LOCALAPPDATA%%.")

    p_al = sub.add_parser("app-lock", help="Manage 4-digit or 6-digit DPAPI Application Lock PIN.")
    al_sub = p_al.add_subparsers(dest="al_action", required=True)
    al_sub.add_parser("status", help="Show current Application Lock PIN status.")
    p_al_set = al_sub.add_parser("set", help="Enable or change 4-digit or 6-digit Application PIN.")
    p_al_set.add_argument("--digits", type=int, choices=(4, 6), default=4, help="PIN digit length (4 or 6).")
    p_al_set.add_argument("--pin", default=None, help="New 4 or 6 digit PIN.")
    p_al_set.add_argument("--current-pin", default=None, help="Current PIN if already enabled.")
    p_al_set.add_argument("--no-launch", action="store_true", help="Do not prompt PIN when opening app.")
    p_al_set.add_argument("--no-delete", action="store_true", help="Do not require PIN for delete/uninstall.")
    p_al_dis = al_sub.add_parser("disable", help="Verify current PIN and disable Application Lock.")
    p_al_dis.add_argument("--pin", default=None, help="Current PIN.")
    p_al_ver = al_sub.add_parser("verify", help="Verify Application PIN.")
    p_al_ver.add_argument("--pin", default=None, help="PIN to verify.")

    p_doc = sub.add_parser(
        "doctor",
        help="Run 13-point self-diagnostics (including scrubbed crash logs) and optional safe auto-fixes.",
    )
    p_doc.add_argument("--json", action="store_true", help="Output diagnostic report as JSON.")
    p_doc.add_argument(
        "--fix",
        action="store_true",
        help="Apply safe automated fixes (sync_runtime, clean_update_tmp, clear_crash_reports, prune_backups).",
    )

    p_rot = sub.add_parser(
        "rotate-recovery-key",
        help="Verify Windows DPAPI + Passphrase + 2FA (+ App PIN) and issue a new SLK-REC-... key.",
    )
    p_rot.add_argument("--vault-id", default=None, help="Explicit vault_id to rotate.")
    p_rot.add_argument("--target", default=None, help="Optional file, folder, or .vlslock container path.")
    p_rot.add_argument("--otp", default=None, help="6-digit TOTP code.")
    p_rot.add_argument("--pin", default=None, help="Application Lock PIN if enabled.")
    p_rot.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin.")

    sub.add_parser(
        "mcp",
        help="Start local zero-secret stdio MCP server for AI assistants (read-only diagnostics & hygiene).",
    )

    p_gp = sub.add_parser(
        "git-protect",
        help="Zero-plaintext Encrypted Repo Mode: protect public GitHub repos so clones cannot read files.",
    )
    gp_sub = p_gp.add_subparsers(dest="gp_action", required=True)
    p_gp_init = gp_sub.add_parser("init", help="Install allowlist .gitignore and pre-commit/pre-push hooks.")
    p_gp_init.add_argument("repo", help="Path to local Git repository.")
    p_gp_audit = gp_sub.add_parser("audit", help="Audit tracked files, hooks, and prior Git history for leaks.")
    p_gp_audit.add_argument("repo", help="Path to local Git repository.")
    p_gp_lock = gp_sub.add_parser("lock", help="Seal working tree into vault.vlslock (preserving .git/).")
    p_gp_lock.add_argument("repo", help="Path to local Git repository.")
    p_gp_lock.add_argument("--vault-id", default=None, help="Explicit vault_id if multiple exist.")
    p_gp_lock.add_argument("--keep-plaintext", action="store_true", help="Keep plaintext working files.")
    p_gp_lock.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin.")
    p_gp_unlock = gp_sub.add_parser("unlock", help="Unlock vault.vlslock back into working tree (preserving .git/).")
    p_gp_unlock.add_argument("repo", help="Path to local Git repository.")
    p_gp_unlock.add_argument("--otp", default=None, help="6-digit TOTP code.")
    p_gp_unlock.add_argument("--remove-vault", action="store_true", help="Delete vault.vlslock after unlock.")
    p_gp_unlock.add_argument("--passphrase-stdin", action="store_true", help="Read passphrase from stdin.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "mcp":
        from .mcp_server import SecureLockerMcpServer

        return SecureLockerMcpServer(state_root=args.state_dir).serve_stdio()
    install_crash_handlers(args.state_dir, enable_qt=False, enable_faulthandler=False)
    engine = VaultEngine(state_root=args.state_dir)

    try:
        if args.command == "init":
            pw = _read_passphrase(confirm=not args.passphrase_stdin, from_stdin=args.passphrase_stdin)
            pending = engine.begin_pairing(
                passphrase=pw, target_path=args.target, label=args.label
            )
            print(f"\nVault ID     : {pending.vault_id}")
            print(f"Base32 Key   : {pending.totp_secret_b32}")
            print(f"otpauth URI  : {pending.otpauth_uri}\n")
            try:
                print(render_qr_ascii(pending.otpauth_uri))
            except Exception:
                pass
            print("\nScan this QR code (or enter the Base32 key) in Google Authenticator.")
            otp = _read_otp()
            result = engine.complete_pairing(pending, otp)
            print("\n[OK] Pairing complete and sealed to Windows DPAPI.")
            print("SAVE THIS ONE-TIME EMERGENCY RECOVERY KEY OFFLINE:")
            print(f"  {result['recovery_key']}\n")
            return 0

        if args.command == "lock":
            pw = _read_passphrase(confirm=False, from_stdin=args.passphrase_stdin)
            res = engine.lock(
                args.target,
                passphrase=pw,
                vault_id=args.vault_id,
                out_path=args.out,
                keep_plaintext=args.keep_plaintext,
                create_folder_artifacts=not args.no_readme,
                enable_delete_guard=not args.no_delete_guard,
                enable_shadow_backup=not args.no_backup,
            )
            print(json.dumps(res, indent=2))
            return 0

        if args.command == "unlock":
            pw = _read_passphrase(confirm=False, from_stdin=args.passphrase_stdin)
            otp = _read_otp(args.otp)
            res = engine.unlock(
                args.container,
                passphrase=pw,
                otp_code=otp,
                dest_dir=args.dest,
                keep_vault=args.keep_vault,
            )
            print(json.dumps(res, indent=2))
            return 0

        if args.command == "verify":
            pw = _read_passphrase(confirm=False, from_stdin=args.passphrase_stdin)
            otp = _read_otp(args.otp)
            res = engine.verify(args.container, passphrase=pw, otp_code=otp)
            print(json.dumps(res, indent=2))
            return 0

        if args.command == "recover":
            rec_key = args.recovery_key or input("Emergency Recovery Key (SLK-REC-...): ").strip()
            pw = _read_passphrase(confirm=False, from_stdin=args.passphrase_stdin)
            pending = engine.begin_recovery(
                args.container, recovery_key=rec_key, passphrase=pw, label=args.label
            )
            print(f"\nRecovered Vault ID: {pending.vault_id}")
            print(f"New Base32 Key    : {pending.totp_secret_b32}")
            print(f"New otpauth URI   : {pending.otpauth_uri}\n")
            try:
                print(render_qr_ascii(pending.otpauth_uri))
            except Exception:
                pass
            otp = _read_otp()
            res = engine.complete_recovery(pending, otp)
            print("\n[OK] DPAPI state and 2FA restored:")
            print(json.dumps(res, indent=2))
            return 0

        if args.command == "restore-backup":
            pw = _read_passphrase(confirm=False, from_stdin=args.passphrase_stdin)
            otp = _read_otp(args.otp)
            res = engine.restore_from_backup(
                args.vault_id,
                passphrase=pw,
                otp_code=otp,
                snapshot_id=args.snapshot,
                only_paths=args.files,
                dest_dir=args.dest,
                keep_backup=True if args.keep_backup else None,
            )
            print(json.dumps(res, indent=2))
            return 0

        if args.command == "backups":
            print(json.dumps(engine.list_backups(vault_id=args.vault_id), indent=2))
            return 0

        if args.command == "deleted":
            print(json.dumps(engine.list_deleted_files(vault_id=args.vault_id), indent=2))
            return 0

        if args.command == "prune-backups":
            removed = engine.prune_backups()
            print(json.dumps({"pruned_snapshot_ids": removed, "count": len(removed)}, indent=2))
            return 0

        if args.command == "status":
            if args.container:
                print(json.dumps(engine.inspect_container(Path(args.container)), indent=2))
            else:
                print(json.dumps(engine.list_vaults(), indent=2))
            return 0

        if args.command == "shortcut":
            app_dir = sync_runtime_to_appdata(args.state_dir)
            print(f"Synced runtime to: {app_dir}")
            if not args.sync_only:
                if args.desktop:
                    print(f"Desktop shortcut : {pin_to_desktop(args.state_dir)}")
                if args.start_menu or not args.desktop:
                    print(f"Start Menu       : {install_start_menu_shortcut(args.state_dir)}")
            return 0

        if args.command == "app-lock":
            mgr = AppLockManager(args.state_dir)
            if args.al_action == "status":
                print(json.dumps(mgr.get_status(), indent=2))
                return 0
            if args.al_action == "set":
                cur_pin = args.current_pin
                if mgr.is_enabled() and not cur_pin:
                    cur_pin = getpass.getpass("Current Application PIN: ")
                new_pin = args.pin or getpass.getpass(f"New {args.digits}-digit Application PIN: ")
                st = mgr.configure_pin(
                    new_pin,
                    pin_length=args.digits,
                    current_pin=cur_pin,
                    require_on_launch=not args.no_launch,
                    require_on_delete=not args.no_delete,
                )
                print(json.dumps(st, indent=2))
                return 0
            if args.al_action == "disable":
                cur_pin = args.pin or getpass.getpass("Current Application PIN: ")
                mgr.disable_pin(cur_pin)
                print(json.dumps({"enabled": False}, indent=2))
                return 0
            if args.al_action == "verify":
                chk_pin = args.pin or getpass.getpass("Application PIN: ")
                mgr.verify_pin(chk_pin)
                print(json.dumps({"verified": True}, indent=2))
                return 0

        if args.command == "doctor":
            rep = run_diagnostics(engine)
            applied_fixes: list[str] = []
            if args.fix:
                safe_fixes = {"sync_runtime", "clean_update_tmp", "clear_crash_reports", "prune_backups"}
                for chk in rep["checks"]:
                    act = str(chk.get("fix_action") or "")
                    if chk.get("status") in ("warn", "fail") and act in safe_fixes:
                        applied_fixes.append(apply_diagnostic_fix(engine, act))
                if applied_fixes:
                    rep = run_diagnostics(engine)
            if args.json:
                out = dict(rep)
                if applied_fixes:
                    out["applied_fixes"] = applied_fixes
                print(json.dumps(out, indent=2))
            else:
                cnt = rep["counts"]
                print(
                    f"SecureLocker Doctor v{rep['app_version']}: "
                    f"{cnt['pass']} pass | {cnt['warn']} warn | {cnt['fail']} fail"
                )
                for chk in rep["checks"]:
                    print(f"  [{chk['status'].upper():4s}] {chk['title']}: {chk['summary']}")
                for msg in applied_fixes:
                    print(f"  [FIX ] {msg}")
            return 1 if rep["counts"]["fail"] > 0 else 0

        if args.command == "rotate-recovery-key":
            mgr = AppLockManager(args.state_dir)
            if mgr.is_enabled():
                chk_pin = args.pin or getpass.getpass("Application PIN: ")
                mgr.verify_pin(chk_pin)
            pw = _read_passphrase(confirm=False, from_stdin=args.passphrase_stdin)
            otp = _read_otp(args.otp)
            res = engine.rotate_recovery_key(
                vault_id=args.vault_id,
                target_or_container=args.target,
                passphrase=pw,
                otp_code=otp,
            )
            print("\n[OK] New Emergency Recovery Key issued (OLD key permanently revoked):")
            print(f"  {res['recovery_key']}\n")
            print(json.dumps(res, indent=2))
            return 0

        if args.command == "git-protect":
            from .git_protect import (
                audit_git_repo,
                install_git_guard_hooks,
                seal_repo_for_git_push,
                unlock_repo_from_git,
            )

            if args.gp_action == "init":
                res = install_git_guard_hooks(args.repo, overwrite_gitignore=True)
                print(json.dumps(res, indent=2))
                return 0
            if args.gp_action == "audit":
                res = audit_git_repo(args.repo)
                print(json.dumps(res, indent=2))
                return 0 if res["safe_for_public_push"] else 1
            if args.gp_action == "lock":
                pw = _read_passphrase(confirm=False, from_stdin=args.passphrase_stdin)
                res = seal_repo_for_git_push(
                    engine,
                    args.repo,
                    passphrase=pw,
                    vault_id=args.vault_id,
                    keep_plaintext=args.keep_plaintext,
                )
                print(json.dumps(res, indent=2))
                return 0
            if args.gp_action == "unlock":
                pw = _read_passphrase(confirm=False, from_stdin=args.passphrase_stdin)
                otp = _read_otp(args.otp)
                res = unlock_repo_from_git(
                    engine,
                    args.repo,
                    passphrase=pw,
                    otp_code=otp,
                    keep_vault=not args.remove_vault,
                )
                print(json.dumps(res, indent=2))
                return 0

    except VaultError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\n[ABORTED]", file=sys.stderr)
        return 130
    except Exception as exc:
        report_path = record_exception(
            type(exc), exc, exc.__traceback__, context=f"cli:{args.command}", state_root=args.state_dir
        )
        print(f"[BUG] Unexpected error: {exc}", file=sys.stderr)
        if report_path is not None:
            print(f"Sanitized crash report saved: {report_path}", file=sys.stderr)
        return 1
    finally:
        uninstall_crash_handlers()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
