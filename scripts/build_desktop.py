"""Automated build script for SecureLocker Desktop (.ico, PyInstaller .exe, Inno Setup, manifest)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from secure_locker.constants import APP_NAME, APP_VERSION, GITHUB_REPO
from secure_locker.dpapi import utc_now_iso
from secure_locker.icons import generate_multi_res_ico


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def ensure_app_icon(ico_path: Path) -> Path:
    """Generate securelocker.ico from the brand_shield SVG using QtGui."""
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication([])
    _ = app
    return generate_multi_res_ico(ico_path)


def find_iscc_executable() -> Path | None:
    """Locate Inno Setup compiler (ISCC.exe) if installed on Windows."""
    on_path = shutil.which("ISCC") or shutil.which("iscc")
    if on_path:
        return Path(on_path)
    for candidate in (
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Inno Setup 6"
        / "ISCC.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Inno Setup 6" / "ISCC.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Inno Setup 6" / "ISCC.exe",
    ):
        if candidate.is_file():
            return candidate
    return None


def write_checksums_and_manifest(
    *,
    dist_dir: Path,
    version: str,
    primary_artifact: Path | None,
    all_artifacts: list[Path],
    release_notes: str = "",
) -> tuple[Path, Path]:
    """Write SHA256SUMS.txt and update-manifest.json matching secure_locker.updater schema."""
    dist_dir.mkdir(parents=True, exist_ok=True)
    sums_lines: list[str] = []
    for art in all_artifacts:
        if art.is_file():
            sums_lines.append(f"{_sha256_file(art)}  {art.name}")

    sums_path = dist_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(sums_lines) + ("\n" if sums_lines else ""), encoding="utf-8")

    if primary_artifact is not None and primary_artifact.is_file():
        art_sha = _sha256_file(primary_artifact)
        art_size = primary_artifact.stat().st_size
        dl_url = (
            f"https://github.com/{GITHUB_REPO}/releases/download/"
            f"v{version}/{primary_artifact.name}"
        )
    else:
        art_sha = "0" * 64
        art_size = 0
        dl_url = (
            f"https://github.com/{GITHUB_REPO}/releases/download/"
            f"v{version}/{APP_NAME}Setup-v{version}.exe"
        )

    manifest = {
        "version": version,
        "published_utc": utc_now_iso(),
        "release_notes": release_notes
        or f"SecureLocker v{version} Windows desktop release (Scrypt + AES-256-GCM + DPAPI + 15d Backups).",
        "download_url": dl_url,
        "sha256": art_sha,
        "size_bytes": art_size,
    }
    manifest_path = dist_dir / "update-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return sums_path, manifest_path


def build_desktop(
    *,
    out_dir: Path,
    version: str = APP_VERSION,
    build_installer: bool = True,
    manifest_only: bool = False,
) -> dict[str, str]:
    """Orchestrate icon generation, PyInstaller bundle, zip, Inno Setup, and update manifest."""
    out_dir = out_dir.resolve()
    ico_path = ROOT_DIR / "secure_locker" / "assets" / "securelocker.ico"
    ensure_app_icon(ico_path)

    if manifest_only:
        _, man_path = write_checksums_and_manifest(
            dist_dir=out_dir, version=version, primary_artifact=None, all_artifacts=[]
        )
        return {"ico": str(ico_path), "manifest": str(man_path)}

    work_dir = ROOT_DIR / "build" / "pyinstaller"
    spec_dir = ROOT_DIR / "build"
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    pyinstaller_cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--noconsole",
        "--onedir",
        "--name",
        APP_NAME,
        "--icon",
        str(ico_path),
        "--distpath",
        str(out_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(spec_dir),
        "--add-data",
        f"{ico_path}{os.pathsep}secure_locker/assets",
        "--hidden-import",
        "PySide6.QtSvg",
        "--hidden-import",
        "PySide6.QtNetwork",
        str(ROOT_DIR / "locker_gui.pyw"),
    ]
    res = subprocess.run(pyinstaller_cmd, cwd=str(ROOT_DIR), check=False)
    if res.returncode != 0:
        raise RuntimeError(f"PyInstaller failed with exit code {res.returncode}")

    bundle_dir = out_dir / APP_NAME
    exe_path = bundle_dir / f"{APP_NAME}.exe"
    if not exe_path.is_file():
        raise RuntimeError(f"Expected bundled executable missing: {exe_path}")

    # Create portable ZIP archive
    portable_zip = out_dir / f"{APP_NAME}-Portable-v{version}-win64.zip"
    with zipfile.ZipFile(portable_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_p in sorted(bundle_dir.rglob("*")):
            if file_p.is_file():
                zf.write(file_p, file_p.relative_to(out_dir))

    artifacts: list[Path] = [portable_zip]
    primary_art = portable_zip
    setup_exe_path: Path | None = None

    iss_file = ROOT_DIR / "installer" / "SecureLocker.iss"
    iscc = find_iscc_executable() if build_installer else None
    if build_installer and iscc is not None and iss_file.is_file():
        iscc_res = subprocess.run(
            [
                str(iscc),
                f"/DMyAppVersion={version}",
                f"/DMySourceDir={bundle_dir}",
                f"/DMyOutputDir={out_dir}",
                f"/DMyIconFile={ico_path}",
                str(iss_file),
            ],
            cwd=str(ROOT_DIR),
            check=False,
        )
        if iscc_res.returncode != 0:
            raise RuntimeError(f"Inno Setup ISCC failed with exit code {iscc_res.returncode}")
        cand = out_dir / f"{APP_NAME}Setup-v{version}.exe"
        if cand.is_file():
            setup_exe_path = cand
            artifacts.insert(0, cand)
            primary_art = cand

    sums_path, man_path = write_checksums_and_manifest(
        dist_dir=out_dir,
        version=version,
        primary_artifact=primary_art,
        all_artifacts=artifacts,
    )
    return {
        "ico": str(ico_path),
        "exe": str(exe_path),
        "portable_zip": str(portable_zip),
        "setup_exe": str(setup_exe_path) if setup_exe_path else "",
        "checksums": str(sums_path),
        "manifest": str(man_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build SecureLocker Windows Desktop App")
    parser.add_argument("--out-dir", default=str(ROOT_DIR / "dist"), help="Output directory")
    parser.add_argument("--version", default=APP_VERSION, help="Override SemVer string")
    parser.add_argument(
        "--no-installer", action="store_true", help="Skip Inno Setup compilation"
    )
    parser.add_argument(
        "--manifest-only",
        action="store_true",
        help="Only generate icon + update-manifest.json without compiling .exe",
    )
    args = parser.parse_args(argv)
    summary = build_desktop(
        out_dir=Path(args.out_dir),
        version=args.version,
        build_installer=not args.no_installer,
        manifest_only=args.manifest_only,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
