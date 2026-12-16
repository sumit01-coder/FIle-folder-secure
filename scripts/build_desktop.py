"""Automated build script for SecureLocker Desktop (.ico, PyInstaller .exe, Inno Setup, manifest)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from secure_locker.constants import APP_NAME, APP_VERSION, GITHUB_REPO
from secure_locker.dpapi import utc_now_iso
from secure_locker.updater import extract_changelog_for_version, verify_windows_authenticode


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
    from secure_locker.icons import generate_multi_res_ico

    app = QApplication.instance() or QApplication([])
    _ = app
    return generate_multi_res_ico(ico_path)


def _parse_version_tuple(version: str) -> tuple[int, int, int, int]:
    """Parse SemVer string into a 4-part Windows PE file/product version tuple."""
    nums = [int(p) for p in re.findall(r"\d+", version)[:4]]
    while len(nums) < 4:
        nums.append(0)
    return (nums[0], nums[1], nums[2], nums[3])


def write_pyinstaller_version_file(out_file: Path, version: str) -> Path:
    """Write a PyInstaller VSVersionInfo resource file for SecureLocker.exe metadata."""
    v_tuple = _parse_version_tuple(version)
    v_str = ".".join(str(x) for x in v_tuple)
    content = (
        "# UTF-8\n"
        "VSVersionInfo(\n"
        "  ffi=FixedFileInfo(\n"
        f"    filevers={v_tuple!r},\n"
        f"    prodvers={v_tuple!r},\n"
        "    mask=0x3f,\n"
        "    flags=0x0,\n"
        "    OS=0x40004,\n"
        "    fileType=0x1,\n"
        "    subtype=0x0,\n"
        "    date=(0, 0)\n"
        "  ),\n"
        "  kids=[\n"
        "    StringFileInfo([\n"
        "      StringTable(\n"
        "        u'040904B0',\n"
        "        [\n"
        "          StringStruct(u'CompanyName', u'Sumit Patel'),\n"
        "          StringStruct(u'FileDescription', u'SecureLocker — Encrypted File & Folder Vault'),\n"
        f"          StringStruct(u'FileVersion', u'{v_str}'),\n"
        f"          StringStruct(u'InternalName', u'{APP_NAME}'),\n"
        "          StringStruct(u'LegalCopyright', u'Copyright (c) 2026 Sumit Patel (MIT License)'),\n"
        f"          StringStruct(u'OriginalFilename', u'{APP_NAME}.exe'),\n"
        f"          StringStruct(u'ProductName', u'{APP_NAME}'),\n"
        f"          StringStruct(u'ProductVersion', u'{version}'),\n"
        "        ]\n"
        "      )\n"
        "    ]),\n"
        "    VarFileInfo([VarStruct(u'Translation', [1033, 1200])])\n"
        "  ]\n"
        ")\n"
    )
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(content, encoding="utf-8")
    return out_file


def find_signtool_executable() -> Path | None:
    """Locate Windows SDK signtool.exe if installed."""
    on_path = shutil.which("signtool")
    if on_path:
        return Path(on_path)
    kits_root = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "bin"
    if kits_root.is_dir():
        for cand in sorted(kits_root.glob("*/x64/signtool.exe"), reverse=True):
            if cand.is_file():
                return cand
    return None


def maybe_sign_pe_file(pe_path: Path, scratch_dir: Path | None = None) -> bool:
    """Optionally Authenticode-sign a Windows PE binary when CI/local signing credentials exist."""
    if os.name != "nt" or not pe_path.is_file():
        return False
    pfx_b64 = os.environ.get("SIGNING_PFX_BASE64", "").strip()
    pfx_path_env = os.environ.get("SIGNING_PFX_PATH", "").strip()
    pfx_pw = os.environ.get("SIGNING_PFX_PASSWORD", "")
    if not pfx_b64 and not pfx_path_env:
        return False
    signtool = find_signtool_executable()
    if signtool is None:
        return False

    tmp_pfx: Path | None = None
    try:
        if pfx_b64:
            base = scratch_dir or pe_path.parent
            base.mkdir(parents=True, exist_ok=True)
            tmp_pfx = base / f".tmp_sign_{os.getpid()}.pfx"
            tmp_pfx.write_bytes(base64.b64decode(pfx_b64))
            cert_file = tmp_pfx
        else:
            cert_file = Path(pfx_path_env)
            if not cert_file.is_file():
                return False

        cmd = [
            str(signtool),
            "sign",
            "/fd",
            "SHA256",
            "/f",
            str(cert_file),
            "/tr",
            "http://timestamp.digicert.com",
            "/td",
            "SHA256",
            "/d",
            APP_NAME,
        ]
        if pfx_pw:
            cmd.extend(["/p", pfx_pw])
        cmd.append(str(pe_path))
        res = subprocess.run(cmd, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"signtool failed with exit code {res.returncode} for {pe_path.name}")
        return True
    finally:
        if tmp_pfx is not None and tmp_pfx.exists():
            try:
                tmp_pfx.unlink()
            except OSError:
                pass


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
    highlights: list[dict[str, str]] | None = None,
) -> tuple[Path, Path]:
    """Write SHA256SUMS.txt and update-manifest.json matching secure_locker.updater schema."""
    dist_dir.mkdir(parents=True, exist_ok=True)
    sums_lines: list[str] = []
    for art in all_artifacts:
        if art.is_file():
            sums_lines.append(f"{_sha256_file(art)}  {art.name}")

    sums_path = dist_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(sums_lines) + ("\n" if sums_lines else ""), encoding="utf-8")

    auth_signed = False
    publisher = "Sumit Patel (Unsigned Community Build)"
    if primary_artifact is not None and primary_artifact.is_file():
        art_sha = _sha256_file(primary_artifact)
        art_size = primary_artifact.stat().st_size
        dl_url = (
            f"https://github.com/{GITHUB_REPO}/releases/download/"
            f"v{version}/{primary_artifact.name}"
        )
        auth_info = verify_windows_authenticode(primary_artifact)
        if auth_info.get("signed"):
            auth_signed = True
            publisher = str(auth_info.get("subject") or "Sumit Patel (Signed)")
    else:
        art_sha = "0" * 64
        art_size = 0
        dl_url = (
            f"https://github.com/{GITHUB_REPO}/releases/download/"
            f"v{version}/{APP_NAME}Setup-v{version}.exe"
        )

    parsed_notes, parsed_highlights = extract_changelog_for_version(
        ROOT_DIR / "CHANGELOG.md", version
    )
    final_notes = (
        release_notes
        or parsed_notes
        or f"SecureLocker v{version} Windows desktop release (Scrypt + AES-256-GCM + DPAPI + 15d Backups)."
    )
    final_highlights = highlights if highlights is not None else parsed_highlights

    manifest = {
        "version": version,
        "published_utc": utc_now_iso(),
        "release_notes": final_notes,
        "highlights": final_highlights,
        "download_url": dl_url,
        "sha256": art_sha,
        "size_bytes": art_size,
        "authenticode_signed": auth_signed,
        "publisher": publisher,
    }
    manifest_path = dist_dir / "update-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return sums_path, manifest_path


_PYINSTALLER_EXCLUDES = (
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.QtOpenGL",
    "PySide6.QtOpenGLWidgets",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtMultimedia",
    "PySide6.QtMultimediaWidgets",
    "PySide6.Qt3DCore",
    "tkinter",
    "_tkinter",
)

_UNUSED_QT_DLL_GLOBS = (
    "opengl32sw.dll",
    "Qt6Quick*.dll",
    "Qt6Qml*.dll",
    "Qt6Pdf*.dll",
    "Qt6OpenGL*.dll",
    "Qt6VirtualKeyboard*.dll",
)

_UNUSED_QT_PLUGINS = (
    "plugins/platforms/qdirect2d.dll",
    "plugins/imageformats/qpdf.dll",
    "plugins/platforminputcontexts/qtvirtualkeyboardplugin.dll",
)


def _prune_unused_qt_artifacts(bundle_dir: Path) -> int:
    """Remove unused QML/Quick/PDF/software-GL artifacts while verifying core Widgets DLLs remain."""
    pyside_dir = bundle_dir / "_internal" / "PySide6"
    if not pyside_dir.is_dir():
        return 0

    reclaimed = 0
    for pattern in _UNUSED_QT_DLL_GLOBS:
        for dll in pyside_dir.glob(pattern):
            if dll.is_file():
                reclaimed += dll.stat().st_size
                dll.unlink()

    for rel in _UNUSED_QT_PLUGINS:
        p = pyside_dir / rel
        if p.is_file():
            reclaimed += p.stat().st_size
            p.unlink()

    qml_dir = pyside_dir / "qml"
    if qml_dir.is_dir():
        reclaimed += sum(f.stat().st_size for f in qml_dir.rglob("*") if f.is_file())
        shutil.rmtree(qml_dir)

    tr_dir = pyside_dir / "translations"
    if tr_dir.is_dir():
        for qm in tr_dir.glob("*.qm"):
            if not qm.name.endswith(("_en.qm", "_en_US.qm")):
                reclaimed += qm.stat().st_size
                qm.unlink()

    for required in (
        "Qt6Core.dll",
        "Qt6Gui.dll",
        "Qt6Widgets.dll",
        "Qt6Svg.dll",
        "Qt6Network.dll",
        "plugins/platforms/qwindows.dll",
    ):
        if not (pyside_dir / required).is_file():
            raise RuntimeError(f"Required runtime binary missing after trim: {pyside_dir / required}")

    return reclaimed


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
    version_file = write_pyinstaller_version_file(work_dir / "vs_version.txt", version)

    pyinstaller_cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--noconsole",
        "--onedir",
        "--noupx",
        "--name",
        APP_NAME,
        "--icon",
        str(ico_path),
        "--version-file",
        str(version_file),
        "--distpath",
        str(out_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(spec_dir),
        "--add-data",
        f"{ico_path.parent}{os.pathsep}secure_locker/assets",
        "--add-data",
        f"{ROOT_DIR / 'CHANGELOG.md'}{os.pathsep}.",
        "--hidden-import",
        "PySide6.QtSvg",
        "--hidden-import",
        "PySide6.QtNetwork",
    ]
    for mod in _PYINSTALLER_EXCLUDES:
        pyinstaller_cmd.extend(["--exclude-module", mod])
    pyinstaller_cmd.append(str(ROOT_DIR / "locker_gui.pyw"))

    res = subprocess.run(pyinstaller_cmd, cwd=str(ROOT_DIR), check=False)
    if res.returncode != 0:
        raise RuntimeError(f"PyInstaller failed with exit code {res.returncode}")

    bundle_dir = out_dir / APP_NAME
    exe_path = bundle_dir / f"{APP_NAME}.exe"
    if not exe_path.is_file():
        raise RuntimeError(f"Expected bundled executable missing: {exe_path}")

    # Copy multi-res DIB .ico next to SecureLocker.exe as well as inside _internal/
    shutil.copy2(ico_path, bundle_dir / "securelocker.ico")
    reclaimed_bytes = _prune_unused_qt_artifacts(bundle_dir)
    signed_exe = maybe_sign_pe_file(exe_path, scratch_dir=work_dir)

    # Create portable ZIP archive
    portable_zip = out_dir / f"{APP_NAME}-Portable-v{version}-win64.zip"
    with zipfile.ZipFile(portable_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_p in sorted(bundle_dir.rglob("*")):
            if file_p.is_file():
                zf.write(file_p, file_p.relative_to(out_dir))

    artifacts: list[Path] = [portable_zip]
    primary_art = portable_zip
    setup_exe_path: Path | None = None
    signed_setup = False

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
            signed_setup = maybe_sign_pe_file(cand, scratch_dir=work_dir)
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
        "signed_exe": str(signed_exe),
        "signed_setup": str(signed_setup),
        "trimmed_mb": f"{reclaimed_bytes / (1024 * 1024):.2f}",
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
    parser.add_argument(
        "--refresh-manifest",
        action="store_true",
        help="Regenerate SHA256SUMS.txt and update-manifest.json from existing binaries in --out-dir.",
    )
    args = parser.parse_args(argv)
    if args.refresh_manifest:
        out = Path(args.out_dir).resolve()
        setup_cands = sorted(out.glob(f"{APP_NAME}Setup-v{args.version}.exe"))
        zip_cands = sorted(out.glob(f"{APP_NAME}-Portable-v{args.version}-win64.zip"))
        all_arts = [*setup_cands, *zip_cands]
        primary = setup_cands[0] if setup_cands else (zip_cands[0] if zip_cands else None)
        sums_p, man_p = write_checksums_and_manifest(
            dist_dir=out,
            version=args.version,
            primary_artifact=primary,
            all_artifacts=all_arts,
        )
        print(json.dumps({"checksums": str(sums_p), "manifest": str(man_p)}, indent=2))
        return 0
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
