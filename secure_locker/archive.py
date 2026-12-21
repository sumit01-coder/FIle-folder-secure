"""Encrypted VLSVLT01 container streaming, .lockerignore filtering, and Tar-Slip defense."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import fnmatch
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import struct
import tarfile
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .constants import (
    CHUNK_SIZE,
    CONTAINER_MAGIC,
    FORMAT_ID,
    GZIP_COMPRESS_LEVEL,
    LOCKED_README_NAME,
    LOCKER_IGNORE_NAME,
    MAX_HEADER_BYTES,
    NONCE_LEN,
    SALT_LEN,
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    SHORTCUT_NAME,
    WINDOWS_RESERVED_NAMES,
)
from .crypto_core import (
    build_chunk_aad,
    decrypt_chunk,
    derive_dek,
    derive_pass_key,
    encrypt_chunk,
    zero_bytearray,
)
from .dpapi import utc_now_iso
from .exceptions import PathSafetyError, TamperError, ValidationError
from .fs_guard import has_delete_guard, protect_locked_path, unprotect_locked_path


@dataclass
class _IgnoreRule:
    pattern: str
    dir_only: bool
    anchored: bool
    negated: bool


class LockerIgnoreMatcher:
    """Gitignore-style matcher for .lockerignore files."""

    def __init__(self, rules: list[_IgnoreRule] | None = None) -> None:
        self.rules = rules or []

    @classmethod
    def from_file(cls, ignore_path: Path) -> LockerIgnoreMatcher:
        if not ignore_path.is_file():
            return cls([])
        rules: list[_IgnoreRule] = []
        for raw_line in ignore_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            negated = False
            if line.startswith("!"):
                negated = True
                line = line[1:].strip()
                if not line:
                    continue
            dir_only = line.endswith("/")
            if dir_only:
                line = line.rstrip("/")
            anchored = line.startswith("/")
            if anchored:
                line = line.lstrip("/")
            line = line.replace("\\", "/")
            if line:
                rules.append(
                    _IgnoreRule(
                        pattern=line,
                        dir_only=dir_only,
                        anchored=anchored,
                        negated=negated,
                    )
                )
        return cls(rules)

    def is_ignored(self, rel_posix: str, is_dir: bool) -> bool:
        rel_posix = rel_posix.strip("/")
        if not rel_posix or not self.rules:
            return False
        parts = rel_posix.split("/")
        ignored = False
        for rule in self.rules:
            if rule.dir_only and not is_dir:
                # Also match files strictly underneath an ignored directory
                matched_parent = any(
                    self._match_segment(rule, "/".join(parts[:i]), parts[i - 1])
                    for i in range(1, len(parts))
                )
                if matched_parent:
                    ignored = not rule.negated
                continue

            if self._match_segment(rule, rel_posix, parts[-1]):
                ignored = not rule.negated
        return ignored

    @staticmethod
    def _match_segment(rule: _IgnoreRule, rel_posix: str, name: str) -> bool:
        if rule.anchored or "/" in rule.pattern:
            return fnmatch.fnmatch(rel_posix, rule.pattern)
        return fnmatch.fnmatch(name, rule.pattern)


class _EphemeralChunkSink(io.RawIOBase):
    """Writable sink that buffers up to CHUNK_SIZE and writes ephemeral AES-GCM chunks."""

    def __init__(self, temp_path: Path, chunk_size: int = CHUNK_SIZE) -> None:
        super().__init__()
        self.temp_path = temp_path
        self.chunk_size = chunk_size
        self._eph_key = bytearray(os.urandom(32))
        self._buf = bytearray()
        self._hasher = hashlib.sha256()
        self.chunk_count = 0
        self.total_bytes = 0
        self._fh = open(temp_path, "wb")
        self._closed = False

    def writable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.total_bytes

    def write(self, b: bytes | bytearray | memoryview) -> int:
        data = bytes(b)
        if not data:
            return 0
        self._hasher.update(data)
        self.total_bytes += len(data)
        self._buf.extend(data)
        while len(self._buf) >= self.chunk_size:
            slice_bytes = bytes(self._buf[: self.chunk_size])
            del self._buf[: self.chunk_size]
            self._write_eph_chunk(slice_bytes)
        return len(data)

    def _write_eph_chunk(self, plaintext: bytes) -> None:
        nonce = os.urandom(NONCE_LEN)
        aad = struct.pack(">I", self.chunk_count)
        ct = AESGCM(bytes(self._eph_key)).encrypt(nonce, plaintext, aad)
        self._fh.write(nonce)
        self._fh.write(struct.pack(">I", len(ct)))
        self._fh.write(ct)
        self.chunk_count += 1

    def finalize_stream(self) -> str:
        """Flush final chunk (always >=1 chunk) and return manifest SHA-256 hex digest."""
        if not self._closed:
            if self._buf or self.chunk_count == 0:
                self._write_eph_chunk(bytes(self._buf))
                self._buf.clear()
            self._fh.flush()
            self._fh.close()
            self._closed = True
        return self._hasher.hexdigest()

    def iter_decrypted_chunks(self):
        """Yield plaintext chunks 0..chunk_count-1 in order from the ephemeral staging file."""
        with open(self.temp_path, "rb") as fh:
            for idx in range(self.chunk_count):
                nonce = _read_exact(fh, NONCE_LEN, "ephemeral chunk nonce")
                ct_len = struct.unpack(">I", _read_exact(fh, 4, "ephemeral chunk len"))[0]
                ct = _read_exact(fh, ct_len, "ephemeral chunk body")
                aad = struct.pack(">I", idx)
                yield AESGCM(bytes(self._eph_key)).decrypt(nonce, ct, aad)

    def cleanup(self) -> None:
        if not self._closed:
            try:
                self._fh.close()
            except OSError:
                pass
            self._closed = True
        zero_bytearray(self._eph_key)
        self._buf.clear()
        if self.temp_path.exists():
            try:
                self.temp_path.unlink()
            except OSError:
                pass


class _ContainerChunkReader(io.RawIOBase):
    """Streaming reader that decrypts and authenticates VLSVLT01 chunks sequentially."""

    def __init__(
        self,
        fh: io.BufferedReader,
        dek: bytes | bytearray,
        header: dict[str, Any],
        header_sha256: bytes,
    ) -> None:
        super().__init__()
        self._fh = fh
        self._dek = dek
        self._header = header
        self._header_sha256 = header_sha256
        self._chunk_count = int(header["chunk_count"])
        self._expected_sha = str(header["manifest_sha256"])
        if self._chunk_count <= 0:
            raise TamperError("Container header declares invalid chunk_count <= 0.")
        self._next_idx = 0
        self._buf = bytearray()
        self._hasher = hashlib.sha256()
        self._verified_eof = False

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        while (size < 0 or len(self._buf) < size) and self._next_idx < self._chunk_count:
            self._load_next_chunk()
        if self._next_idx >= self._chunk_count and not self._verified_eof:
            self._verify_eof()
        if size < 0:
            out = bytes(self._buf)
            self._buf.clear()
            return out
        out = bytes(self._buf[:size])
        del self._buf[:size]
        return out

    def readinto(self, b: bytearray | memoryview) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n

    def _load_next_chunk(self) -> None:
        idx = self._next_idx
        is_last = idx == self._chunk_count - 1
        try:
            nonce = _read_exact(self._fh, NONCE_LEN, f"chunk {idx} nonce")
            raw_len = _read_exact(self._fh, 4, f"chunk {idx} length")
        except TamperError:
            raise
        ct_len = struct.unpack(">I", raw_len)[0]
        max_ct = int(self._header.get("chunk_size", CHUNK_SIZE)) + 1024
        if ct_len < 16 or ct_len > max_ct:
            raise TamperError(f"Invalid ciphertext length {ct_len} at chunk {idx}.")
        ct = _read_exact(self._fh, ct_len, f"chunk {idx} payload")
        aad = build_chunk_aad(self._header_sha256, idx, is_last)
        try:
            pt = decrypt_chunk(self._dek, nonce, ct, aad)
        except InvalidTag as exc:
            raise TamperError(
                f"Authentication failed at chunk {idx} (wrong passphrase or tampered container)."
            ) from exc
        self._hasher.update(pt)
        self._buf.extend(pt)
        self._next_idx += 1

    def _verify_eof(self) -> None:
        trailing = self._fh.read(1)
        if trailing != b"":
            raise TamperError("Container has unexpected trailing data after final chunk.")
        actual_sha = self._hasher.hexdigest()
        if actual_sha != self._expected_sha:
            raise TamperError(
                f"Manifest SHA-256 mismatch: expected {self._expected_sha}, got {actual_sha}."
            )
        self._verified_eof = True

    def drain_and_verify(self) -> None:
        """Consume any remaining chunks and assert EOF + manifest SHA-256."""
        while self._next_idx < self._chunk_count:
            self._load_next_chunk()
        if not self._verified_eof:
            self._verify_eof()


def _read_exact(fh: io.BufferedReader, n: int, label: str) -> bytes:
    data = fh.read(n)
    if len(data) != n:
        raise TamperError(f"Truncated container while reading {label} (got {len(data)}/{n} bytes).")
    return data


def read_container_header(container_path: Path) -> tuple[dict[str, Any], bytes, int]:
    """Read and validate the non-secret VLSVLT01 container header without decrypting."""
    if not container_path.is_file():
        raise ValidationError(f"Container file not found: {container_path}")
    with open(container_path, "rb") as fh:
        magic = fh.read(len(CONTAINER_MAGIC))
        if magic != CONTAINER_MAGIC:
            raise TamperError("Invalid container magic (expected VLSVLT01).")
        raw_hlen = fh.read(4)
        if len(raw_hlen) != 4:
            raise TamperError("Truncated container header length.")
        header_len = struct.unpack(">I", raw_hlen)[0]
        if header_len == 0 or header_len > MAX_HEADER_BYTES:
            raise TamperError(f"Invalid header length {header_len} (max {MAX_HEADER_BYTES}).")
        header_bytes = fh.read(header_len)
        if len(header_bytes) != header_len:
            raise TamperError("Truncated container header payload.")
        payload_offset = fh.tell()

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception as exc:
        raise TamperError("Corrupted JSON header in container.") from exc

    if not isinstance(header, dict) or header.get("format") != FORMAT_ID:
        raise TamperError("Unsupported or malformed container format header.")
    for required in ("vault_id", "kdf", "chunk_count", "manifest_sha256", "recovery_wrap"):
        if required not in header:
            raise TamperError(f"Container header missing required field '{required}'.")

    header_sha256 = hashlib.sha256(header_bytes).digest()
    return header, header_sha256, payload_offset


def validate_tar_member_name(name: str, dest_root: Path) -> Path:
    """Validate a tar member path against Tar-Slip, absolute paths, and Windows reserved names."""
    if not name or "\x00" in name:
        raise PathSafetyError(f"Unsafe empty or NUL tar entry name: {name!r}")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise PathSafetyError(f"Absolute or drive-qualified path blocked: {name!r}")
    if normalized.startswith("//"):
        raise PathSafetyError(f"UNC path blocked: {name!r}")

    posix = PurePosixPath(normalized)
    parts = [p for p in posix.parts if p not in ("", ".")]
    if not parts:
        # Root '.' entry
        return dest_root.resolve()
    for part in parts:
        if part == "..":
            raise PathSafetyError(f"Parent traversal '..' blocked in tar member: {name!r}")
        if ":" in part:
            raise PathSafetyError(f"NTFS stream/drive colon ':' blocked in tar member: {name!r}")
        stem = part.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED_NAMES:
            raise PathSafetyError(f"Windows reserved device name blocked: {name!r}")

    dest_resolved = dest_root.resolve()
    target = (dest_resolved / Path(*parts)).resolve()
    if not target.is_relative_to(dest_resolved):
        raise PathSafetyError(f"Path escape blocked outside destination root: {name!r}")
    return target


def validate_tar_member_safe(member: tarfile.TarInfo, dest_root: Path) -> Path:
    """Reject symlinks, hardlinks, device nodes, FIFOs, and unsafe paths."""
    if member.issym() or member.islnk():
        raise PathSafetyError(f"Symlink/hardlink blocked in container: {member.name!r}")
    if member.ischr() or member.isblk() or member.isfifo() or member.isdev():
        raise PathSafetyError(f"Special device/FIFO entry blocked: {member.name!r}")
    if not (member.isdir() or member.isreg()):
        raise PathSafetyError(f"Unsupported tar member type ({member.type!r}): {member.name!r}")
    return validate_tar_member_name(member.name, dest_root)


def _clear_readonly_and_remove(path: Path) -> None:
    """Clear Windows read-only attribute and delete file or directory."""
    if not path.exists() and not path.is_symlink():
        return
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    if path.is_dir() and not path.is_symlink():
        path.rmdir()
    else:
        path.unlink()


def _rmtree_force(root: Path) -> None:
    """Remove a directory tree including Windows read-only files (e.g., .git pack indices)."""

    def _on_exc(func: Callable[..., Any], p: str, _exc: BaseException) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            raise

    shutil.rmtree(root, onexc=_on_exc)


def collect_folder_entries(
    target_dir: Path,
    *,
    skip_paths: set[Path] | None = None,
    extra_skip_names: set[str] | None = None,
) -> tuple[list[tuple[Path, str, bool]], list[Path]]:
    """Collect (abs_path, arcname_posix, is_dir) honoring .lockerignore."""
    root = target_dir.resolve()
    matcher = LockerIgnoreMatcher.from_file(root / LOCKER_IGNORE_NAME)
    skip_resolved = {p.resolve() for p in (skip_paths or set())}
    skip_names = set(extra_skip_names or set())

    entries: list[tuple[Path, str, bool]] = []
    removable_dirs: list[Path] = []

    def _walk(current: Path) -> None:
        children = sorted(current.iterdir(), key=lambda p: p.name.lower())
        for child in children:
            child_resolved = child.resolve()
            if child_resolved in skip_resolved:
                continue
            rel_posix = child.relative_to(root).as_posix()
            is_dir = child.is_dir() and not child.is_symlink()
            if child.parent == root and (
                child.name in (LOCKED_README_NAME, SHORTCUT_NAME) or child.name in skip_names
            ):
                continue
            if child.is_symlink():
                raise ValidationError(
                    f"Refusing to archive symlink '{rel_posix}' for Tar-Slip / link safety."
                )
            if matcher.is_ignored(rel_posix, is_dir):
                continue
            entries.append((child, rel_posix, is_dir))
            if is_dir:
                _walk(child)
                removable_dirs.append(child)

    _walk(root)
    return entries, removable_dirs


def seal_target_to_container(
    *,
    target_path: Path,
    container_path: Path,
    vault_id: str,
    kdf_salt: bytes,
    dek: bytes | bytearray,
    recovery_wrap: dict[str, Any],
    keep_plaintext: bool = False,
    record_id: str = "",
    vault_label: str = "",
    extra_skip_names: set[str] | None = None,
) -> dict[str, Any]:
    """Stream-compress, encrypt, self-verify, and optionally purge plaintext for file or folder."""
    target = target_path.resolve()
    if not target.exists():
        raise ValidationError(f"Target does not exist: {target}")
    if target.is_symlink():
        raise ValidationError(f"Refusing to lock symlink target: {target}")

    is_file = target.is_file()
    target_mode = "file" if is_file else "folder"

    container_path.parent.mkdir(parents=True, exist_ok=True)
    eph_tmp = container_path.with_name(f".{container_path.name}.{os.getpid()}.eph.tmp")
    out_tmp = container_path.with_name(f".{container_path.name}.{os.getpid()}.tmp")

    sink = _EphemeralChunkSink(eph_tmp, chunk_size=CHUNK_SIZE)
    entry_count = 0
    folder_entries: list[tuple[Path, str, bool]] = []
    removable_dirs: list[Path] = []
    catalog_entries: list[dict[str, Any]] = []

    try:
        if is_file:
            folder_entries = [(target, target.name, False)]
        else:
            skip = {container_path.resolve(), eph_tmp.resolve(), out_tmp.resolve()}
            folder_entries, removable_dirs = collect_folder_entries(
                target, skip_paths=skip, extra_skip_names=extra_skip_names
            )

        with tarfile.open(
            fileobj=sink, mode="w:gz", compresslevel=GZIP_COMPRESS_LEVEL
        ) as tf:
            for abs_path, arcname, is_dir in folder_entries:
                ti = tf.gettarinfo(str(abs_path), arcname=arcname)
                catalog_entries.append(
                    {
                        "rel_path": arcname,
                        "is_dir": bool(is_dir),
                        "size_bytes": 0 if is_dir else int(ti.size),
                        "mtime_utc": datetime.fromtimestamp(
                            float(ti.mtime), timezone.utc
                        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                )
                if is_dir:
                    tf.addfile(ti)
                else:
                    with open(abs_path, "rb") as f_in:
                        tf.addfile(ti, fileobj=f_in)
                entry_count += 1

        manifest_sha256 = sink.finalize_stream()
        header = {
            "format": FORMAT_ID,
            "vault_id": vault_id,
            "created_utc": utc_now_iso(),
            "target_mode": target_mode,
            "kdf": {
                "alg": "Scrypt",
                "n": SCRYPT_N,
                "r": SCRYPT_R,
                "p": SCRYPT_P,
                "salt_b64": base64.b64encode(kdf_salt).decode("ascii"),
            },
            "cipher": "AES-256-GCM",
            "chunk_size": CHUNK_SIZE,
            "chunk_count": sink.chunk_count,
            "entry_count": entry_count,
            "manifest_sha256": manifest_sha256,
            "recovery_wrap": recovery_wrap,
        }
        if record_id:
            header["record_id"] = record_id
        if vault_label:
            header["vault_label"] = vault_label
        header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if len(header_bytes) > MAX_HEADER_BYTES:
            raise ValidationError("Container header exceeds 1 MiB limit.")
        header_sha256 = hashlib.sha256(header_bytes).digest()

        with open(out_tmp, "wb") as out_fh:
            out_fh.write(CONTAINER_MAGIC)
            out_fh.write(struct.pack(">I", len(header_bytes)))
            out_fh.write(header_bytes)
            for idx, pt_chunk in enumerate(sink.iter_decrypted_chunks()):
                is_last = idx == sink.chunk_count - 1
                aad = build_chunk_aad(header_sha256, idx, is_last)
                nonce, ct = encrypt_chunk(dek, pt_chunk, aad)
                out_fh.write(nonce)
                out_fh.write(struct.pack(">I", len(ct)))
                out_fh.write(ct)
            out_fh.flush()
            os.fsync(out_fh.fileno())

        os.replace(out_tmp, container_path)
    finally:
        sink.cleanup()
        if out_tmp.exists():
            try:
                out_tmp.unlink()
            except OSError:
                pass

    # 100% decrypt-and-hash self-verification BEFORE deleting any plaintext
    verify_container_with_dek(container_path, dek)

    if not keep_plaintext:
        if is_file:
            _clear_readonly_and_remove(target)
        else:
            for abs_path, _arcname, is_dir in folder_entries:
                if not is_dir and abs_path.exists():
                    _clear_readonly_and_remove(abs_path)
            for dir_path in removable_dirs:
                if dir_path.exists() and not any(dir_path.iterdir()):
                    _clear_readonly_and_remove(dir_path)

    return {**header, "_file_catalog": catalog_entries}


def verify_container_with_dek(container_path: Path, dek: bytes | bytearray) -> dict[str, Any]:
    """Verify every chunk AES-256-GCM tag, EOF, manifest SHA-256, and Tar-Slip safety."""
    header, header_sha256, payload_offset = read_container_header(container_path)
    dummy_root = Path.cwd() / "__verify_root__"
    with open(container_path, "rb") as fh:
        fh.seek(payload_offset)
        reader = _ContainerChunkReader(fh, dek, header, header_sha256)
        try:
            with tarfile.open(fileobj=io.BufferedReader(reader), mode="r|gz") as tf:
                for member in tf:
                    validate_tar_member_safe(member, dummy_root)
                    if member.isreg():
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            while extracted.read(65536):
                                pass
        except tarfile.TarError as exc:
            raise TamperError(f"Corrupted tar.gz payload inside container: {exc}") from exc
        reader.drain_and_verify()
    return header


def _matches_only_paths(member_name: str, wanted: set[str] | None) -> bool:
    if wanted is None:
        return True
    norm = PurePosixPath(member_name.lstrip("/")).as_posix().strip("/")
    if not norm or norm == ".":
        return False
    if norm in wanted:
        return True
    for w in wanted:
        if norm.startswith(w + "/") or w.startswith(norm + "/"):
            return True
    return False


def unseal_container_to_dest(
    *,
    container_path: Path,
    dest_dir: Path,
    dek: bytes | bytearray,
    keep_vault: bool = False,
    pre_promote_hook: Callable[[], None] | None = None,
    only_paths: set[str] | None = None,
) -> tuple[dict[str, Any], Path]:
    """Verify, decrypt, and safely extract a VLSVLT01 container (or selected paths) to dest."""
    header, header_sha256, payload_offset = read_container_header(container_path)
    target_mode = header.get("target_mode", "folder")
    normalized_only: set[str] | None = None
    if only_paths is not None:
        normalized_only = {
            PurePosixPath(p.replace("\\", "/").lstrip("/")).as_posix().strip("/")
            for p in only_paths
            if p and p.strip()
        }
        if not normalized_only:
            raise ValidationError("No file paths were specified for selective restore.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    staging = dest_dir.parent / f".slk_unpack_{os.getpid()}_{container_path.stem}"
    if staging.exists():
        _rmtree_force(staging)
    staging.mkdir(parents=True, exist_ok=True)

    extracted_names: list[str] = []
    dir_mtimes: list[tuple[Path, float]] = []

    try:
        with open(container_path, "rb") as fh:
            fh.seek(payload_offset)
            reader = _ContainerChunkReader(fh, dek, header, header_sha256)
            try:
                with tarfile.open(fileobj=io.BufferedReader(reader), mode="r|gz") as tf:
                    for member in tf:
                        target = validate_tar_member_safe(member, staging)
                        if target == staging.resolve():
                            continue
                        wanted = _matches_only_paths(member.name, normalized_only)
                        if member.isdir():
                            if wanted:
                                target.mkdir(parents=True, exist_ok=True)
                                dir_mtimes.append((target, float(member.mtime)))
                                extracted_names.append(member.name)
                        elif member.isreg():
                            src_f = tf.extractfile(member)
                            if src_f is None:
                                raise TamperError(f"Missing file stream for member {member.name!r}")
                            if wanted:
                                target.parent.mkdir(parents=True, exist_ok=True)
                                with open(target, "wb") as dst_f:
                                    shutil.copyfileobj(src_f, dst_f, length=65536)
                                try:
                                    os.utime(target, (member.mtime, member.mtime))
                                except OSError:
                                    pass
                                if member.mode & stat.S_IWRITE == 0 and os.name == "nt":
                                    try:
                                        os.chmod(target, stat.S_IREAD)
                                    except OSError:
                                        pass
                                extracted_names.append(member.name)
                            else:
                                # Drain unrequested entry cleanly; GCM tags checked below
                                while src_f.read(65536):
                                    pass
            except tarfile.TarError as exc:
                raise TamperError(f"Corrupted tar.gz stream during unlock: {exc}") from exc
            reader.drain_and_verify()

        if normalized_only is not None and not extracted_names:
            raise ValidationError("None of the requested files were found inside the snapshot.")

        for d_path, mtime in reversed(dir_mtimes):
            try:
                os.utime(d_path, (mtime, mtime))
            except OSError:
                pass

        if pre_promote_hook is not None:
            pre_promote_hook()

        # Promote verified files from staging into final dest_dir
        if target_mode == "file":
            if len(extracted_names) != 1:
                raise TamperError("Single-file container must contain exactly one entry.")
            staged_file = staging / extracted_names[0]
            final_path = dest_dir / Path(extracted_names[0]).name
            if final_path.exists():
                raise ValidationError(
                    f"Destination file already exists and was not overwritten: {final_path}"
                )
            os.replace(staged_file, final_path)
            restored_target = final_path
        else:
            for item in staging.iterdir():
                dst_item = dest_dir / item.name
                _merge_move(item, dst_item)
            restored_target = dest_dir
    finally:
        if staging.exists():
            _rmtree_force(staging)

    if not keep_vault:
        _clear_readonly_and_remove(container_path)
        readme = container_path.parent / LOCKED_README_NAME
        if readme.is_file():
            _clear_readonly_and_remove(readme)
        shortcut = container_path.parent / SHORTCUT_NAME
        if shortcut.is_file():
            _clear_readonly_and_remove(shortcut)

    return header, restored_target


def rewrap_container_recovery_wrap(
    container_path: Path,
    *,
    passphrase_bytes: bytes | bytearray,
    vault_pepper: bytes | bytearray,
    expected_vault_id: str,
    new_recovery_wrap: dict[str, Any],
) -> dict[str, Any]:
    """Stream re-encrypt chunks in RAM with updated recovery_wrap header (zero plaintext on disk)."""
    c_path = container_path.resolve()
    header, old_header_sha256, payload_offset = read_container_header(c_path)
    vid = str(header["vault_id"])
    if vid != expected_vault_id:
        raise ValidationError(
            f"Container vault_id mismatch: expected {expected_vault_id}, got {vid}."
        )

    kdf = header["kdf"]
    salt = base64.b64decode(kdf["salt_b64"].encode("ascii"))
    chunk_count = int(header["chunk_count"])
    if chunk_count <= 0:
        raise TamperError("Container header declares invalid chunk_count <= 0.")
    expected_sha = str(header["manifest_sha256"])

    new_header = {**header, "recovery_wrap": new_recovery_wrap}
    new_header_bytes = json.dumps(new_header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(new_header_bytes) > MAX_HEADER_BYTES:
        raise ValidationError("Updated container header exceeds 1 MiB limit.")
    new_header_sha256 = hashlib.sha256(new_header_bytes).digest()

    container_guarded = has_delete_guard(c_path)
    parent_dir = c_path.parent
    parent_guarded = has_delete_guard(parent_dir)
    out_tmp = c_path.with_name(f".{c_path.name}.{os.getpid()}.rewrap.tmp")
    pass_key: bytearray | None = None
    dek: bytearray | None = None
    stream_hasher = hashlib.sha256()
    file_hasher = hashlib.sha256()
    unprotected_for_write = False

    try:
        pass_key = derive_pass_key(
            passphrase_bytes,
            salt,
            n=int(kdf["n"]),
            r=int(kdf["r"]),
            p=int(kdf["p"]),
        )
        dek = derive_dek(pass_key, vault_pepper, salt, vid)

        # Authenticate chunk 0 in RAM BEFORE altering any ACLs or creating temporary files.
        with open(c_path, "rb") as probe_fh:
            probe_fh.seek(payload_offset)
            nonce0 = _read_exact(probe_fh, NONCE_LEN, "chunk 0 nonce")
            ct0_len = struct.unpack(">I", _read_exact(probe_fh, 4, "chunk 0 length"))[0]
            max_ct = int(header.get("chunk_size", CHUNK_SIZE)) + 1024
            if ct0_len < 16 or ct0_len > max_ct:
                raise TamperError(f"Invalid ciphertext length {ct0_len} at chunk 0.")
            ct0 = _read_exact(probe_fh, ct0_len, "chunk 0 payload")
            aad0 = build_chunk_aad(old_header_sha256, 0, chunk_count == 1)
            try:
                decrypt_chunk(dek, nonce0, ct0, aad0)
            except InvalidTag as exc:
                raise TamperError(
                    "Authentication failed at chunk 0 (wrong passphrase or tampered container)."
                ) from exc

        if container_guarded or parent_guarded:
            unprotect_locked_path(c_path, folder_path=parent_dir if parent_guarded else None)
            unprotected_for_write = True
        else:
            _clear_readonly_and_remove_ro_only(c_path)

        with open(c_path, "rb") as in_fh, open(out_tmp, "wb") as out_fh:
            in_fh.seek(payload_offset)
            out_fh.write(CONTAINER_MAGIC)
            file_hasher.update(CONTAINER_MAGIC)
            raw_hlen = struct.pack(">I", len(new_header_bytes))
            out_fh.write(raw_hlen)
            file_hasher.update(raw_hlen)
            out_fh.write(new_header_bytes)
            file_hasher.update(new_header_bytes)

            for idx in range(chunk_count):
                is_last = idx == chunk_count - 1
                nonce_old = _read_exact(in_fh, NONCE_LEN, f"chunk {idx} nonce")
                raw_len = _read_exact(in_fh, 4, f"chunk {idx} length")
                ct_len = struct.unpack(">I", raw_len)[0]
                if ct_len < 16 or ct_len > max_ct:
                    raise TamperError(f"Invalid ciphertext length {ct_len} at chunk {idx}.")
                ct_old = _read_exact(in_fh, ct_len, f"chunk {idx} payload")

                aad_old = build_chunk_aad(old_header_sha256, idx, is_last)
                try:
                    pt = decrypt_chunk(dek, nonce_old, ct_old, aad_old)
                except InvalidTag as exc:
                    raise TamperError(
                        f"Authentication failed at chunk {idx} (wrong passphrase or tampered container)."
                    ) from exc

                stream_hasher.update(pt)
                aad_new = build_chunk_aad(new_header_sha256, idx, is_last)
                nonce_new, ct_new = encrypt_chunk(dek, pt, aad_new)
                raw_new_len = struct.pack(">I", len(ct_new))
                out_fh.write(nonce_new)
                out_fh.write(raw_new_len)
                out_fh.write(ct_new)
                file_hasher.update(nonce_new)
                file_hasher.update(raw_new_len)
                file_hasher.update(ct_new)

            if in_fh.read(1) != b"":
                raise TamperError("Container has unexpected trailing data after final chunk.")
            if stream_hasher.hexdigest() != expected_sha:
                raise TamperError("Manifest SHA-256 mismatch while re-wrapping recovery header.")

            out_fh.flush()
            os.fsync(out_fh.fileno())

        # Verify every new chunk tag, EOF, and stream hash BEFORE replacing original container.
        verify_container_with_dek(out_tmp, dek)
        os.replace(out_tmp, c_path)

        return {
            "container_path": str(c_path),
            "size_bytes": int(c_path.stat().st_size),
            "sha256": file_hasher.hexdigest(),
        }
    finally:
        zero_bytearray(pass_key)
        zero_bytearray(dek)
        if out_tmp.exists():
            try:
                out_tmp.unlink()
            except OSError:
                pass
        if unprotected_for_write and (container_guarded or parent_guarded):
            protect_locked_path(c_path, folder_path=parent_dir if parent_guarded else None)


def _clear_readonly_and_remove_ro_only(path: Path) -> None:
    if path.exists():
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass


def _merge_move(src: Path, dst: Path) -> None:
    """Move staged directory/file into destination, merging directories cleanly."""
    if not dst.exists():
        shutil.move(str(src), str(dst))
        return
    if src.is_dir() and dst.is_dir():
        for child in src.iterdir():
            _merge_move(child, dst / child.name)
        src.rmdir()
    else:
        raise ValidationError(
            f"Destination path already exists and was not overwritten: {dst}"
        )
