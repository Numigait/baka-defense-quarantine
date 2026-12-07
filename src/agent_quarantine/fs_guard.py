"""Fail-closed filesystem confinement and bounded I/O guards.

Protects quarantine pipelines against:
- Path traversal (`..`), UNC/network paths, drive-relative paths, and NTFS ADS (`:`).
- Windows reserved device names (`CON`, `NUL`, `COM1..9`, `LPT1..9`, etc.).
- POSIX symlinks and Windows symlinks / NTFS reparse points / junctions on all ancestors and targets.
- Hardlink aliasing (`st_nlink > 1`) and TOCTOU races via `(st_dev, st_ino)` + `O_NOFOLLOW`.
- Unbounded reads, duplicate JSON keys, and non-standard JSON constants (`NaN`, `Infinity`).
- Partial writes via `O_EXCL` temporary files, `fsync`, and atomic `os.replace`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from typing import Any, Callable

FILE_ATTRIBUTE_REPARSE_POINT: int = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CLOCK$",
        "CONIN$",
        "CONOUT$",
        "COM\u00b9",
        "COM\u00b2",
        "COM\u00b3",
        "LPT\u00b9",
        "LPT\u00b2",
        "LPT\u00b3",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
    }
)

SAFE_JSON_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}\.json$", re.ASCII)


class QuarantineError(Exception):
    """Fail-closed confinement, validation, or integrity error."""


class DuplicateKeyError(ValueError):
    """Raised when a JSON object contains duplicate keys."""


def has_windows_reserved_name(segment: str) -> bool:
    """Return True if a path segment matches a Windows reserved device name."""
    cleaned = segment.rstrip(" .")
    if not cleaned:
        return False
    stem = cleaned.split(".", 1)[0].rstrip(" ").upper()
    return stem in WINDOWS_RESERVED_NAMES


def is_reparse_or_symlink(
    path: str,
    *,
    lstat_fn: Callable[[str], Any] = os.lstat,
    islink_fn: Callable[[str], bool] = os.path.islink,
) -> bool:
    """Detect POSIX/Windows symlinks and NTFS reparse points (0x400)."""
    if islink_fn(path):
        return True
    st = lstat_fn(path)
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    if file_attrs & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    reparse_tag = getattr(st, "st_reparse_tag", 0)
    if reparse_tag != 0:
        return True
    return False


def is_within_root(real_root: str, candidate: str) -> bool:
    """Return True if `candidate` is equal to or strictly inside `real_root`."""
    try:
        common = os.path.commonpath([real_root, candidate])
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(real_root)


def _check_ancestors_no_reparse(
    abs_path: str,
    *,
    lstat_fn: Callable[[str], Any],
    islink_fn: Callable[[str], bool],
    error_code: str,
) -> None:
    chain: list[str] = []
    cur = abs_path
    while True:
        chain.append(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    for ancestor in reversed(chain):
        if not os.path.lexists(ancestor):
            raise QuarantineError("quarantine_root_not_found")
        if is_reparse_or_symlink(ancestor, lstat_fn=lstat_fn, islink_fn=islink_fn):
            raise QuarantineError(error_code)


def validate_raw_path_syntax(path: str) -> None:
    """Reject syntactically dangerous paths before touching the filesystem."""
    if not isinstance(path, str) or not path or "\x00" in path:
        raise QuarantineError("invalid_path")
    if path.startswith(("\\\\", "//", "/\\", "\\/")):
        raise QuarantineError("unc_path_forbidden")
    drive, tail = os.path.splitdrive(path)
    if drive and not tail.startswith(("\\", "/")):
        raise QuarantineError("drive_relative_path_forbidden")
    if ":" in tail:
        raise QuarantineError("alternate_data_stream_forbidden")
    raw_parts = [p for p in re.split(r"[\\/]+", tail) if p]
    if ".." in raw_parts:
        raise QuarantineError("path_traversal_forbidden")
    for seg in raw_parts:
        if has_windows_reserved_name(seg):
            raise QuarantineError("reserved_device_name_forbidden")


def validate_confined_path(
    path: str,
    root: str,
    *,
    must_exist: bool = True,
    allow_equal: bool = False,
    lstat_fn: Callable[[str], Any] = os.lstat,
    islink_fn: Callable[[str], bool] = os.path.islink,
) -> str:
    """Validate that `path` remains strictly confined inside `root` without symlinks or junctions."""
    if not isinstance(root, str) or not root or "\x00" in root:
        raise QuarantineError("invalid_quarantine_root")
    validate_raw_path_syntax(root)
    validate_raw_path_syntax(path)

    abs_root = os.path.abspath(root)
    _check_ancestors_no_reparse(
        abs_root,
        lstat_fn=lstat_fn,
        islink_fn=islink_fn,
        error_code="quarantine_root_reparse_forbidden",
    )
    real_root = os.path.realpath(abs_root)
    if os.path.normcase(real_root) != os.path.normcase(abs_root):
        # Allow Windows 8.3 short-name expansion (e.g. RUNNER~1 -> runneradmin) only when
        # both paths resolve to the exact same directory inode with zero reparse ancestors.
        same_physical_dir = False
        if os.name == "nt":
            try:
                st_abs = lstat_fn(abs_root)
                st_real = lstat_fn(real_root)
                if (
                    (getattr(st_abs, "st_ino", 0) != 0 or getattr(st_real, "st_ino", 0) != 0)
                    and (st_abs.st_dev, st_abs.st_ino) == (st_real.st_dev, st_real.st_ino)
                ):
                    _check_ancestors_no_reparse(
                        real_root,
                        lstat_fn=lstat_fn,
                        islink_fn=islink_fn,
                        error_code="quarantine_root_reparse_forbidden",
                    )
                    same_physical_dir = True
            except OSError:
                same_physical_dir = False
        if not same_physical_dir:
            raise QuarantineError("quarantine_root_reparse_forbidden")
    if not os.path.isdir(real_root):
        raise QuarantineError("quarantine_root_not_found")

    abs_candidate = os.path.abspath(path)
    if (
        os.name == "nt"
        and os.path.normcase(real_root) != os.path.normcase(abs_root)
        and is_within_root(abs_root, abs_candidate)
    ):
        rel_from_short = os.path.relpath(abs_candidate, abs_root)
        abs_candidate = (
            real_root if rel_from_short == "." else os.path.join(real_root, rel_from_short)
        )
    if not is_within_root(real_root, abs_candidate):
        raise QuarantineError("path_outside_quarantine")

    rel = os.path.relpath(abs_candidate, real_root)
    cur = real_root
    if rel != ".":
        for segment in rel.split(os.sep):
            if has_windows_reserved_name(segment):
                raise QuarantineError("reserved_device_name_forbidden")
            cur = os.path.join(cur, segment)
            if os.path.lexists(cur):
                if is_reparse_or_symlink(cur, lstat_fn=lstat_fn, islink_fn=islink_fn):
                    raise QuarantineError("reparse_or_symlink_detected")
            else:
                if must_exist:
                    raise QuarantineError("path_not_found")
                break

    real_target = os.path.realpath(abs_candidate)
    if not is_within_root(real_root, real_target):
        raise QuarantineError("escape_after_resolution")

    if not allow_equal and os.path.normcase(real_target) == os.path.normcase(real_root):
        raise QuarantineError("path_equals_root_forbidden")

    if must_exist and not os.path.lexists(real_target):
        raise QuarantineError("path_not_found")

    if os.path.lexists(real_target) and is_reparse_or_symlink(
        real_target, lstat_fn=lstat_fn, islink_fn=islink_fn
    ):
        raise QuarantineError("reparse_or_symlink_detected")

    return real_target


def ensure_confined_dir(
    target_dir: str,
    root: str,
    *,
    lstat_fn: Callable[[str], Any] = os.lstat,
    islink_fn: Callable[[str], bool] = os.path.islink,
) -> str:
    """Create a directory segment-by-segment inside `root`, verifying each component."""
    safe_target = validate_confined_path(
        target_dir,
        root=root,
        must_exist=False,
        lstat_fn=lstat_fn,
        islink_fn=islink_fn,
    )
    real_root = os.path.realpath(os.path.abspath(root))
    rel = os.path.relpath(safe_target, real_root)
    cur = real_root
    if rel != ".":
        for seg in rel.split(os.sep):
            if has_windows_reserved_name(seg):
                raise QuarantineError("reserved_device_name_forbidden")
            cur = os.path.join(cur, seg)
            if os.path.lexists(cur):
                if is_reparse_or_symlink(cur, lstat_fn=lstat_fn, islink_fn=islink_fn):
                    raise QuarantineError("reparse_or_symlink_detected")
                if not stat.S_ISDIR(lstat_fn(cur).st_mode):
                    raise QuarantineError("output_dir_not_a_directory")
            else:
                os.mkdir(cur)
                if is_reparse_or_symlink(cur, lstat_fn=lstat_fn, islink_fn=islink_fn) or not stat.S_ISDIR(
                    lstat_fn(cur).st_mode
                ):
                    raise QuarantineError("reparse_or_symlink_detected")
    final_dir = validate_confined_path(
        safe_target,
        root=root,
        must_exist=True,
        lstat_fn=lstat_fn,
        islink_fn=islink_fn,
    )
    if not os.path.isdir(final_dir):
        raise QuarantineError("output_dir_not_a_directory")
    return final_dir


def strict_json_loads(text: str) -> Any:
    """Parse JSON while rejecting duplicate keys and NaN/Infinity constants."""

    def _reject_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise DuplicateKeyError("duplicate_json_keys")
            obj[k] = v
        return obj

    def _reject_constants(val: str) -> Any:
        raise ValueError(f"forbidden_json_constant:{val}")

    return json.loads(
        text,
        object_pairs_hook=_reject_dup_keys,
        parse_constant=_reject_constants,
    )


def read_regular_file_bounded(
    path: str,
    max_bytes: int,
    *,
    lstat_fn: Callable[[str], Any] = os.lstat,
    islink_fn: Callable[[str], bool] = os.path.islink,
) -> tuple[bytes, str]:
    """Read a regular file with hardlink, symlink/reparse, size, and TOCTOU checks."""
    if is_reparse_or_symlink(path, lstat_fn=lstat_fn, islink_fn=islink_fn):
        raise QuarantineError("symlink_or_reparse_detected")
    st_pre = lstat_fn(path)
    if not stat.S_ISREG(st_pre.st_mode):
        raise QuarantineError("non_regular_file")
    if st_pre.st_nlink > 1:
        raise QuarantineError("hardlink_forbidden")
    if st_pre.st_size > max_bytes:
        raise QuarantineError("file_size_limit_exceeded")

    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK

    fd = os.open(path, flags)
    try:
        st_fd = os.fstat(fd)
        if not stat.S_ISREG(st_fd.st_mode):
            raise QuarantineError("non_regular_file")
        if st_fd.st_nlink > 1:
            raise QuarantineError("hardlink_forbidden")
        if st_fd.st_size > max_bytes:
            raise QuarantineError("file_size_limit_exceeded")
        if (st_pre.st_ino != 0 or st_fd.st_ino != 0) and (
            (st_pre.st_dev, st_pre.st_ino) != (st_fd.st_dev, st_fd.st_ino)
        ):
            raise QuarantineError("toctou_file_modified")
        if is_reparse_or_symlink(path, lstat_fn=lstat_fn, islink_fn=islink_fn):
            raise QuarantineError("symlink_or_reparse_detected")

        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    if len(raw) > max_bytes:
        raise QuarantineError("file_size_limit_exceeded")

    return raw, hashlib.sha256(raw).hexdigest()


def atomic_write_bytes(
    target_path: str,
    data: bytes,
    output_dir: str,
    quarantine_root: str,
) -> None:
    """Atomically write `data` to `target_path` strictly inside `output_dir` and `quarantine_root`."""
    safe_out = validate_confined_path(
        output_dir, root=quarantine_root, must_exist=True
    )
    if not os.path.isdir(safe_out):
        raise QuarantineError("output_dir_not_a_directory")

    safe_target = validate_confined_path(
        target_path, root=quarantine_root, must_exist=False
    )
    if not is_within_root(safe_out, safe_target) or os.path.normcase(safe_target) == os.path.normcase(
        safe_out
    ):
        raise QuarantineError("output_target_outside_output_dir")

    if os.path.lexists(safe_target):
        if is_reparse_or_symlink(safe_target):
            raise QuarantineError("output_target_reparse_forbidden")
        if not stat.S_ISREG(os.lstat(safe_target).st_mode):
            raise QuarantineError("output_target_non_regular")

    tmp_name = f".tmp_{secrets.token_hex(8)}.part"
    tmp_path = os.path.join(safe_out, tmp_name)
    fd = -1
    created = False
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        fd = os.open(tmp_path, flags, 0o600)
        created = True
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("incomplete_write")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1

        if os.path.lexists(safe_target) and is_reparse_or_symlink(safe_target):
            raise QuarantineError("output_target_reparse_toctou")
        os.replace(tmp_path, safe_target)
        created = False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if created and os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def is_valid_input_filename(name: str) -> tuple[bool, str | None]:
    """Validate an input filename under fail-closed ASCII and Windows device rules."""
    if not name.lower().endswith(".json"):
        return False, "non_json_extension"
    if name.startswith(".") or ".." in name:
        return False, "invalid_filename"
    if has_windows_reserved_name(name):
        return False, "reserved_device_name_forbidden"
    if not SAFE_JSON_FILENAME_RE.fullmatch(name):
        return False, "invalid_filename"
    return True, None
