"""Read-only filesystem enumeration and bounded safe byte capture (Section 4.1 / 5.1).

Supports scanning ANY regular file format (reads raw binary bytes; no extension
exclusions). Enforces fixed read-only safety guards:
- Rejects a selected target that is itself a symbolic link.
- Never traverses symbolic links to directories (`followlinks=False`).
- Skips symbolic links and non-regular special files (`SKIPPED_POLICY`).
- Uses POSIX `os.open` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` where supported,
  followed by `fstat` / `S_ISREG` and `(st_dev, st_ino)` verification.
- Reads in bounded chunks up to `max_bytes + 1`; skips oversized files
  (`SKIPPED_SIZE_LIMIT`) instead of matching a truncated whole-file buffer.
- Compares pre-read and post-read `fstat` metadata to detect mid-read file
  modification/replacement (`CHANGED_DURING_READ`).
- Computes SHA-256 on the exact captured bytes.
- Records unreadable directories separately as `TraversalError`.
"""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List, Optional, Tuple, Union

from app.models import FileOutcome, TraversalError


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_display_path(raw_path: str, base_root: Optional[Path]) -> str:
    """Return a clean relative display path (or filename) escaped for safe rendering."""
    try:
        p = Path(raw_path)
        if base_root is not None:
            try:
                rel = p.relative_to(base_root)
                text = str(rel)
                if text and text != ".":
                    return text
            except ValueError:
                pass
        return p.name or raw_path
    except Exception:
        return raw_path


def _path_bytes_hex(raw_path: str) -> Optional[str]:
    try:
        return os.fsencode(raw_path).hex()
    except Exception:
        return None


@dataclass(frozen=True)
class ScanCandidate:
    """Single filesystem entry discovered during incremental enumeration."""

    full_path: str
    display_path: str
    path_bytes_hex: Optional[str]


@dataclass(frozen=True)
class CapturedFile:
    """Result of bounded read-only capture for a single candidate file."""

    display_path: str
    path_bytes_hex: Optional[str]
    eligible: bool
    outcome_override: Optional[FileOutcome] = None
    data: Optional[bytes] = None
    byte_count: Optional[int] = None
    sha256: Optional[str] = None
    warnings: Tuple[str, ...] = ()
    error_detail: Optional[str] = None


class TargetValidationError(ValueError):
    """Raised when the user-selected scan target fails initial validation."""


class FileEnumerator:
    """Incremental, read-only filesystem enumerator and bounded file capturer."""

    READ_CHUNK_BYTES = 65536

    def validate_target(self, target_path: str) -> Path:
        """Validate that the selected scan target exists and is not a symbolic link."""
        raw = (target_path or "").strip()
        if not raw:
            raise TargetValidationError("Scan target path must not be empty.")
        path = Path(raw).expanduser()
        try:
            st = os.lstat(str(path))
        except FileNotFoundError as exc:
            raise TargetValidationError(f"Target path does not exist: {path}") from exc
        except OSError as exc:
            raise TargetValidationError(f"Cannot inspect target path '{path}': {exc}") from exc

        if stat.S_ISLNK(st.st_mode):
            raise TargetValidationError(
                f"Selected target '{path}' is a symbolic link; policy rejects symlink targets."
            )
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise TargetValidationError(
                f"Selected target '{path}' is a special file (FIFO/device/socket); only regular files or directories are allowed."
            )
        return path

    def walk_incrementally(
        self,
        target: Path,
    ) -> Iterator[Union[ScanCandidate, TraversalError]]:
        """Yield `ScanCandidate` or `TraversalError` incrementally without following symlinks."""
        st = os.lstat(str(target))
        if stat.S_ISREG(st.st_mode):
            full = str(target)
            yield ScanCandidate(
                full_path=full,
                display_path=target.name or full,
                path_bytes_hex=_path_bytes_hex(full),
            )
            return

        if not stat.S_ISDIR(st.st_mode):
            full = str(target)
            yield ScanCandidate(
                full_path=full,
                display_path=target.name or full,
                path_bytes_hex=_path_bytes_hex(full),
            )
            return

        # Depth-first iterative stack using os.scandir() for clean error isolation
        # and zero symlink recursion.
        stack: List[str] = [str(target)]
        while stack:
            current_dir = stack.pop()
            try:
                with os.scandir(current_dir) as it:
                    entries = sorted(list(it), key=lambda e: e.name)
            except OSError as exc:
                yield TraversalError(
                    display_path=_safe_display_path(current_dir, target),
                    path_bytes_hex=_path_bytes_hex(current_dir),
                    error_message=f"{type(exc).__name__}: {exc}",
                    timestamp=_utc_now_iso(),
                )
                continue

            subdirs: List[str] = []
            for entry in entries:
                entry_path = entry.path
                disp = _safe_display_path(entry_path, target)
                hex_bytes = _path_bytes_hex(entry_path)
                try:
                    entry_st = os.lstat(entry_path)
                except OSError:
                    # Let capture_bounded record an explicit READ_ERROR FileResult.
                    yield ScanCandidate(
                        full_path=entry_path,
                        display_path=disp,
                        path_bytes_hex=hex_bytes,
                    )
                    continue

                mode = entry_st.st_mode
                if stat.S_ISLNK(mode):
                    # Emit candidate so capture_bounded records SKIPPED_POLICY explicitly.
                    yield ScanCandidate(
                        full_path=entry_path,
                        display_path=disp,
                        path_bytes_hex=hex_bytes,
                    )
                elif stat.S_ISDIR(mode):
                    subdirs.append(entry_path)
                else:
                    # Regular file OR special file (captured/skipped explicitly).
                    yield ScanCandidate(
                        full_path=entry_path,
                        display_path=disp,
                        path_bytes_hex=hex_bytes,
                    )

            # Push subdirs in reverse so alphabetical order is preserved.
            for sub in reversed(subdirs):
                stack.append(sub)

    def capture_bounded(self, candidate: ScanCandidate, max_bytes: int) -> CapturedFile:
        """Safely inspect and capture up to `max_bytes` bytes of a candidate file."""
        path = candidate.full_path
        try:
            lstat_info = os.lstat(path)
        except OSError as exc:
            return CapturedFile(
                display_path=candidate.display_path,
                path_bytes_hex=candidate.path_bytes_hex,
                eligible=False,
                outcome_override=FileOutcome.READ_ERROR,
                error_detail=f"{type(exc).__name__}: {exc}",
            )

        if stat.S_ISLNK(lstat_info.st_mode):
            return CapturedFile(
                display_path=candidate.display_path,
                path_bytes_hex=candidate.path_bytes_hex,
                eligible=False,
                outcome_override=FileOutcome.SKIPPED_POLICY,
                warnings=("Symbolic link skipped by fixed read-only traversal policy.",),
                error_detail="Policy skips symbolic links and special files.",
            )

        if not stat.S_ISREG(lstat_info.st_mode):
            return CapturedFile(
                display_path=candidate.display_path,
                path_bytes_hex=candidate.path_bytes_hex,
                eligible=False,
                outcome_override=FileOutcome.SKIPPED_POLICY,
                warnings=("Special non-regular file skipped by read-only policy.",),
                error_detail="Policy skips FIFOs, sockets, devices, and non-regular files.",
            )

        if lstat_info.st_size > max_bytes:
            return CapturedFile(
                display_path=candidate.display_path,
                path_bytes_hex=candidate.path_bytes_hex,
                eligible=False,
                outcome_override=FileOutcome.SKIPPED_SIZE_LIMIT,
                byte_count=lstat_info.st_size,
                warnings=(f"File size ({lstat_info.st_size} B) exceeds configured max capture limit ({max_bytes} B).",),
                error_detail="File exceeds maxBytes limit; skipped instead of matching truncated bytes.",
            )

        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        if hasattr(os, "O_NONBLOCK"):
            flags |= os.O_NONBLOCK

        fd: Optional[int] = None
        try:
            fd = os.open(path, flags)
            pre_stat = os.fstat(fd)

            if not stat.S_ISREG(pre_stat.st_mode):
                return CapturedFile(
                    display_path=candidate.display_path,
                    path_bytes_hex=candidate.path_bytes_hex,
                    eligible=False,
                    outcome_override=FileOutcome.SKIPPED_POLICY,
                    warnings=("Opened descriptor is not a regular file; skipped.",),
                    error_detail="Descriptor failed S_ISREG verification.",
                )

            if (pre_stat.st_dev, pre_stat.st_ino) != (lstat_info.st_dev, lstat_info.st_ino):
                return CapturedFile(
                    display_path=candidate.display_path,
                    path_bytes_hex=candidate.path_bytes_hex,
                    eligible=False,
                    outcome_override=FileOutcome.CHANGED_DURING_READ,
                    byte_count=pre_stat.st_size,
                    warnings=("File identity (dev/inode) changed between lstat and open.",),
                    error_detail="Observed path replacement before capture; not treated as NO_MATCH.",
                )

            if pre_stat.st_size > max_bytes:
                return CapturedFile(
                    display_path=candidate.display_path,
                    path_bytes_hex=candidate.path_bytes_hex,
                    eligible=False,
                    outcome_override=FileOutcome.SKIPPED_SIZE_LIMIT,
                    byte_count=pre_stat.st_size,
                    warnings=(f"File size ({pre_stat.st_size} B) exceeds max capture limit ({max_bytes} B).",),
                    error_detail="File exceeds maxBytes limit; skipped instead of matching truncated bytes.",
                )

            # Bounded read loop up to max_bytes + 1.
            chunks: List[bytes] = []
            total = 0
            limit_plus_one = max_bytes + 1
            while total < limit_plus_one:
                to_read = min(self.READ_CHUNK_BYTES, limit_plus_one - total)
                chunk = os.read(fd, to_read)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)

            if total > max_bytes:
                return CapturedFile(
                    display_path=candidate.display_path,
                    path_bytes_hex=candidate.path_bytes_hex,
                    eligible=False,
                    outcome_override=FileOutcome.SKIPPED_SIZE_LIMIT,
                    byte_count=total,
                    warnings=(f"File grew past configured max capture limit ({max_bytes} B) while reading.",),
                    error_detail="File exceeded maxBytes during bounded capture.",
                )

            post_stat = os.fstat(fd)
            data = b"".join(chunks)

            # Verify pre/post metadata and captured byte length consistency.
            if (
                post_stat.st_dev != pre_stat.st_dev
                or post_stat.st_ino != pre_stat.st_ino
                or post_stat.st_size != pre_stat.st_size
                or post_stat.st_mtime_ns != pre_stat.st_mtime_ns
                or len(data) != post_stat.st_size
            ):
                return CapturedFile(
                    display_path=candidate.display_path,
                    path_bytes_hex=candidate.path_bytes_hex,
                    eligible=False,
                    outcome_override=FileOutcome.CHANGED_DURING_READ,
                    byte_count=len(data),
                    warnings=("File metadata or size changed during bounded capture.",),
                    error_detail="Observed modification during read; not treated as NO_MATCH.",
                )

            digest = hashlib.sha256(data).hexdigest()
            return CapturedFile(
                display_path=candidate.display_path,
                path_bytes_hex=candidate.path_bytes_hex,
                eligible=True,
                data=data,
                byte_count=len(data),
                sha256=digest,
            )
        except OSError as exc:
            # ELOOP indicates O_NOFOLLOW caught a symlink race.
            if getattr(exc, "errno", None) == getattr(os, "ELOOP", -1):
                return CapturedFile(
                    display_path=candidate.display_path,
                    path_bytes_hex=candidate.path_bytes_hex,
                    eligible=False,
                    outcome_override=FileOutcome.SKIPPED_POLICY,
                    warnings=("Symbolic link rejected by O_NOFOLLOW.",),
                    error_detail=str(exc),
                )
            return CapturedFile(
                display_path=candidate.display_path,
                path_bytes_hex=candidate.path_bytes_hex,
                eligible=False,
                outcome_override=FileOutcome.READ_ERROR,
                error_detail=f"{type(exc).__name__}: {exc}",
            )
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
