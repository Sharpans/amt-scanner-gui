"""Asynchronous read-only ScanController (Section 4.1 / 4.2 / 5.1, Block Diagram A).

Single owner of the scan lifecycle and terminal outcome (`COMPLETED`,
`CANCELLED`, or `FAILED`). Has ZERO dependency on local AI or `LocalModelAdapter`.
Communicates exclusively with the Tk main thread via a bounded scan event queue
and a separate one-item terminal queue.
"""

from __future__ import annotations

import hashlib
import os
import queue
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

from app.engine import RuleCompileError, RuleTimeoutError, YaraEngine
from app.files import FileEnumerator, TargetValidationError
from app.models import (
    FileOutcome,
    FileResult,
    ScanRequest,
    SessionState,
    TraversalError,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ScanController:
    """Runs a real read-only YARA file/directory scan on a background thread."""

    def __init__(
        self,
        request: ScanRequest,
        scan_event_queue: "queue.Queue[Tuple[str, object]]",
        terminal_queue: "queue.Queue[Tuple[SessionState, Optional[str]]]",
        *,
        enumerator: Optional[FileEnumerator] = None,
        engine: Optional[YaraEngine] = None,
    ) -> None:
        self._request = request
        self._scan_event_queue = scan_event_queue
        self._terminal_queue = terminal_queue
        self._enumerator = enumerator or FileEnumerator()
        self._engine = engine or YaraEngine()
        self._cancel_event = threading.Event()
        self._abort_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Start the background scan thread and return immediately."""
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self.run,
            name=f"amt-scan-{self._request.session_id}",
            daemon=True,
        )
        self._thread.start()

    def request_cancel(self) -> None:
        """Signal cooperative cancellation to stop enumerating/matching."""
        self._cancel_event.set()

    def abort_on_shutdown(self) -> None:
        """Signal immediate abandonment when the application window is closing."""
        self._cancel_event.set()
        self._abort_event.set()

    def join(self, timeout: Optional[float] = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def _put_event(self, kind: str, payload: object) -> bool:
        """Timed blocking put so produced events are never silently dropped while Tk drains."""
        while not self._abort_event.is_set():
            try:
                self._scan_event_queue.put((kind, payload), timeout=0.05)
                return True
            except queue.Full:
                continue
        return False

    def _publish_terminal(self, state: SessionState, fatal_error: Optional[str]) -> None:
        while not self._abort_event.is_set():
            try:
                self._terminal_queue.put((state, fatal_error), timeout=0.05)
                return
            except queue.Full:
                return

    def _capture_and_compile_rules(self) -> str:
        """Read trusted local rule source once as strict UTF-8, hash it, and compile."""
        rule_path = Path(self._request.rule_path).expanduser()
        try:
            st = os.lstat(str(rule_path))
        except FileNotFoundError as exc:
            raise RuleCompileError(f"Rule file does not exist: {rule_path}") from exc
        except OSError as exc:
            raise RuleCompileError(f"Cannot inspect rule file '{rule_path}': {exc}") from exc

        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise RuleCompileError(
                "Rule source must be a regular local file (symlinks and special files are rejected)."
            )

        try:
            raw_bytes = rule_path.read_bytes()
        except OSError as exc:
            raise RuleCompileError(f"Cannot read rule file '{rule_path}': {exc}") from exc

        try:
            source_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise RuleCompileError(f"Rule file is not valid UTF-8: {exc}") from exc

        rule_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        self._engine.compile_trusted(source_text)
        return rule_sha256

    def run(self) -> None:
        """Execute Block Diagram A scan lifecycle and emit exactly one terminal outcome."""
        terminal_state: SessionState = SessionState.FAILED
        fatal_error: Optional[str] = None
        result_seq = 0

        try:
            # 1. Validate target, capture/hash rules once, compile with includes=False.
            target_path = self._enumerator.validate_target(self._request.target)
            rule_sha256 = self._capture_and_compile_rules()

            self._put_event("rule_sha256", rule_sha256)
            self._put_event(
                "state",
                (SessionState.SCANNING, f"Scanning {target_path} ..."),
            )

            cancelled = False

            # 2. Incremental enumeration without link traversal.
            for item in self._enumerator.walk_incrementally(target_path):
                if isinstance(item, TraversalError):
                    self._put_event("traversal", item)
                    continue

                # Increment discovered before processing each candidate.
                self._put_event("discovered", item.display_path)

                if self._cancel_event.is_set():
                    cancelled = True
                    break

                # Capture bounded bytes safely without executing anything.
                captured = self._enumerator.capture_bounded(item, self._request.max_bytes)

                result_seq += 1
                result_id = f"res-{result_seq:04d}"

                if self._cancel_event.is_set():
                    cancelled_record = FileResult(
                        result_id=result_id,
                        display_path=captured.display_path,
                        path_bytes_hex=captured.path_bytes_hex,
                        status=FileOutcome.CANCELLED_BEFORE_SCAN,
                        byte_count=None,
                        timestamp=_utc_now_iso(),
                        warnings=("Cancellation requested before rule matching started.",),
                    )
                    self._put_event("file", cancelled_record)
                    cancelled = True
                    break

                if not captured.eligible or captured.data is None:
                    file_record = FileResult(
                        result_id=result_id,
                        display_path=captured.display_path,
                        path_bytes_hex=captured.path_bytes_hex,
                        status=captured.outcome_override or FileOutcome.READ_ERROR,
                        byte_count=captured.byte_count,
                        timestamp=_utc_now_iso(),
                        sha256=None,
                        rule_matches=(),
                        warnings=captured.warnings,
                        error_detail=captured.error_detail,
                    )
                    self._put_event("file", file_record)
                    continue

                # Match exact captured bytes, preserving warnings even across exceptions.
                warnings: List[str] = list(captured.warnings)
                try:
                    rule_matches = self._engine.match_bytes(
                        captured.data,
                        self._request.match_timeout_sec,
                        on_warning=warnings.append,
                    )
                    outcome = (
                        FileOutcome.YARA_MATCH if rule_matches else FileOutcome.NO_MATCH
                    )
                    err_detail: Optional[str] = None
                except RuleTimeoutError as exc:
                    rule_matches = ()
                    outcome = FileOutcome.RULE_TIMEOUT
                    warnings.append(
                        f"Rule matching exceeded configured {self._request.match_timeout_sec}s timeout."
                    )
                    err_detail = str(exc)
                except Exception as exc:
                    rule_matches = ()
                    outcome = FileOutcome.SCAN_ERROR
                    err_detail = f"{type(exc).__name__}: {exc}"

                file_record = FileResult(
                    result_id=result_id,
                    display_path=captured.display_path,
                    path_bytes_hex=captured.path_bytes_hex,
                    status=outcome,
                    byte_count=captured.byte_count,
                    timestamp=_utc_now_iso(),
                    sha256=captured.sha256,
                    rule_matches=rule_matches,
                    warnings=tuple(warnings),
                    error_detail=err_detail,
                )
                self._put_event("file", file_record)

            terminal_state = SessionState.CANCELLED if cancelled else SessionState.COMPLETED
            fatal_error = None
        except (TargetValidationError, RuleCompileError) as exc:
            terminal_state = SessionState.FAILED
            fatal_error = str(exc)
        except Exception as exc:
            terminal_state = SessionState.FAILED
            fatal_error = f"Unexpected scan error ({type(exc).__name__}): {exc}"
        finally:
            self._publish_terminal(terminal_state, fatal_error)
