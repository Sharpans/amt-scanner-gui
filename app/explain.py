"""Independent asynchronous ExplanationController (Section 4.1 / 4.2 / 5.2).

Coordinates at most ONE active optional AI explanation worker thread at a time,
completely decoupled from the YARA scanning lifecycle. Never touches Tkinter
widgets directly; delivers typed `ExplanationResult` objects via a callback
(typically pushing into `MainWindow._explanation_queue`).
"""

from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Callable, Optional

from app.local_model import LocalModelAdapter
from app.models import (
    EvidencePack,
    ExplanationResult,
    ExplanationStatus,
    LocalModelConfig,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ExplanationController:
    """Owns the lifecycle of at most one background explanation worker and its deadline."""

    def __init__(
        self,
        adapter_factory: Optional[Callable[[LocalModelConfig], LocalModelAdapter]] = None,
    ) -> None:
        self._adapter_factory: Callable[[LocalModelConfig], LocalModelAdapter] = (
            adapter_factory or LocalModelAdapter
        )
        self._lock = threading.Lock()
        self._active_request_id: Optional[str] = None
        self._active_thread: Optional[threading.Thread] = None
        self._cancel_event: Optional[threading.Event] = None
        self._active_adapter: Optional[LocalModelAdapter] = None

    @property
    def is_active(self) -> bool:
        with self._lock:
            return self._active_request_id is not None

    @property
    def active_request_id(self) -> Optional[str]:
        with self._lock:
            return self._active_request_id

    def start(
        self,
        pack: EvidencePack,
        config: LocalModelConfig,
        on_result: Callable[[ExplanationResult], None],
    ) -> bool:
        """Start an asynchronous explanation worker for `pack`.

        Enforces strictly one active request at a time. Returns True if started,
        False if another request is already running. Returns immediately without
        blocking the caller (Tkinter main thread).
        """
        with self._lock:
            if self._active_request_id is not None:
                return False

            cancel_event = threading.Event()
            adapter = self._adapter_factory(config)

            self._active_request_id = pack.request_id
            self._cancel_event = cancel_event
            self._active_adapter = adapter

            worker = threading.Thread(
                target=self._run_worker,
                name=f"amt-ai-explain-{pack.request_id}",
                args=(pack, config, adapter, cancel_event, on_result),
                daemon=True,
            )
            self._active_thread = worker

        worker.start()
        return True

    def cancel(self) -> Optional[str]:
        """Stop waiting for the active request, close its socket, and invalidate its ID.

        Note: stopping the client wait and closing the loopback socket does NOT
        guarantee that an external local inference server stopped generating.
        Returns the cancelled request_id, or None if nothing was active.
        """
        with self._lock:
            req_id = self._active_request_id
            cancel_event = self._cancel_event
            adapter = self._active_adapter

            self._active_request_id = None
            self._cancel_event = None
            self._active_adapter = None
            self._active_thread = None

        if cancel_event is not None:
            cancel_event.set()
        if adapter is not None:
            adapter.close_active_connection()
        return req_id

    def _run_worker(
        self,
        pack: EvidencePack,
        config: LocalModelConfig,
        adapter: LocalModelAdapter,
        cancel_event: threading.Event,
        on_result: Callable[[ExplanationResult], None],
    ) -> None:
        started = time.monotonic()
        deadline = started + config.client_deadline_sec

        try:
            if not cancel_event.is_set():
                running_record = ExplanationResult(
                    request_id=pack.request_id,
                    session_id=pack.session_id,
                    result_id=pack.result_id,
                    status=ExplanationStatus.RUNNING,
                    model_id=config.model_id,
                    timestamp=_utc_now_iso(),
                    is_template_fallback=False,
                    is_demo_preview=False,
                    status_detail=(
                        f"Contacting local {config.runtime_id} runtime ({config.model_id})... "
                        "Click Cancel to stop waiting."
                    ),
                    evidence_hash=pack.evidence_hash,
                    runtime_id=config.runtime_id,
                    prompt_template_version=config.prompt_template_version,
                    settings=config.safe_settings_dict(),
                    omissions=pack.omissions,
                )
                on_result(running_record)

            result = adapter.explain(
                pack,
                deadline=deadline,
                cancel_event=cancel_event,
            )
        except Exception as exc:
            latency_ms = max(0, int((time.monotonic() - started) * 1000))
            result = ExplanationResult(
                request_id=pack.request_id,
                session_id=pack.session_id,
                result_id=pack.result_id,
                status=ExplanationStatus.UNAVAILABLE,
                model_id=config.model_id,
                timestamp=_utc_now_iso(),
                is_template_fallback=False,
                is_demo_preview=False,
                status_detail=(
                    f"Unexpected explanation worker error: {exc}. Rule outcome unchanged."
                ),
                latency_ms=latency_ms,
                evidence_hash=pack.evidence_hash,
                runtime_id=config.runtime_id,
                prompt_template_version=config.prompt_template_version,
                settings=config.safe_settings_dict(),
                omissions=pack.omissions,
            )
        finally:
            with self._lock:
                if self._active_request_id == pack.request_id:
                    self._active_request_id = None
                    self._cancel_event = None
                    self._active_adapter = None
                    self._active_thread = None

        # Always emit the final record through the callback; ResultStore rejects
        # any stale/cancelled (session_id, result_id, request_id) cleanly on Tk.
        try:
            on_result(result)
        except Exception:
            pass
