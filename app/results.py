"""ResultStore and local report exporters (JSON and optional CSV).

Owned and mutated exclusively on the Tk main thread. Scan outcomes
(FileResult) are immutable and stored separately from optional AI
advisory records (ExplanationResult).
"""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from app.models import (
    AiSelectionPreference,
    ExplanationResult,
    ExplanationStatus,
    FileOutcome,
    FileResult,
    ScanCounters,
    ScanRequest,
    SessionSnapshot,
    SessionState,
    TraversalError,
)

CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: object) -> str:
    """Prefix formula-triggering textual cells with a single quote (Section 6)."""
    text = "" if value is None else str(value)
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


class ResultStore:
    """In-memory session store for immutable scan results and separate advisory records."""

    def __init__(self, engine_version: str = "builtin-python-yara (stdlib)") -> None:
        self._engine_version: str = engine_version
        self._session_id: str = ""
        self._state: SessionState = SessionState.IDLE
        self._request: Optional[ScanRequest] = None
        self._rule_sha256: Optional[str] = None
        self._current_path: str = ""
        self._discovered: int = 0
        self._files: List[FileResult] = []
        self._files_by_id: Dict[str, FileResult] = {}
        self._traversal_errors: List[TraversalError] = []
        self._explanations: Dict[str, ExplanationResult] = {}
        self._active_request_ids: Dict[str, str] = {}
        self._ai_preference: AiSelectionPreference = AiSelectionPreference()
        self._fatal_error: Optional[str] = None
        self._demo_mode: bool = False

    @property
    def session_id(self) -> str:
        return self._session_id

    @property
    def state(self) -> SessionState:
        return self._state

    @property
    def ai_preference(self) -> AiSelectionPreference:
        return self._ai_preference

    def set_ai_preference(self, preference: AiSelectionPreference) -> None:
        """Update the user's AI enablement and model choice without altering scan results."""
        self._ai_preference = preference

    def start_session(
        self,
        request: ScanRequest,
        *,
        rule_sha256: Optional[str] = None,
        demo_mode: bool = False,
    ) -> None:
        """Reset store for a new scan session; invalidates prior explanation requests."""
        self._session_id = request.session_id
        self._state = SessionState.VALIDATING
        self._request = request
        self._rule_sha256 = rule_sha256
        self._current_path = request.target
        self._discovered = 0
        self._files.clear()
        self._files_by_id.clear()
        self._traversal_errors.clear()
        self._explanations.clear()
        self._active_request_ids.clear()
        self._fatal_error = None
        self._demo_mode = demo_mode

    def set_rule_sha256(self, rule_sha256: str) -> None:
        self._rule_sha256 = rule_sha256

    def set_state(
        self,
        state: SessionState,
        *,
        current_path: Optional[str] = None,
        fatal_error: Optional[str] = None,
    ) -> None:
        self._state = state
        if current_path is not None:
            self._current_path = current_path
        if fatal_error is not None:
            self._fatal_error = fatal_error

    def record_discovered(self, current_path: str, count: Optional[int] = None) -> None:
        """Increment discovered count before processing each candidate."""
        if count is not None:
            self._discovered = count
        else:
            self._discovered += 1
        self._current_path = current_path

    def append_file(self, file_result: FileResult) -> None:
        """Append an immutable FileResult record."""
        self._files.append(file_result)
        self._files_by_id[file_result.result_id] = file_result

    def append_traversal(self, traversal_error: TraversalError) -> None:
        """Append a separate TraversalError (never counted as a processed file)."""
        self._traversal_errors.append(traversal_error)

    def get_file(self, result_id: str) -> Optional[FileResult]:
        return self._files_by_id.get(result_id)

    def get_explanation(self, result_id: str) -> Optional[ExplanationResult]:
        return self._explanations.get(result_id)

    def register_explanation_request(
        self,
        result_id: str,
        request_id: str,
        pending_record: ExplanationResult,
    ) -> bool:
        """Register an in-flight explanation request for a matched result."""
        if pending_record.session_id != self._session_id:
            return False
        file_result = self._files_by_id.get(result_id)
        if file_result is None or file_result.status != FileOutcome.YARA_MATCH:
            return False
        self._active_request_ids[result_id] = request_id
        self._explanations[result_id] = pending_record
        return True

    def apply_explanation(self, explanation: ExplanationResult) -> bool:
        """Apply an advisory update only if session, result, and request IDs match.

        Returns True if accepted, False if stale/rejected.
        NEVER modifies FileResult.status.
        """
        if explanation.session_id != self._session_id:
            return False
        if explanation.result_id not in self._files_by_id:
            return False
        expected_req = self._active_request_ids.get(explanation.result_id)
        if expected_req != explanation.request_id:
            return False

        self._explanations[explanation.result_id] = explanation
        if not explanation.status.is_active:
            self._active_request_ids.pop(explanation.result_id, None)
        return True

    def set_static_advisory(self, result_id: str, explanation: ExplanationResult) -> bool:
        """Store a synchronous non-active advisory record (e.g., template fallback or INPUT_TOO_LARGE).

        Rejects active statuses, mismatched sessions, or non-YARA_MATCH rows.
        NEVER modifies FileResult.status.
        """
        if explanation.status.is_active:
            return False
        if explanation.session_id != self._session_id:
            return False
        file_result = self._files_by_id.get(result_id)
        if file_result is None or file_result.status != FileOutcome.YARA_MATCH:
            return False
        if self.has_active_explanation():
            return False
        self._explanations[result_id] = explanation
        return True

    def invalidate_active_explanations(self, mark_cancelled: bool = False) -> None:
        """Invalidate any active explanation requests (e.g. on cancel, new scan, or close)."""
        if mark_cancelled:
            now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
            for result_id, req_id in list(self._active_request_ids.items()):
                prior = self._explanations.get(result_id)
                model_id = prior.model_id if prior else self._ai_preference.effective_model_name
                self._explanations[result_id] = ExplanationResult(
                    request_id=req_id,
                    session_id=self._session_id,
                    result_id=result_id,
                    status=ExplanationStatus.CANCELLED,
                    model_id=model_id,
                    timestamp=now_iso,
                    is_demo_preview=prior.is_demo_preview if prior else False,
                    status_detail=(
                        "Advisory request cancelled by user (client stopped waiting; "
                        "external local runtime may still compute); rule verdict unchanged."
                    ),
                    evidence_hash=prior.evidence_hash if prior else None,
                    runtime_id=prior.runtime_id if prior else self._ai_preference.runtime_id,
                    prompt_template_version=prior.prompt_template_version if prior else "",
                    settings=dict(prior.settings) if prior and prior.settings else {},
                    omissions=prior.omissions if prior else (),
                )
        self._active_request_ids.clear()

    def has_active_explanation(self) -> bool:
        return bool(self._active_request_ids)

    def counters(self) -> ScanCounters:
        matches = 0
        errors = 0
        skipped = 0
        cancelled = 0

        for item in self._files:
            if item.status == FileOutcome.YARA_MATCH:
                matches += 1
            elif item.status in (
                FileOutcome.READ_ERROR,
                FileOutcome.RULE_TIMEOUT,
                FileOutcome.SCAN_ERROR,
                FileOutcome.CHANGED_DURING_READ,
            ):
                errors += 1
            elif item.status in (
                FileOutcome.SKIPPED_POLICY,
                FileOutcome.SKIPPED_SIZE_LIMIT,
            ):
                skipped += 1
            elif item.status == FileOutcome.CANCELLED_BEFORE_SCAN:
                cancelled += 1

        return ScanCounters(
            discovered=self._discovered,
            processed=len(self._files),
            matches=matches,
            errors=errors,
            skipped=skipped,
            cancelled=cancelled,
            traversal_errors=len(self._traversal_errors),
        )

    def snapshot(self) -> SessionSnapshot:
        """Return an immutable snapshot suitable for rendering or export."""
        return SessionSnapshot(
            session_id=self._session_id,
            state=self._state,
            request=self._request,
            rule_sha256=self._rule_sha256,
            engine_version=self._engine_version,
            counters=self.counters(),
            current_path=self._current_path,
            file_results=tuple(self._files),
            traversal_errors=tuple(self._traversal_errors),
            explanations=dict(self._explanations),
            ai_preference=self._ai_preference,
            fatal_error=self._fatal_error,
            demo_mode=self._demo_mode,
        )


def validate_exportable(snapshot: SessionSnapshot) -> None:
    """Ensure export only runs on finalized snapshots with no active explanation."""
    if not snapshot.state.is_finalized:
        raise ValueError(
            f"Export requires a finalized scan session (current state: {snapshot.state.value})."
        )
    for exp in snapshot.explanations.values():
        if exp.status.is_active:
            raise ValueError(
                "Export is disabled while an advisory explanation request is active."
            )


def _explanation_export_record(
    file_result: FileResult,
    snapshot: SessionSnapshot,
) -> Dict[str, object]:
    """Build explicit advisory provenance object for JSON export.

    Never exports full prompts, raw binaries, or credentials.
    """
    exp = snapshot.explanations.get(file_result.result_id)
    if exp is not None:
        return {
            "advisoryNotice": "AI advisory - not a malware verdict",
            "status": exp.status.value,
            "requestId": exp.request_id,
            "sessionId": exp.session_id,
            "resultId": exp.result_id,
            "modelId": exp.model_id,
            "runtimeId": exp.runtime_id,
            "promptTemplateVersion": exp.prompt_template_version,
            "evidenceHash": exp.evidence_hash,
            "tokenCountingMode": exp.token_counting_mode,
            "promptInputTokens": exp.prompt_input_tokens,
            "settings": dict(exp.settings) if exp.settings else {},
            "omissions": list(exp.omissions),
            "timestamp": exp.timestamp,
            "isTemplateFallback": exp.is_template_fallback,
            "isDemoPreview": exp.is_demo_preview,
            "summary": exp.summary,
            "supportingEvidenceIds": list(exp.supporting_evidence_ids),
            "benignAlternatives": list(exp.benign_alternatives),
            "missingInformation": list(exp.missing_information),
            "uncertainty": exp.uncertainty.value,
            "statusDetail": exp.status_detail,
            "latencyMs": exp.latency_ms,
        }

    default_status = (
        ExplanationStatus.DISABLED
        if not snapshot.ai_preference.enabled
        else ExplanationStatus.NOT_REQUESTED
    )
    return {
        "advisoryNotice": "AI advisory - not a malware verdict",
        "status": default_status.value,
        "modelId": snapshot.ai_preference.effective_model_name,
        "runtimeId": snapshot.ai_preference.runtime_id if snapshot.ai_preference.enabled else "",
        "promptTemplateVersion": "amt-explain-v1" if snapshot.ai_preference.enabled else "",
        "evidenceHash": None,
        "latencyMs": None,
        "isDemoPreview": snapshot.demo_mode,
    }


def export_snapshot_json(snapshot: SessionSnapshot, output_path: Path) -> None:
    """Export a finalized SessionSnapshot to structured local JSON (Section 6)."""
    validate_exportable(snapshot)

    req = snapshot.request
    coverage_notes = [
        "NO_MATCH means no match with the selected rules, not a guarantee of safety.",
        "Read-only scanning does not execute targets, scan memory, or monitor live processes.",
    ]
    if snapshot.counters.errors or snapshot.counters.skipped or snapshot.counters.traversal_errors:
        coverage_notes.append(
            "Incomplete coverage: one or more files or directories were skipped, unreadable, timed out, or changed."
        )
    if snapshot.demo_mode:
        coverage_notes.append(
            "PROTOTYPE NOTICE: Exported from GUI framework demonstration data, not a live YARA scan."
        )

    payload = {
        "reportSchemaVersion": "1.0",
        "exportedAtUtc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "demoMode": snapshot.demo_mode,
        "session": {
            "sessionId": snapshot.session_id,
            "state": snapshot.state.value,
            "engineVersion": snapshot.engine_version,
            "ruleSha256": snapshot.rule_sha256,
            "fatalError": snapshot.fatal_error,
            "request": asdict(req) if req is not None else None,
            "counters": asdict(snapshot.counters),
            "coverageNotes": coverage_notes,
        },
        "aiConfiguration": {
            "enabledByUser": snapshot.ai_preference.enabled,
            "selectedModel": snapshot.ai_preference.effective_model_name,
            "modelId": (
                snapshot.ai_preference.effective_model_id
                if snapshot.ai_preference.enabled
                else ""
            ),
            "optionId": snapshot.ai_preference.option_id,
            "runtimeId": (
                snapshot.ai_preference.runtime_id
                if snapshot.ai_preference.enabled
                else ""
            ),
            "endpointUrl": (
                snapshot.ai_preference.endpoint_url
                if snapshot.ai_preference.enabled
                else ""
            ),
            "promptTemplateVersion": "amt-explain-v1",
            "integrationConnected": bool(
                snapshot.ai_preference.enabled
                and snapshot.ai_preference.runtime_id in ("ollama", "llama.cpp")
            ),
            "advisoryPolicy": "Advisory-only; never overwrites FileResult.status.",
        },
        "traversalErrors": [
            {
                "displayPath": err.display_path,
                "pathBytesHex": err.path_bytes_hex,
                "errorMessage": err.error_message,
                "timestamp": err.timestamp,
            }
            for err in snapshot.traversal_errors
        ],
        "results": [
            {
                "resultId": item.result_id,
                "displayPath": item.display_path,
                "pathBytesHex": item.path_bytes_hex,
                "ruleOutcome": item.status.value,
                "byteCount": item.byte_count,
                "sha256": item.sha256,
                "timestamp": item.timestamp,
                "warnings": list(item.warnings),
                "errorDetail": item.error_detail,
                "ruleMatches": [
                    {
                        "rule": m.rule,
                        "namespace": m.namespace,
                        "tags": list(m.tags),
                        "description": m.description,
                        "evidenceTruncated": m.evidence_truncated,
                        "observations": [
                            {
                                "evidenceId": obs.evidence_id,
                                "sourceType": obs.source_type,
                                "offset": obs.offset,
                                "escapedValue": obs.escaped_value,
                                "truncated": obs.truncated,
                            }
                            for obs in m.observations
                        ],
                    }
                    for m in item.rule_matches
                ],
                "advisoryExplanation": _explanation_export_record(item, snapshot),
            }
            for item in snapshot.file_results
        ],
    }

    output_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def export_snapshot_csv(snapshot: SessionSnapshot, output_path: Path) -> None:
    """Export a summary CSV with spreadsheet formula-injection defenses (Section 6)."""
    validate_exportable(snapshot)

    headers = [
        "result_id",
        "display_path",
        "rule_outcome",
        "match_count",
        "matched_rules",
        "byte_count",
        "sha256",
        "warnings",
        "ai_advisory_status_not_verdict",
        "ai_advisory_model",
        "ai_advisory_uncertainty",
        "ai_advisory_summary_not_verdict",
        "ai_advisory_runtime_id",
        "ai_advisory_evidence_hash",
        "ai_advisory_prompt_version",
        "ai_advisory_latency_ms",
    ]

    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(headers)
        for item in snapshot.file_results:
            exp = snapshot.explanations.get(item.result_id)
            if exp is not None:
                adv_status = exp.status.value
                adv_model = exp.model_id
                adv_uncertainty = exp.uncertainty.value
                adv_summary = exp.summary or exp.status_detail
                adv_runtime = exp.runtime_id
                adv_ev_hash = exp.evidence_hash or ""
                adv_prompt_ver = exp.prompt_template_version
                adv_latency = "" if exp.latency_ms is None else exp.latency_ms
            else:
                adv_status = (
                    ExplanationStatus.DISABLED.value
                    if not snapshot.ai_preference.enabled
                    else ExplanationStatus.NOT_REQUESTED.value
                )
                adv_model = snapshot.ai_preference.effective_model_name
                adv_uncertainty = "N/A"
                adv_summary = ""
                adv_runtime = snapshot.ai_preference.runtime_id if snapshot.ai_preference.enabled else ""
                adv_ev_hash = ""
                adv_prompt_ver = ""
                adv_latency = ""

            row = [
                item.result_id,
                item.display_path,
                item.status.value,
                item.match_count,
                "; ".join(m.rule for m in item.rule_matches),
                "" if item.byte_count is None else item.byte_count,
                item.sha256 or "",
                "; ".join(item.warnings),
                adv_status,
                adv_model,
                adv_uncertainty,
                adv_summary,
                adv_runtime,
                adv_ev_hash,
                adv_prompt_ver,
                adv_latency,
            ]
            writer.writerow([sanitize_csv_cell(col) for col in row])
