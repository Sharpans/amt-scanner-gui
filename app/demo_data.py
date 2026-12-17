"""Harmless synthetic demonstration data for the GUI visual framework.

Uses benign course markers such as COURSE_DEMO_MARKER (Section 7) to
illustrate all rule outcomes, evidence observations, traversal errors,
and optional AI UI preview states without any real malware or LLM calls.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import List, Tuple

from app.models import (
    EvidenceObservation,
    ExplanationResult,
    ExplanationStatus,
    FileOutcome,
    FileResult,
    RuleMatch,
    TraversalError,
    UncertaintyLevel,
)

DEMO_RULE_SHA256 = (
    "a7c4e91f8b03d2c5f4e6a1b9d8c7e2f10a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d"
)
DEFAULT_DEMO_TARGET = "/selected/demo-files"
DEFAULT_DEMO_RULE = "/trusted/demo.yar"


class DemoAiPreviewOutcome(str, Enum):
    """Selectable UI demo outcomes for previewing the Optional AI panel states."""

    DEMO_COMPLETED = "Mock Advisory Preview (COMPLETED)"
    TEMPLATE_FALLBACK = "Predefined Rule Template (No Model)"
    UNAVAILABLE = "Simulated UNAVAILABLE"
    TIMEOUT = "Simulated TIMEOUT"
    INVALID_RESPONSE = "Simulated INVALID_RESPONSE"
    INPUT_TOO_LARGE = "Simulated INPUT_TOO_LARGE"
    INPUT_UNSUPPORTED = "Simulated INPUT_UNSUPPORTED"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_figure3_snapshot_items() -> Tuple[List[FileResult], List[TraversalError]]:
    """Return the compact 2-file dataset mirroring Figure 3 in the design doc."""
    now = _utc_now_iso()
    files = [
        FileResult(
            result_id="res-001",
            display_path="demo-marker.txt",
            path_bytes_hex=b"/selected/demo-files/demo-marker.txt".hex(),
            status=FileOutcome.YARA_MATCH,
            byte_count=128,
            timestamp=now,
            sha256="3f8a1c92e7d04b56a12c8e4f9b0d1234567890abcdef1234567890abcdef1234",
            rule_matches=(
                RuleMatch(
                    rule="CourseDemo",
                    namespace="default",
                    tags=("demo", "harmless_marker"),
                    description="Detects the harmless COURSE_DEMO_MARKER string for UI verification.",
                    observations=(
                        EvidenceObservation(
                            evidence_id="E1",
                            source_type="yara_string:$marker",
                            offset=12,
                            escaped_value="COURSE_DEMO_MARKER",
                            truncated=False,
                        ),
                    ),
                    evidence_truncated=False,
                ),
            ),
            warnings=(),
        ),
        FileResult(
            result_id="res-002",
            display_path="ordinary.txt",
            path_bytes_hex=b"/selected/demo-files/ordinary.txt".hex(),
            status=FileOutcome.NO_MATCH,
            byte_count=256,
            timestamp=now,
            sha256="9b2e4d6f8a0c1e3b5d7f9a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d1f3a5c7e9b",
            rule_matches=(),
            warnings=(),
        ),
    ]
    return files, []


def build_full_demo_scan_items() -> Tuple[List[FileResult], List[TraversalError]]:
    """Return a rich set of harmless synthetic files covering all major states."""
    now = _utc_now_iso()
    files = [
        FileResult(
            result_id="res-001",
            display_path="demo-marker.txt",
            path_bytes_hex=b"/selected/demo-files/demo-marker.txt".hex(),
            status=FileOutcome.YARA_MATCH,
            byte_count=128,
            timestamp=now,
            sha256="3f8a1c92e7d04b56a12c8e4f9b0d1234567890abcdef1234567890abcdef1234",
            rule_matches=(
                RuleMatch(
                    rule="CourseDemo",
                    namespace="default",
                    tags=("demo", "harmless_marker"),
                    description="Matches the harmless COURSE_DEMO_MARKER string used for coursework testing.",
                    observations=(
                        EvidenceObservation(
                            evidence_id="E1",
                            source_type="yara_string:$marker",
                            offset=12,
                            escaped_value="COURSE_DEMO_MARKER",
                            truncated=False,
                        ),
                    ),
                    evidence_truncated=False,
                ),
            ),
            warnings=(),
        ),
        FileResult(
            result_id="res-002",
            display_path="ordinary.txt",
            path_bytes_hex=b"/selected/demo-files/ordinary.txt".hex(),
            status=FileOutcome.NO_MATCH,
            byte_count=256,
            timestamp=now,
            sha256="9b2e4d6f8a0c1e3b5d7f9a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d1f3a5c7e9b",
            rule_matches=(),
            warnings=(),
        ),
        FileResult(
            result_id="res-003",
            display_path="samples/dual-marker-report.log",
            path_bytes_hex=b"/selected/demo-files/samples/dual-marker-report.log".hex(),
            status=FileOutcome.YARA_MATCH,
            byte_count=4096,
            timestamp=now,
            sha256="71d4f2a8c6e0b39512468ace13579bdf24680ace13579bdf24680ace13579bdf",
            rule_matches=(
                RuleMatch(
                    rule="CourseDemo",
                    namespace="default",
                    tags=("demo", "harmless_marker"),
                    description="Matches COURSE_DEMO_MARKER in synthetic test fixtures.",
                    observations=(
                        EvidenceObservation(
                            evidence_id="E1",
                            source_type="yara_string:$marker",
                            offset=48,
                            escaped_value="COURSE_DEMO_MARKER",
                            truncated=False,
                        ),
                        EvidenceObservation(
                            evidence_id="E2",
                            source_type="yara_string:$header",
                            offset=2048,
                            escaped_value="SYNTHETIC_HEADER_V1\\x00[truncated preview]",
                            truncated=True,
                        ),
                    ),
                    evidence_truncated=True,
                ),
                RuleMatch(
                    rule="SuspiciousScriptPatternDemo",
                    namespace="audit_rules",
                    tags=("demo", "script_indicator"),
                    description="Synthetic rule illustrating multi-match evidence display.",
                    observations=(
                        EvidenceObservation(
                            evidence_id="E3",
                            source_type="yara_string:$cmd_stub",
                            offset=2190,
                            escaped_value="DEMO_ENCODED_BLOCK_PLACEHOLDER",
                            truncated=False,
                        ),
                    ),
                    evidence_truncated=False,
                ),
            ),
            warnings=(
                "Preview output reached bounded length limit; remaining bytes omitted.",
            ),
        ),
        FileResult(
            result_id="res-004",
            display_path="archives/oversized-backup.bin",
            path_bytes_hex=b"/selected/demo-files/archives/oversized-backup.bin".hex(),
            status=FileOutcome.SKIPPED_SIZE_LIMIT,
            byte_count=52428800,
            timestamp=now,
            sha256=None,
            rule_matches=(),
            warnings=("Exceeded configured max capture size (32 MiB); not scanned.",),
            error_detail="File exceeds maxBytes limit; skipped instead of matching truncated bytes.",
        ),
        FileResult(
            result_id="res-005",
            display_path="links/shortcut-to-docs",
            path_bytes_hex=b"/selected/demo-files/links/shortcut-to-docs".hex(),
            status=FileOutcome.SKIPPED_POLICY,
            byte_count=None,
            timestamp=now,
            sha256=None,
            rule_matches=(),
            warnings=("Symbolic link skipped by fixed read-only traversal policy.",),
            error_detail="Policy skips symbolic links and special files.",
        ),
        FileResult(
            result_id="res-006",
            display_path="volatile/changing-log.tmp",
            path_bytes_hex=b"/selected/demo-files/volatile/changing-log.tmp".hex(),
            status=FileOutcome.CHANGED_DURING_READ,
            byte_count=1024,
            timestamp=now,
            sha256=None,
            rule_matches=(),
            warnings=("File metadata changed between open and post-read fstat check.",),
            error_detail="Observed size/mtime replacement during capture; not treated as NO_MATCH.",
        ),
        FileResult(
            result_id="res-007",
            display_path="restricted/unreadable.dat",
            path_bytes_hex=b"/selected/demo-files/restricted/unreadable.dat".hex(),
            status=FileOutcome.READ_ERROR,
            byte_count=None,
            timestamp=now,
            sha256=None,
            rule_matches=(),
            warnings=(),
            error_detail="PermissionError: [Errno 13] Permission denied (simulated).",
        ),
        FileResult(
            result_id="res-008",
            display_path="edge-cases/slow-regex-input.txt",
            path_bytes_hex=b"/selected/demo-files/edge-cases/slow-regex-input.txt".hex(),
            status=FileOutcome.RULE_TIMEOUT,
            byte_count=8192,
            timestamp=now,
            sha256="11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
            rule_matches=(),
            warnings=("YARA match exceeded configured 5 s timeout.",),
            error_detail="Rule evaluation timed out; no partial verdict emitted.",
        ),
    ]

    traversal_errors = [
        TraversalError(
            display_path="/selected/demo-files/restricted-subdir",
            path_bytes_hex=b"/selected/demo-files/restricted-subdir".hex(),
            error_message="PermissionError: cannot enumerate directory children (simulated).",
            timestamp=now,
        )
    ]
    return files, traversal_errors


def build_demo_explanation_result(
    *,
    request_id: str,
    session_id: str,
    file_result: FileResult,
    model_id: str,
    preview_mode: DemoAiPreviewOutcome,
) -> ExplanationResult:
    """Create a purely synthetic UI preview ExplanationResult.

    No LLM API, HTTP client, or prompt transport is invoked.
    """
    now = _utc_now_iso()
    evidence_ids = tuple(
        obs.evidence_id
        for match in file_result.rule_matches
        for obs in match.observations
    )
    matched_rule_names = ", ".join(m.rule for m in file_result.rule_matches) or "UnknownRule"

    if preview_mode == DemoAiPreviewOutcome.UNAVAILABLE:
        return ExplanationResult(
            request_id=request_id,
            session_id=session_id,
            result_id=file_result.result_id,
            status=ExplanationStatus.UNAVAILABLE,
            model_id=model_id,
            timestamp=now,
            is_demo_preview=True,
            status_detail=(
                "Demo preview: no LLM backend is connected yet (UNAVAILABLE). "
                "Rule outcome remains unchanged."
            ),
            latency_ms=420,
        )

    if preview_mode == DemoAiPreviewOutcome.TIMEOUT:
        return ExplanationResult(
            request_id=request_id,
            session_id=session_id,
            result_id=file_result.result_id,
            status=ExplanationStatus.TIMEOUT,
            model_id=model_id,
            timestamp=now,
            is_demo_preview=True,
            status_detail=(
                "Demo preview: simulated client deadline exceeded (TIMEOUT). "
                "Stopped waiting; rule outcome remains unchanged."
            ),
            latency_ms=900,
        )

    if preview_mode == DemoAiPreviewOutcome.INVALID_RESPONSE:
        return ExplanationResult(
            request_id=request_id,
            session_id=session_id,
            result_id=file_result.result_id,
            status=ExplanationStatus.INVALID_RESPONSE,
            model_id=model_id,
            timestamp=now,
            is_demo_preview=True,
            status_detail=(
                "Demo preview: simulated schema/evidence-ID validation failure (INVALID_RESPONSE). "
                "Malformed output rejected; rule outcome remains unchanged."
            ),
            latency_ms=550,
        )

    if preview_mode == DemoAiPreviewOutcome.INPUT_TOO_LARGE:
        return ExplanationResult(
            request_id=request_id,
            session_id=session_id,
            result_id=file_result.result_id,
            status=ExplanationStatus.INPUT_TOO_LARGE,
            model_id=model_id,
            timestamp=now,
            is_demo_preview=True,
            status_detail=(
                "Demo preview: simulated evidence pack exceeded token/byte budget (INPUT_TOO_LARGE)."
            ),
            latency_ms=260,
        )

    if preview_mode == DemoAiPreviewOutcome.INPUT_UNSUPPORTED:
        return ExplanationResult(
            request_id=request_id,
            session_id=session_id,
            result_id=file_result.result_id,
            status=ExplanationStatus.INPUT_UNSUPPORTED,
            model_id=model_id,
            timestamp=now,
            is_demo_preview=True,
            status_detail=(
                "Demo preview: simulated missing runtime tokenizer/template support (INPUT_UNSUPPORTED)."
            ),
            latency_ms=260,
        )

    if preview_mode == DemoAiPreviewOutcome.TEMPLATE_FALLBACK:
        descriptions = [
            f"{m.rule}: {m.description or 'No curated description recorded.'}"
            for m in file_result.rule_matches
        ]
        return ExplanationResult(
            request_id=request_id,
            session_id=session_id,
            result_id=file_result.result_id,
            status=ExplanationStatus.COMPLETED,
            model_id="Rule-Description Template (No LLM)",
            timestamp=now,
            is_template_fallback=True,
            is_demo_preview=True,
            summary=(
                "[Template fallback — not model analysis] Static rule match summary for "
                f"{file_result.display_path}: " + " | ".join(descriptions)
            ),
            supporting_evidence_ids=evidence_ids,
            benign_alternatives=(
                "Harmless coursework test fixture or intentionally planted marker string.",
                "Administrative documentation or test corpus referencing the rule pattern.",
            ),
            missing_information=(
                "File origin, provenance, code-signing metadata, and execution context are unavailable.",
                "No behavioral telemetry or dynamic runtime observations exist in read-only mode.",
            ),
            uncertainty=UncertaintyLevel.HIGH,
            status_detail="Displayed predefined rule template without invoking any language model.",
            latency_ms=80,
        )

    # Default: DEMO_COMPLETED (UI placeholder preview showing structured advisory fields)
    return ExplanationResult(
        request_id=request_id,
        session_id=session_id,
        result_id=file_result.result_id,
        status=ExplanationStatus.COMPLETED,
        model_id=f"{model_id} [UI Demo Placeholder]",
        timestamp=now,
        is_template_fallback=False,
        is_demo_preview=True,
        summary=(
            f"[UI Demo Preview — no LLM API wired] The file '{file_result.display_path}' "
            f"matched static rule(s): {matched_rule_names}. Cited observation(s) "
            f"{', '.join(evidence_ids) or 'none'} show a synthetic marker pattern. "
            "This advisory note interprets recorded rule evidence only and is NOT a malware verdict."
        ),
        supporting_evidence_ids=evidence_ids,
        benign_alternatives=(
            "Harmless demonstration file created to verify YARA rule matching and GUI workflows.",
            "Benign log, test asset, or security training artifact containing literal marker text.",
        ),
        missing_information=(
            "Provenance and download source of the file are not recorded.",
            "No process behavior, network activity, or digital signature verification is performed.",
            "Actual LLM integration is intentionally deferred in this visual framework phase.",
        ),
        uncertainty=UncertaintyLevel.HIGH,
        status_detail=(
            "UI layout preview completed using synthetic placeholder data (no model endpoint called)."
        ),
        latency_ms=650,
    )
