"""Typed domain records, enums, and UI-level configuration models.

Aligned with Section 4.3 of the design specification. This module defines
immutable scan outcomes separately from optional local AI advisory records,
bounded evidence packs, and loopback runtime configuration.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class SessionState(str, Enum):
    """Explicit lifecycle states for a scan session."""

    IDLE = "IDLE"
    VALIDATING = "VALIDATING"
    SCANNING = "SCANNING"
    CANCELLING = "CANCELLING"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"
    FAILED = "FAILED"

    @property
    def is_active(self) -> bool:
        return self in (
            SessionState.VALIDATING,
            SessionState.SCANNING,
            SessionState.CANCELLING,
        )

    @property
    def is_finalized(self) -> bool:
        return self in (
            SessionState.COMPLETED,
            SessionState.CANCELLED,
            SessionState.FAILED,
        )


class FileOutcome(str, Enum):
    """Explicit per-file scan outcomes (textual status, never color alone)."""

    YARA_MATCH = "YARA_MATCH"
    NO_MATCH = "NO_MATCH"
    READ_ERROR = "READ_ERROR"
    RULE_TIMEOUT = "RULE_TIMEOUT"
    SCAN_ERROR = "SCAN_ERROR"
    SKIPPED_POLICY = "SKIPPED_POLICY"
    SKIPPED_SIZE_LIMIT = "SKIPPED_SIZE_LIMIT"
    CHANGED_DURING_READ = "CHANGED_DURING_READ"
    CANCELLED_BEFORE_SCAN = "CANCELLED_BEFORE_SCAN"


class ExplanationStatus(str, Enum):
    """Explicit advisory lifecycle states, strictly separate from FileOutcome."""

    DISABLED = "DISABLED"
    NOT_REQUESTED = "NOT_REQUESTED"
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    UNAVAILABLE = "UNAVAILABLE"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    INPUT_TOO_LARGE = "INPUT_TOO_LARGE"
    INPUT_UNSUPPORTED = "INPUT_UNSUPPORTED"
    INVALID_RESPONSE = "INVALID_RESPONSE"

    @property
    def is_active(self) -> bool:
        return self in (ExplanationStatus.PENDING, ExplanationStatus.RUNNING)


class UncertaintyLevel(str, Enum):
    """Controlled uncertainty label (never a numerical malware probability)."""

    NOT_APPLICABLE = "N/A"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


@dataclass(frozen=True)
class ScanPolicy:
    """Fixed read-only scanning policy documented in Section 4.3."""

    read_only: bool = True
    skip_symlinks: bool = True
    skip_special_files: bool = True
    extension_exclusions: Tuple[str, ...] = ()
    allow_rule_includes: bool = False


@dataclass(frozen=True)
class ScanRequest:
    """Validated parameters for a scan session."""

    session_id: str
    target: str
    rule_path: str
    max_bytes: int
    match_timeout_sec: int
    policy: ScanPolicy = field(default_factory=ScanPolicy)


@dataclass(frozen=True)
class EvidenceObservation:
    """Single bounded observation tied to a YARA rule match."""

    evidence_id: str
    source_type: str
    offset: Optional[int]
    escaped_value: str
    truncated: bool = False


@dataclass(frozen=True)
class RuleMatch:
    """Structured YARA rule match details with bounded evidence."""

    rule: str
    namespace: str
    tags: Tuple[str, ...] = ()
    description: str = ""
    observations: Tuple[EvidenceObservation, ...] = ()
    evidence_truncated: bool = False


@dataclass(frozen=True)
class FileResult:
    """Immutable scan outcome for a single candidate file."""

    result_id: str
    display_path: str
    status: FileOutcome
    byte_count: Optional[int]
    timestamp: str
    sha256: Optional[str] = None
    path_bytes_hex: Optional[str] = None
    rule_matches: Tuple[RuleMatch, ...] = ()
    warnings: Tuple[str, ...] = ()
    error_detail: Optional[str] = None

    @property
    def match_count(self) -> int:
        return len(self.rule_matches)


@dataclass(frozen=True)
class TraversalError:
    """Separate record for directory traversal errors (not counted as processed)."""

    display_path: str
    error_message: str
    timestamp: str
    path_bytes_hex: Optional[str] = None


@dataclass(frozen=True)
class ScanCounters:
    """Explicit progress and outcome counters."""

    discovered: int = 0
    processed: int = 0
    matches: int = 0
    errors: int = 0
    skipped: int = 0
    cancelled: int = 0
    traversal_errors: int = 0

    def summary_text(self, state: SessionState) -> str:
        base = (
            f"{state.value} | discovered {self.discovered} | "
            f"processed {self.processed} | matches {self.matches} | "
            f"errors {self.errors} | skipped {self.skipped} | "
            f"cancelled {self.cancelled}"
        )
        if self.traversal_errors > 0:
            base += f" | traversal errors {self.traversal_errors}"
        return base


@dataclass(frozen=True)
class AiModelOption:
    """User-selectable local model entry for the UI model chooser."""

    option_id: str
    display_name: str
    category: str
    note: str
    model_id: str = ""
    runtime_id: str = "ollama"
    default_endpoint: str = "http://127.0.0.1:11434"


# Default user-selectable model choices shown in the UI.
# AI remains DISABLED by default; users explicitly opt in and pick a local model.
DEFAULT_MODEL_OPTIONS: Tuple[AiModelOption, ...] = (
    AiModelOption(
        option_id="none",
        display_name="None (Disabled — rule-only mode)",
        category="Disabled",
        note="Core YARA scanner operates without any language model.",
        model_id="",
        runtime_id="",
        default_endpoint="",
    ),
    AiModelOption(
        option_id="ollama_qwen35_9b",
        display_name="qwen3.5:9b (Local Ollama — Recommended)",
        category="Local Ollama",
        note="Default local loopback Ollama model (127.0.0.1:11434) with thinking disabled.",
        model_id="qwen3.5:9b",
        runtime_id="ollama",
        default_endpoint="http://127.0.0.1:11434",
    ),
    AiModelOption(
        option_id="ollama_qwen35_9b_mlx",
        display_name="qwen3.5:9b-mlx (Local Ollama MLX)",
        category="Local Ollama",
        note="Apple Silicon MLX variant served on local Ollama loopback endpoint.",
        model_id="qwen3.5:9b-mlx",
        runtime_id="ollama",
        default_endpoint="http://127.0.0.1:11434",
    ),
    AiModelOption(
        option_id="qwen36_dev",
        display_name="Qwen3.6-35B-A3B-UD-Q4_K_M (llama.cpp Dev Profile)",
        category="Local llama.cpp",
        note="Larger quantized development model via local llama.cpp server (127.0.0.1:8080).",
        model_id="Qwen3.6-35B-A3B-UD-Q4_K_M",
        runtime_id="llama.cpp",
        default_endpoint="http://127.0.0.1:8080",
    ),
    AiModelOption(
        option_id="external_custom",
        display_name="Custom Local Model...",
        category="Custom Local",
        note="Enter any model identifier served by your configured loopback Ollama or llama.cpp runtime.",
        model_id="",
        runtime_id="ollama",
        default_endpoint="http://127.0.0.1:11434",
    ),
)


@dataclass(frozen=True)
class AiSelectionPreference:
    """User's UI-level choice of whether to use a local LLM and how to reach it."""

    enabled: bool = False
    option_id: str = "none"
    model_label: str = "None (Disabled)"
    custom_model_name: str = ""
    user_note: str = ""
    runtime_id: str = "ollama"
    endpoint_url: str = "http://127.0.0.1:11434"
    model_id: str = ""
    secret_ref: str = ""

    @property
    def effective_model_id(self) -> str:
        """Return the exact model identifier passed to the local inference runtime."""
        if not self.enabled:
            return ""
        if self.option_id == "external_custom" and self.custom_model_name.strip():
            return self.custom_model_name.strip()
        if self.model_id.strip():
            return self.model_id.strip()
        if self.custom_model_name.strip():
            return self.custom_model_name.strip()
        return self.model_label

    @property
    def effective_model_name(self) -> str:
        if not self.enabled:
            return "None (AI Disabled)"
        if self.option_id == "external_custom" and self.custom_model_name.strip():
            return self.custom_model_name.strip()
        if self.model_id.strip():
            return self.model_id.strip()
        return self.model_label


@dataclass(frozen=True)
class LocalModelConfig:
    """Validated runtime parameters for a loopback-only local model request."""

    runtime_id: str = "ollama"
    endpoint_url: str = "http://127.0.0.1:11434"
    model_id: str = "qwen3.5:9b"
    prompt_template_version: str = "amt-explain-v1"
    max_input_tokens: int = 2048
    max_output_tokens: int = 512
    context_length: int = 4096
    temperature: float = 0.0
    client_deadline_sec: float = 60.0
    connect_timeout_sec: float = 5.0
    read_timeout_sec: float = 60.0
    max_response_bytes: int = 8192
    disable_thinking: bool = True
    secret_ref: str = ""

    def safe_settings_dict(self) -> Dict[str, object]:
        """Return export-safe runtime settings (never includes raw credentials)."""
        return {
            "runtimeId": self.runtime_id,
            "modelId": self.model_id,
            "promptTemplateVersion": self.prompt_template_version,
            "maxInputTokens": self.max_input_tokens,
            "maxOutputTokens": self.max_output_tokens,
            "contextLength": self.context_length,
            "temperature": self.temperature,
            "clientDeadlineSec": self.client_deadline_sec,
            "maxResponseBytes": self.max_response_bytes,
            "disableThinking": self.disable_thinking,
            "hasSecretRef": bool(self.secret_ref.strip()),
        }


@dataclass(frozen=True)
class EvidencePackObservation:
    """Sanitized, bounded match observation included inside an EvidencePack."""

    evidence_id: str
    rule: str
    source_type: str
    offset: Optional[int]
    escaped_value: str
    truncated: bool = False
    untrusted_data: bool = True


@dataclass(frozen=True)
class EvidenceRuleEntry:
    """Sanitized matched rule metadata included inside an EvidencePack."""

    rule: str
    namespace: str
    tags: Tuple[str, ...] = ()
    description: str = ""
    evidence_truncated: bool = False
    untrusted_data: bool = True


@dataclass(frozen=True)
class EvidencePack:
    """Bounded, read-only evidence bundle derived strictly from ResultStore records.

    Never opens or re-reads target files. Serialized UTF-8 JSON is strictly
    capped at 8 KiB with SHA-256 integrity hashing (`evidence_hash`).
    """

    request_id: str
    session_id: str
    result_id: str
    schema_version: str
    file_display_path: str
    file_byte_count: Optional[int]
    file_sha256: Optional[str]
    rule_sha256: Optional[str]
    matched_rules: Tuple[EvidenceRuleEntry, ...]
    observations: Tuple[EvidencePackObservation, ...]
    missing_information: Tuple[str, ...]
    omissions: Tuple[str, ...]
    evidence_json: str
    evidence_byte_size: int
    evidence_hash: str

    @property
    def valid_evidence_ids(self) -> Tuple[str, ...]:
        return tuple(obs.evidence_id for obs in self.observations)


@dataclass(frozen=True)
class ExplanationResult:
    """Advisory explanation record stored separately from FileResult.

    Advisory records never overwrite FileResult.status.
    """

    request_id: str
    session_id: str
    result_id: str
    status: ExplanationStatus
    model_id: str
    timestamp: str
    is_template_fallback: bool = False
    is_demo_preview: bool = False
    summary: str = ""
    supporting_evidence_ids: Tuple[str, ...] = ()
    benign_alternatives: Tuple[str, ...] = ()
    missing_information: Tuple[str, ...] = ()
    uncertainty: UncertaintyLevel = UncertaintyLevel.NOT_APPLICABLE
    status_detail: str = ""
    latency_ms: Optional[int] = None
    evidence_hash: Optional[str] = None
    runtime_id: str = ""
    prompt_template_version: str = ""
    settings: Dict[str, object] = field(default_factory=dict)
    omissions: Tuple[str, ...] = ()
    token_counting_mode: str = ""
    prompt_input_tokens: Optional[int] = None


@dataclass(frozen=True)
class SessionSnapshot:
    """Immutable point-in-time snapshot of a scan session for rendering & export."""

    session_id: str
    state: SessionState
    request: Optional[ScanRequest]
    rule_sha256: Optional[str]
    engine_version: str
    counters: ScanCounters
    current_path: str
    file_results: Tuple[FileResult, ...]
    traversal_errors: Tuple[TraversalError, ...]
    explanations: Dict[str, ExplanationResult]
    ai_preference: AiSelectionPreference
    fatal_error: Optional[str] = None
    demo_mode: bool = True
