"""Read-only local YARA rule file inspector for default rule binding.

Reads a local .yar/.yara file without executing anything, computes its
exact SHA-256 hash, and extracts declared rule names so users can append
new rules to the default rule file and see them recognized automatically.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULE_FILE = PROJECT_ROOT / "rules" / "default_rules.yar"

_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_RULE_DECL_RE = re.compile(
    r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_INCLUDE_RE = re.compile(r'(?m)^\s*include\s+"[^"]+"')


@dataclass(frozen=True)
class RuleFileSummary:
    """Inspection metadata for a local YARA rule source file."""

    path: Path
    exists: bool
    readable: bool
    rule_names: Tuple[str, ...] = ()
    sha256: Optional[str] = None
    byte_count: int = 0
    has_disallowed_includes: bool = False
    error_message: Optional[str] = None

    @property
    def rule_count(self) -> int:
        return len(self.rule_names)

    @property
    def short_status(self) -> str:
        if not self.exists:
            return "File not found"
        if not self.readable:
            return f"Unreadable ({self.error_message or 'error'})"
        suffix = "rule" if self.rule_count == 1 else "rules"
        base = f"{self.rule_count} {suffix} detected"
        if self.has_disallowed_includes:
            base += " (warning: include directive found)"
        return base


def inspect_rule_file(path_like: object) -> RuleFileSummary:
    """Read and inspect a local YARA rule file strictly as UTF-8."""
    path = Path(str(path_like)).expanduser()
    if not path.exists():
        return RuleFileSummary(
            path=path,
            exists=False,
            readable=False,
            error_message="Rule file does not exist.",
        )
    if path.is_symlink() or not path.is_file():
        return RuleFileSummary(
            path=path,
            exists=True,
            readable=False,
            error_message="Rule source must be a regular local file (symlinks rejected).",
        )

    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return RuleFileSummary(
            path=path,
            exists=True,
            readable=False,
            error_message=str(exc),
        )

    sha256 = hashlib.sha256(raw).hexdigest()
    cleaned = _BLOCK_COMMENT_RE.sub("", text)
    cleaned = _LINE_COMMENT_RE.sub("", cleaned)

    rule_names = tuple(_RULE_DECL_RE.findall(cleaned))
    has_includes = bool(_INCLUDE_RE.search(cleaned))

    return RuleFileSummary(
        path=path,
        exists=True,
        readable=True,
        rule_names=rule_names,
        sha256=sha256,
        byte_count=len(raw),
        has_disallowed_includes=has_includes,
    )
