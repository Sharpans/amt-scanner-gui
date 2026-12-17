"""YARA rule compiler and byte-matching engine (Section 4.1 / 5.1).

Encapsulates direct `yara-python` calls when installed, and provides a clean,
read-only pure-Python YARA rule parser and binary matcher fallback when
`yara-python` is not installed so real file scanning works out-of-the-box with
Python standard library only.

Security guarantees:
- Strictly forbids `include` directives (`includes=False`).
- Operates ONLY on already-captured in-memory `bytes` (never opens target files).
- Bounds preview length and observation count, escaping non-printable bytes.
- Never executes target files or uses Python `eval()`.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from app.models import EvidenceObservation, RuleMatch

try:
    import yara as _yara  # type: ignore[import-not-found]
except ImportError:
    _yara = None


MAX_MATCH_PREVIEW_BYTES = 128
MAX_OBSERVATIONS_PER_RULE = 16

_INCLUDE_DIRECTIVE_RE = re.compile(r'(?m)^\s*include\s+"[^"]*"')


class RuleCompileError(ValueError):
    """Raised when a YARA rule source fails syntax or policy validation."""


class RuleTimeoutError(TimeoutError):
    """Raised when matching a file exceeds the configured per-file timeout."""


def _escape_matched_bytes(raw: bytes, max_bytes: int = MAX_MATCH_PREVIEW_BYTES) -> Tuple[str, bool]:
    """Escape raw matched bytes into bounded, printable plain text."""
    truncated = len(raw) > max_bytes
    sample = raw[:max_bytes]
    out: List[str] = []
    for b in sample:
        if b == 0x0A:
            out.append("\\n")
        elif b == 0x0D:
            out.append("\\r")
        elif b == 0x09:
            out.append("\\t")
        elif b == 0x5C:
            out.append("\\\\")
        elif 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out), truncated


# ---------------------------------------------------------------------------
# Pure-Python YARA Subset Compiler & Matcher (Zero External Dependencies)
# ---------------------------------------------------------------------------


def _strip_comments_preserving_strings(source: str) -> str:
    """Strip /* ... */ and // ... comments without corrupting quoted strings or regexes."""
    out: List[str] = []
    i = 0
    n = len(source)
    in_quote = False
    in_regex = False
    while i < n:
        ch = source[i]
        if in_quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quote = False
            i += 1
            continue
        if in_regex:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == "/":
                in_regex = False
            i += 1
            continue

        if ch == '"':
            in_quote = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            if i + 1 >= n:
                raise RuleCompileError("Unterminated block comment '/*' in rule file.")
            i += 2
        elif ch == "/" and (not out or out[-1] in "=(\t \n"):
            in_regex = True
            out.append(ch)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _decode_yara_string_literal(raw: str) -> bytes:
    """Decode YARA double-quoted string escape sequences into raw bytes."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "n":
                out.append(0x0A)
                i += 2
            elif nxt == "r":
                out.append(0x0D)
                i += 2
            elif nxt == "t":
                out.append(0x09)
                i += 2
            elif nxt == "\\":
                out.append(0x5C)
                i += 2
            elif nxt == '"':
                out.append(0x22)
                i += 2
            elif nxt == "x" and i + 3 < n:
                hex_part = raw[i + 2 : i + 4]
                try:
                    out.append(int(hex_part, 16))
                except ValueError as exc:
                    raise RuleCompileError(f"Invalid hex escape \\x{hex_part} in string.") from exc
                i += 4
            else:
                out.extend(nxt.encode("utf-8"))
                i += 2
        else:
            out.extend(ch.encode("utf-8"))
            i += 1
    return bytes(out)


def _compile_hex_string(hex_body: str) -> re.Pattern[bytes]:
    """Compile a YARA hex byte pattern `{ 4D 5A ?? [2-4] 50 45 }` into a bytes regex."""
    tokens = re.findall(r"\[\s*\d*\s*(?:-\s*\d*)?\s*\]|[0-9A-Fa-f?]{2}|\S", hex_body)
    if not tokens:
        raise RuleCompileError("Empty hex string '{}' is not allowed.")
    parts: List[bytes] = []
    for tok in tokens:
        if tok.startswith("[") and tok.endswith("]"):
            inner = tok[1:-1].strip()
            if "-" in inner:
                lo_s, hi_s = inner.split("-", 1)
                lo = int(lo_s.strip()) if lo_s.strip() else 0
                hi = int(hi_s.strip()) if hi_s.strip() else None
                if hi is None:
                    parts.append(f".{{{lo},}}".encode("ascii"))
                else:
                    parts.append(f".{{{lo},{hi}}}".encode("ascii"))
            else:
                count = int(inner)
                parts.append(f".{{{count}}}".encode("ascii"))
        elif tok == "??":
            parts.append(b".")
        elif len(tok) == 2 and all(c in "0123456789abcdefABCDEF?" for c in tok):
            if "?" in tok:
                hi_nib, lo_nib = tok[0], tok[1]
                allowed = bytearray()
                for val in range(256):
                    h = f"{val >> 4:x}"
                    l = f"{val & 0xF:x}"
                    if (hi_nib == "?" or hi_nib.lower() == h) and (
                        lo_nib == "?" or lo_nib.lower() == l
                    ):
                        allowed.append(val)
                parts.append(b"[" + re.escape(bytes(allowed)) + b"]")
            else:
                parts.append(re.escape(bytes([int(tok, 16)])))
        else:
            raise RuleCompileError(f"Unsupported token '{tok}' in YARA hex string.")
    return re.compile(b"".join(parts), re.DOTALL)


@dataclass(frozen=True)
class _CompiledStringDef:
    identifier: str
    patterns: Tuple[re.Pattern[bytes], ...]
    fullword: bool = False


@dataclass(frozen=True)
class _CompiledPureRule:
    name: str
    namespace: str
    tags: Tuple[str, ...]
    description: str
    strings: Tuple[_CompiledStringDef, ...]
    condition_tokens: Tuple[str, ...]


_COND_TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (0x[0-9A-Fa-f]+|\d+(?:KB|MB)?) |
        (\$[A-Za-z0-9_]*\*?) |
        (\#[A-Za-z0-9_]+) |
        (\@[A-Za-z0-9_]+) |
        (\.\.) |
        (<=|>=|==|!=|<|>|\(|\)|\[|\]|,) |
        ([A-Za-z_][A-Za-z0-9_]*)
    )
    """,
    re.VERBOSE,
)


def _tokenize_condition(cond_text: str) -> Tuple[str, ...]:
    tokens: List[str] = []
    pos = 0
    n = len(cond_text)
    while pos < n:
        if cond_text[pos].isspace():
            pos += 1
            continue
        m = _COND_TOKEN_RE.match(cond_text, pos)
        if not m:
            raise RuleCompileError(
                f"Unexpected syntax in rule condition near: {cond_text[pos : pos + 24]!r}"
            )
        tok = m.group(0).strip()
        if tok:
            tokens.append(tok)
        pos = m.end()
    if not tokens:
        raise RuleCompileError("Rule condition section cannot be empty.")
    return tuple(tokens)


def _parse_int_literal(tok: str) -> int:
    if tok.startswith(("0x", "0X")):
        return int(tok, 16)
    if tok.endswith("KB"):
        return int(tok[:-2]) * 1024
    if tok.endswith("MB"):
        return int(tok[:-2]) * 1024 * 1024
    return int(tok)


class _ConditionEvaluator:
    """Safe recursive-descent evaluator for YARA rule condition expressions (no eval())."""

    def __init__(
        self,
        tokens: Sequence[str],
        matches_by_id: Dict[str, List[Tuple[int, bytes]]],
        filesize: int,
    ) -> None:
        self._tokens = tokens
        self._pos = 0
        self._matches = matches_by_id
        self._filesize = filesize

    def _peek(self) -> Optional[str]:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _consume(self, expected: Optional[str] = None) -> str:
        tok = self._peek()
        if tok is None:
            raise RuleCompileError("Unexpected end of condition expression.")
        if expected is not None and tok != expected:
            raise RuleCompileError(f"Expected '{expected}' in condition, got '{tok}'.")
        self._pos += 1
        return tok

    def evaluate(self) -> bool:
        val = self._parse_or()
        if self._peek() is not None:
            raise RuleCompileError(f"Unexpected trailing token '{self._peek()}' in condition.")
        return bool(val)

    def _parse_or(self) -> object:
        left = self._parse_and()
        while self._peek() == "or":
            self._consume("or")
            right = self._parse_and()
            left = bool(left) or bool(right)
        return left

    def _parse_and(self) -> object:
        left = self._parse_not()
        while self._peek() == "and":
            self._consume("and")
            right = self._parse_not()
            left = bool(left) and bool(right)
        return left

    def _parse_not(self) -> object:
        if self._peek() == "not":
            self._consume("not")
            return not bool(self._parse_not())
        return self._parse_comparison()

    def _parse_comparison(self) -> object:
        left = self._parse_primary()
        op = self._peek()
        if op in ("==", "!=", "<", "<=", ">", ">="):
            self._consume()
            right = self._parse_primary()
            a = int(left)  # type: ignore[arg-type]
            b = int(right)  # type: ignore[arg-type]
            if op == "==":
                return a == b
            if op == "!=":
                return a != b
            if op == "<":
                return a < b
            if op == "<=":
                return a <= b
            if op == ">":
                return a > b
            return a >= b
        return left

    def _resolve_string_set(self) -> List[str]:
        tok = self._peek()
        if tok == "them":
            self._consume("them")
            return list(self._matches.keys())
        self._consume("(")
        selected: List[str] = []
        while True:
            item = self._consume()
            if item.startswith("$") and item.endswith("*"):
                prefix = item[:-1]
                selected.extend(k for k in self._matches.keys() if k.startswith(prefix))
            elif item.startswith("$"):
                selected.append(item)
            else:
                raise RuleCompileError(f"Invalid string set member '{item}' in condition.")
            if self._peek() == ",":
                self._consume(",")
                continue
            break
        self._consume(")")
        return selected

    def _parse_primary(self) -> object:
        tok = self._peek()
        if tok is None:
            raise RuleCompileError("Unexpected end of condition.")

        if tok == "(":
            self._consume("(")
            val = self._parse_or()
            self._consume(")")
            return val

        if tok == "true":
            self._consume()
            return True
        if tok == "false":
            self._consume()
            return False
        if tok == "filesize":
            self._consume()
            return self._filesize

        if tok in ("any", "all", "none"):
            quant = self._consume()
            self._consume("of")
            targets = self._resolve_string_set()
            matched_cnt = sum(1 for sid in targets if self._matches.get(sid))
            if quant == "any":
                return matched_cnt >= 1
            if quant == "all":
                return len(targets) > 0 and matched_cnt == len(targets)
            return matched_cnt == 0

        if tok[0].isdigit():
            num = _parse_int_literal(self._consume())
            if self._peek() == "of":
                self._consume("of")
                targets = self._resolve_string_set()
                matched_cnt = sum(1 for sid in targets if self._matches.get(sid))
                return matched_cnt >= num
            return num

        if tok.startswith("#"):
            sid = "$" + self._consume()[1:]
            return len(self._matches.get(sid, []))

        if tok.startswith("@"):
            sid = "$" + self._consume()[1:]
            idx = 1
            if self._peek() == "[":
                self._consume("[")
                idx = int(self._parse_primary())  # type: ignore[arg-type]
                self._consume("]")
            hits = self._matches.get(sid, [])
            if 1 <= idx <= len(hits):
                return hits[idx - 1][0]
            return -1

        if tok.startswith("$"):
            sid = self._consume()
            hits = self._matches.get(sid, [])
            if self._peek() == "at":
                self._consume("at")
                target_off = int(self._parse_primary())  # type: ignore[arg-type]
                return any(off == target_off for off, _ in hits)
            if self._peek() == "in":
                self._consume("in")
                self._consume("(")
                lo = int(self._parse_primary())  # type: ignore[arg-type]
                self._consume("..")
                hi = int(self._parse_primary())  # type: ignore[arg-type]
                self._consume(")")
                return any(lo <= off <= hi for off, _ in hits)
            return bool(hits)

        raise RuleCompileError(f"Unsupported condition token '{tok}'.")


def _parse_pure_yara_source(source_text: str) -> List[_CompiledPureRule]:
    """Parse and compile a trusted YARA rule source without external dependencies."""
    cleaned = _strip_comments_preserving_strings(source_text)
    if _INCLUDE_DIRECTIVE_RE.search(cleaned):
        raise RuleCompileError("External 'include' directives are strictly disabled (includes=False).")

    rules: List[_CompiledPureRule] = []
    pos = 0
    n = len(cleaned)
    header_re = re.compile(
        r"\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([A-Za-z0-9_\s]+))?\s*\{"
    )

    while pos < n:
        while pos < n and cleaned[pos].isspace():
            pos += 1
        if pos >= n:
            break

        m = header_re.match(cleaned, pos)
        if not m:
            snippet = cleaned[pos : pos + 40].strip()
            raise RuleCompileError(f"Malformed YARA rule declaration near: {snippet!r}")

        rule_name = m.group(1)
        raw_tags = (m.group(2) or "").strip()
        tags = tuple(t for t in raw_tags.split() if t)

        # Find matching closing brace while skipping string literals and hex blocks.
        body_start = m.end()
        brace_depth = 1
        i = body_start
        in_str = False
        while i < n and brace_depth > 0:
            ch = cleaned[i]
            if in_str:
                if ch == "\\" and i + 1 < n:
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth -= 1
            i += 1

        if brace_depth != 0:
            raise RuleCompileError(f"Unclosed rule block for rule '{rule_name}'.")

        body = cleaned[body_start : i - 1]
        pos = i

        rules.append(_compile_rule_body(rule_name, tags, body))

    if not rules:
        raise RuleCompileError("Rule source contains zero valid YARA rules.")
    return rules


def _split_rule_sections(body: str) -> Dict[str, str]:
    """Split meta/strings/condition sections supporting both multiline and single-line rules."""
    # Find section headers outside quoted string literals and regexes.
    kw_re = re.compile(r"(?:^|[\s;}])(meta|strings|condition)\s*:")
    matches: List[Tuple[str, int, int]] = []
    i = 0
    n = len(body)
    in_str = False
    while i < n:
        ch = body[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        m = kw_re.match(body, i)
        if m:
            matches.append((m.group(1), m.start(1), m.end()))
            i = m.end()
            continue
        i += 1

    if not matches:
        raise RuleCompileError("Rule body is missing required 'condition:' section.")
    sections: Dict[str, str] = {}
    for idx, (sec_name, _kw_start, sec_end) in enumerate(matches):
        end = matches[idx + 1][1] if idx + 1 < len(matches) else len(body)
        sections[sec_name] = body[sec_end:end].strip()
    if "condition" not in sections:
        raise RuleCompileError("Rule body is missing required 'condition:' section.")
    return sections


def _parse_meta_description(meta_block: str) -> str:
    m = re.search(r'\bdescription\s*=\s*"((?:[^"\\]|\\.)*)"', meta_block)
    if not m:
        return ""
    try:
        return _decode_yara_string_literal(m.group(1)).decode("utf-8", errors="replace")
    except Exception:
        return m.group(1)


def _parse_strings_section(strings_block: str) -> Tuple[_CompiledStringDef, ...]:
    if not strings_block.strip():
        return ()

    defs: List[_CompiledStringDef] = []
    line_re = re.compile(
        r"""
        (\$[A-Za-z0-9_]*)\s*=\s*(?:
            "((?:[^"\\]|\\.)*)"([^\n]*) |
            \{([^}]*)\} |
            /((?:[^/\\]|\\.)*)/([ims]*)([^\n]*)
        )
        """,
        re.VERBOSE,
    )
    anon_idx = 1
    for m in line_re.finditer(strings_block):
        sid = m.group(1)
        if sid == "$":
            sid = f"$_anon_{anon_idx}"
            anon_idx += 1

        if m.group(2) is not None:
            raw_lit = m.group(2)
            mods = set((m.group(3) or "").split())
            lit_bytes = _decode_yara_string_literal(raw_lit)
            nocase = "nocase" in mods
            wide = "wide" in mods
            ascii_flag = "ascii" in mods or not wide
            fullword = "fullword" in mods

            flags = re.IGNORECASE if nocase else 0
            pats: List[re.Pattern[bytes]] = []
            if ascii_flag:
                pats.append(re.compile(re.escape(lit_bytes), flags))
            if wide:
                wide_bytes = b"".join(bytes([b, 0]) for b in lit_bytes)
                pats.append(re.compile(re.escape(wide_bytes), flags))
            defs.append(_CompiledStringDef(identifier=sid, patterns=tuple(pats), fullword=fullword))
        elif m.group(4) is not None:
            hex_pat = _compile_hex_string(m.group(4))
            defs.append(_CompiledStringDef(identifier=sid, patterns=(hex_pat,)))
        elif m.group(5) is not None:
            regex_src = m.group(5)
            rflags_str = m.group(6) or ""
            mods = set((m.group(7) or "").split())
            rflags = 0
            if "i" in rflags_str or "nocase" in mods:
                rflags |= re.IGNORECASE
            if "s" in rflags_str:
                rflags |= re.DOTALL
            if "m" in rflags_str:
                rflags |= re.MULTILINE
            try:
                compiled_re = re.compile(regex_src.encode("utf-8"), rflags)
            except re.error as exc:
                raise RuleCompileError(f"Invalid regex in string '{sid}': {exc}") from exc
            defs.append(
                _CompiledStringDef(
                    identifier=sid,
                    patterns=(compiled_re,),
                    fullword="fullword" in mods,
                )
            )

    return tuple(defs)


def _compile_rule_body(rule_name: str, tags: Tuple[str, ...], body: str) -> _CompiledPureRule:
    sections = _split_rule_sections(body)
    description = _parse_meta_description(sections.get("meta", ""))
    string_defs = _parse_strings_section(sections.get("strings", ""))
    cond_tokens = _tokenize_condition(sections["condition"])

    # Dry-run condition validation against empty matches so syntax errors fail at compile time.
    empty_map: Dict[str, List[Tuple[int, bytes]]] = {s.identifier: [] for s in string_defs}
    _ConditionEvaluator(cond_tokens, empty_map, 0).evaluate()

    return _CompiledPureRule(
        name=rule_name,
        namespace="default",
        tags=tags,
        description=description,
        strings=string_defs,
        condition_tokens=cond_tokens,
    )


def _is_word_byte(b: int) -> bool:
    return (48 <= b <= 57) or (65 <= b <= 90) or (97 <= b <= 122) or b == 95


# ---------------------------------------------------------------------------
# Public YaraEngine Facade (Section 4.1)
# ---------------------------------------------------------------------------


class YaraEngine:
    """Facade encapsulating yara-python (when present) or built-in stdlib YARA matcher."""

    _limits_lock = threading.Lock()
    _limits_configured = False

    def __init__(self, *, force_builtin: bool = False) -> None:
        self._use_native = (_yara is not None) and (not force_builtin)
        self._native_rules: object = None
        self._pure_rules: List[_CompiledPureRule] = []
        self._compiled = False

    @classmethod
    def version_label(cls) -> str:
        if _yara is not None:
            ver = getattr(_yara, "__version__", "unknown")
            return f"yara-python {ver}"
        return "builtin-python-yara (stdlib)"

    @classmethod
    def configure_limits_once(cls) -> None:
        """Process-global YARA preview limit guard (Section 4.2)."""
        with cls._limits_lock:
            if cls._limits_configured:
                return
            if _yara is not None and hasattr(_yara, "set_config"):
                try:
                    _yara.set_config(max_match_data=MAX_MATCH_PREVIEW_BYTES)
                except Exception:
                    pass
            cls._limits_configured = True

    def compile_trusted(self, source_text: str) -> None:
        """Compile already-captured strict UTF-8 rule source with includes=False."""
        self.configure_limits_once()
        if not source_text or not source_text.strip():
            raise RuleCompileError("Rule source file is empty.")

        cleaned = _strip_comments_preserving_strings(source_text)
        if _INCLUDE_DIRECTIVE_RE.search(cleaned):
            raise RuleCompileError(
                "External 'include' directives are disabled by security policy (includes=False)."
            )

        if self._use_native and _yara is not None:
            try:
                self._native_rules = _yara.compile(source=source_text, includes=False)
                self._compiled = True
                return
            except Exception as exc:
                raise RuleCompileError(f"YARA compilation failed: {exc}") from exc

        self._pure_rules = _parse_pure_yara_source(source_text)
        self._compiled = True

    def match_bytes(
        self,
        data: bytes,
        timeout_sec: int,
        on_warning: Optional[Callable[[str], None]] = None,
    ) -> Tuple[RuleMatch, ...]:
        """Match in-memory captured bytes against compiled rules with timeout & bounded evidence."""
        if not self._compiled:
            raise RuleCompileError("YaraEngine.compile_trusted() must be called before matching.")

        if self._use_native and self._native_rules is not None:
            return self._match_native(data, timeout_sec, on_warning)
        return self._match_builtin(data, timeout_sec, on_warning)

    def _match_native(
        self,
        data: bytes,
        timeout_sec: int,
        on_warning: Optional[Callable[[str], None]],
    ) -> Tuple[RuleMatch, ...]:
        assert _yara is not None
        try:
            raw_matches = self._native_rules.match(data=data, timeout=timeout_sec)  # type: ignore[attr-defined]
        except _yara.TimeoutError as exc:
            raise RuleTimeoutError(f"YARA match exceeded {timeout_sec}s timeout.") from exc
        except Exception as exc:
            raise RuntimeError(f"YARA runtime error: {exc}") from exc

        results: List[RuleMatch] = []
        ev_counter = 1
        for m in raw_matches:
            observations: List[EvidenceObservation] = []
            rule_truncated = False
            meta = getattr(m, "meta", {}) or {}
            description = str(meta.get("description", ""))

            for sm in getattr(m, "strings", ()):
                # Support both yara-python >= 4.3 (StringMatch objects) and older tuples.
                if hasattr(sm, "identifier") and hasattr(sm, "instances"):
                    ident = str(sm.identifier)
                    for inst in sm.instances:
                        if len(observations) >= MAX_OBSERVATIONS_PER_RULE:
                            rule_truncated = True
                            break
                        raw_bytes = bytes(getattr(inst, "matched_data", b""))
                        escaped, cut = _escape_matched_bytes(raw_bytes)
                        if cut:
                            rule_truncated = True
                        observations.append(
                            EvidenceObservation(
                                evidence_id=f"E{ev_counter}",
                                source_type=f"yara_string:{ident}",
                                offset=int(getattr(inst, "offset", 0)),
                                escaped_value=escaped,
                                truncated=cut,
                            )
                        )
                        ev_counter += 1
                elif isinstance(sm, tuple) and len(sm) >= 3:
                    if len(observations) >= MAX_OBSERVATIONS_PER_RULE:
                        rule_truncated = True
                        break
                    off, ident, raw_bytes = sm[0], str(sm[1]), bytes(sm[2])
                    escaped, cut = _escape_matched_bytes(raw_bytes)
                    if cut:
                        rule_truncated = True
                    observations.append(
                        EvidenceObservation(
                            evidence_id=f"E{ev_counter}",
                            source_type=f"yara_string:{ident}",
                            offset=int(off),
                            escaped_value=escaped,
                            truncated=cut,
                        )
                    )
                    ev_counter += 1

            if rule_truncated and on_warning is not None:
                on_warning(
                    f"Rule '{m.rule}' evidence reached bounded preview/observation cap; remaining matches omitted."
                )

            results.append(
                RuleMatch(
                    rule=str(m.rule),
                    namespace=str(getattr(m, "namespace", "default")),
                    tags=tuple(str(t) for t in getattr(m, "tags", ())),
                    description=description,
                    observations=tuple(observations),
                    evidence_truncated=rule_truncated,
                )
            )
        return tuple(results)

    def _match_builtin(
        self,
        data: bytes,
        timeout_sec: int,
        on_warning: Optional[Callable[[str], None]],
    ) -> Tuple[RuleMatch, ...]:
        deadline = time.monotonic() + max(0.05, float(timeout_sec))
        filesize = len(data)
        results: List[RuleMatch] = []
        ev_counter = 1

        for rule in self._pure_rules:
            if time.monotonic() > deadline:
                raise RuleTimeoutError(f"Rule matching exceeded {timeout_sec}s timeout.")

            matches_by_id: Dict[str, List[Tuple[int, bytes]]] = {}
            for sdef in rule.strings:
                hits: List[Tuple[int, bytes]] = []
                for pat in sdef.patterns:
                    for m in pat.finditer(data):
                        if time.monotonic() > deadline:
                            raise RuleTimeoutError(f"Rule matching exceeded {timeout_sec}s timeout.")
                        start, end = m.start(), m.end()
                        if sdef.fullword:
                            if start > 0 and _is_word_byte(data[start - 1]):
                                continue
                            if end < filesize and _is_word_byte(data[end]):
                                continue
                        hits.append((start, m.group(0)))
                        if len(hits) >= MAX_OBSERVATIONS_PER_RULE * 2:
                            break
                hits.sort(key=lambda item: item[0])
                matches_by_id[sdef.identifier] = hits

            if not _ConditionEvaluator(rule.condition_tokens, matches_by_id, filesize).evaluate():
                continue

            observations: List[EvidenceObservation] = []
            rule_truncated = False
            for sdef in rule.strings:
                for off, matched_bytes in matches_by_id.get(sdef.identifier, ()):
                    if len(observations) >= MAX_OBSERVATIONS_PER_RULE:
                        rule_truncated = True
                        break
                    escaped, cut = _escape_matched_bytes(matched_bytes)
                    if cut:
                        rule_truncated = True
                    observations.append(
                        EvidenceObservation(
                            evidence_id=f"E{ev_counter}",
                            source_type=f"yara_string:{sdef.identifier}",
                            offset=off,
                            escaped_value=escaped,
                            truncated=cut,
                        )
                    )
                    ev_counter += 1
                if rule_truncated:
                    break

            if rule_truncated and on_warning is not None:
                on_warning(
                    f"Rule '{rule.name}' evidence reached bounded preview/observation cap; remaining matches omitted."
                )

            results.append(
                RuleMatch(
                    rule=rule.name,
                    namespace=rule.namespace,
                    tags=rule.tags,
                    description=rule.description,
                    observations=tuple(observations),
                    evidence_truncated=rule_truncated,
                )
            )

        return tuple(results)
