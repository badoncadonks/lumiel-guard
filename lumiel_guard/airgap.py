"""Lumiel Air-Gap: Zero-Injection Safe Reader (Isolation by Construction).

Implements a 3-barrier architecture to isolate untrusted external content:
1. Pre-flight detection (`scan_text` in strict External-Data Mode).
2. Data-Only Quarantine (`schema_only` mode): extracts ONLY strictly inert,
   validated numeric counts and ISO/calendar dates — NEVER headings, domains,
   or free-form attacker strings — so raw untrusted prose never enters the
   LLM's instruction stream.
3. Cryptographic Spotlighting + Optional Persisted CaMeL Session Tainting:
   when prose must be summarized (`spotlighted` mode) and passes pre-flight,
   it is stripped of hidden Unicode/Markdown beacons and wrapped in a
   cryptographic-nonce `<untrusted_...>` envelope (which reduces — but does not
   eliminate — prompt-injection risk). Session taint is only persisted when
   `state_path` is provided (`session_tainted` reflects actual persistence).

Zero external dependencies (Python 3.10+ standard library only).

Dual-LLM / Typed Plan-Then-Execute (v2):
- `TypedFieldSpec` & `TypedSchemaExtractor`: closed scalar types ONLY (`enum`, `bool`,
  bounded finite `int`/`float`, calendar-valid `iso_date`, strict-regex `safe_id`, and
  `bounded_list` of closed scalars). Zero free text, duplicate JSON keys, NaN/Infinity,
  undeclared keys, deep nesting, or oversized payloads.
- `PlanStep` & `DualLLMPlanExecutor`: pre-commits execution steps before any untrusted
  content is read; the Reader LLM has zero tools/secrets and its output must validate
  strictly through `TypedSchemaExtractor`. Raw untrusted prose never reaches the Executor.
- Honest architectural boundary: closed-type extraction guarantees zero free-text
  instruction smuggling and zero unscheduled tool calls, while a compromised Reader LLM
  can still choose an incorrect value *inside* the closed domain (e.g. flipping a boolean
  or picking a wrong enum option). High-impact steps should therefore use
  `requires_human_approval=True` or deterministic numeric caps.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from datetime import date
import json
import math
import re
from typing import Any, Callable, Literal, Sequence

from .containment import consume_human_approval, file_lock
from .detector import scan_text, strip_hidden_unicode
from .session_guard import load_session_state, mark_session_tainted, save_session_state
from .spotlighting import sanitize_markdown_and_urls, spotlight_untrusted

_ISO_DATE_RE = re.compile(r"\b(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\b")
_STRICT_NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_])[$€£]?\d{1,12}(?:[.,]\d{1,4})*%?(?![A-Za-z0-9_])")
_URL_RE = re.compile(r"https?://[^\s<>\"']{3,200}", re.IGNORECASE)


def _extract_inert_facts(text: str) -> dict[str, Any]:
    """Extract strictly inert, attacker-string-free facts (counts, validated ISO dates, numbers).

    Deliberately omits headings, domain names, filenames, or any attacker-controlled
    free text so no natural-language instruction can smuggle through `schema_only`.
    """
    clean = strip_hidden_unicode(text or "")
    lines = clean.splitlines()
    words = clean.split()
    dates = sorted(set(_ISO_DATE_RE.findall(clean)))[:20]
    numbers = _STRICT_NUMBER_RE.findall(clean)[:30]
    url_count = len(_URL_RE.findall(clean))
    return {
        "char_count": len(clean),
        "word_count": len(words),
        "line_count": len(lines),
        "url_count": url_count,
        "validated_iso_dates": dates,
        "numbers_sample": numbers,
    }


def safe_read_untrusted(
    text: str,
    *,
    source: str = "external",
    mode: Literal["schema_only", "spotlighted"] = "spotlighted",
    datamark: bool = False,
    state_path: str | None = None,
) -> dict[str, Any]:
    """Read untrusted external data through the Lumiel Air-Gap barrier.

    - Always runs strict External-Data Mode detection first.
    - Persists CaMeL session taint ONLY when `state_path` is provided
      (`session_tainted` truthfully reports whether taint was persisted).
    - On `BLOCK`: raw untrusted text is withheld (`safe_content=None`). In
      `schema_only` mode, `user_alert` contains only rule IDs (zero attacker excerpts).
    - In `schema_only` mode: returns ONLY validated counts, numbers, and ISO dates
      (zero headings, domains, or raw prose).
    - In `spotlighted` mode (when `ALLOW`/`WARN`): returns Markdown-sanitized,
      cryptographic-nonce Spotlighted text (reduces risk, does not guarantee 100%).
    """
    src = source if source in (
        "url", "html", "pdf", "email", "office", "ics", "image", "media",
        "molecule", "repo_file", "untrusted", "tool_output", "external",
    ) else "external"

    scan = scan_text(text or "", source_type=src, visible_mode="strict")
    facts = _extract_inert_facts(text or "")

    # Truthfully track whether CaMeL session taint was persisted to disk
    session_tainted = False
    if state_path:
        st = load_session_state(state_path)
        mark_session_tainted(st, source=src, tool="lumiel_safe_read")
        save_session_state(st, state_path)
        session_tainted = True

    if scan.verdict == "BLOCK":
        blocked_rules = sorted({f.rule for f in scan.findings})
        alert_msg = (
            f"Lumiel Guard blocked untrusted '{src}' content (rules: {', '.join(blocked_rules[:6])}). "
            "Raw untrusted text was withheld in schema_only mode."
            if mode == "schema_only"
            else scan.to_dict().get("user_alert", "")
        )
        return {
            "verdict": "BLOCK",
            "mode": mode,
            "trust_level": "QUARANTINED_BLOCKED",
            "raw_text_withheld": True,
            "do_not_navigate": True,
            "session_tainted": session_tainted,
            "user_alert": alert_msg,
            "blocked_rules": blocked_rules,
            "inert_facts": facts,
            "safe_content": None,
        }

    if mode == "schema_only":
        return {
            "verdict": scan.verdict,
            "mode": "schema_only",
            "trust_level": "INERT_SCHEMA_ONLY",
            "raw_text_withheld": True,
            "do_not_navigate": False,
            "session_tainted": session_tainted,
            "inert_facts": facts,
            "safe_content": None,
            "system_guidance": (
                "Raw untrusted prose, headings, and domain strings were withheld by Lumiel Air-Gap "
                "(schema_only mode). Only validated numeric counts and ISO dates are provided."
            ),
        }

    sanitized = sanitize_markdown_and_urls(strip_hidden_unicode(text or ""))["sanitized"]
    spot = spotlight_untrusted(
        sanitized,
        source=src,
        mode="both" if datamark else "delimiter",
        sanitize_markdown=True,
    )
    return {
        "verdict": scan.verdict,
        "mode": "spotlighted",
        "trust_level": "UNTRUSTED_DATA_ONLY",
        "raw_text_withheld": False,
        "do_not_navigate": False,
        "session_tainted": session_tainted,
        "inert_facts": facts,
        "safe_content": spot["wrapped"],
        "delimiter_tag": spot["tag"],
        "system_guidance": (
            spot["system_guidance"]
            + " Note: Spotlighting reduces risk but does not guarantee 100% immunity against novel attacks."
        ),
    }


# ----------------------------------------------------------------------
# Cycle L5: Dual-LLM / Typed Plan-Then-Execute Mode (v2)
# ----------------------------------------------------------------------

_ALLOWED_SCALAR_TYPES = frozenset({"enum", "bool", "int", "float", "iso_date", "safe_id"})
_ALLOWED_FIELD_TYPES = _ALLOWED_SCALAR_TYPES | frozenset({"bounded_list"})
_MAX_ENUM_VALUES = 64
_MAX_SCHEMA_FIELDS = 64
_MAX_LIST_ITEMS = 32
_MAX_SAFE_ID_LEN = 64
_MAX_PATTERN_LEN = 128
_MAX_TYPED_JSON_BYTES = 65536
_MAX_TYPED_JSON_DEPTH = 4
_STRICT_ISO_DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_SAFE_ENUM_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$")
_SAFE_ID_BASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-:/]{0,63}$")
_UNSAFE_PATTERN_TOKENS = (
    "\\s", "\\S", "\\D", "\\W", "\\n", "\\r", "\\t", "\\b", "\\B",
    "(?=", "(?!", "(?<=", "(?<!", "(?:", "(?P", ".*", ".+", ".?",
    ";", "|", "<", ">", "'", '"', "`", " ", "\n", "\r", "\t",
)
_BACKREF_RE = re.compile(r"\\[1-9]")
_NESTED_QUANT_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*?{]")
_DANGEROUS_SAFE_ID_PROBES = ("a b", "a\nb", "$(id)", ";rm", "<script>", "a|b", "![x](y)")


def _validate_safe_id_pattern(pattern: str) -> re.Pattern[str]:
    """Compile and safety-validate a `safe_id` regex (zero wildcards, whitespace, ReDoS, or metachars)."""
    pat = str(pattern or "")
    if not pat or len(pat) > _MAX_PATTERN_LEN:
        raise ValueError("safe_id pattern must be non-empty and <= 128 characters.")
    if not pat.isascii() or any(ord(ch) < 32 or ord(ch) == 127 for ch in pat):
        raise ValueError("safe_id pattern must be printable ASCII only.")
    # Require explicit anchors so match cannot succeed with trailing/leading injection text.
    if not (pat.startswith("^") and pat.endswith("$")) or len(pat) < 3:
        raise ValueError("safe_id pattern must be non-empty and anchored with '^' and '$'.")
    interior = pat[1:-1]
    if "$" in interior or "^" in interior:
        raise ValueError("Interior anchors/negated classes ('$', '^') rejected in safe_id pattern.")
    for tok in _UNSAFE_PATTERN_TOKENS:
        if tok in interior:
            raise ValueError("Unsafe token rejected in safe_id pattern.")
    if _BACKREF_RE.search(pat):
        raise ValueError("Backreferences rejected in safe_id pattern.")
    if _NESTED_QUANT_RE.search(pat):
        raise ValueError("Nested quantifiers (ReDoS risk) rejected in safe_id pattern.")

    # Linear scan distinguishing `[...]` character classes from outer syntax:
    # - unescaped `.` outside `[...]` rejected (literal `.` inside `[...]` allowed)
    # - any quantified group `(...)` containing an inner quantifier (`+`, `*`, `?`, `{`) or `|` rejected
    # - consecutive quantifiers rejected
    in_class = False
    group_stack: list[dict[str, bool]] = []
    i = 0
    n = len(pat)
    prev_was_quant = False
    var_quant_count = 0
    while i < n:
        ch = pat[i]
        if ch == "\\":
            prev_was_quant = False
            i += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            i += 1
            continue
        if ch == "[":
            in_class = True
            prev_was_quant = False
            i += 1
            continue
        if ch == "(":
            group_stack.append({"has_quant": False, "has_alt": False})
            prev_was_quant = False
            i += 1
            continue
        if ch == ")":
            if not group_stack:
                raise ValueError("Unbalanced group in safe_id pattern.")
            grp = group_stack.pop()
            # Check if this group is followed by a quantifier.
            nxt = pat[i + 1] if i + 1 < n else ""
            if nxt in ("+", "*", "?", "{") and (grp["has_quant"] or grp["has_alt"]):
                raise ValueError("Quantified group with inner quantifier/alternation (ReDoS risk) rejected.")
            if group_stack and (grp["has_quant"] or nxt in ("+", "*", "?", "{")):
                group_stack[-1]["has_quant"] = True
            if group_stack and grp["has_alt"]:
                group_stack[-1]["has_alt"] = True
            prev_was_quant = False
            i += 1
            continue
        if ch == "|":
            if group_stack:
                group_stack[-1]["has_alt"] = True
            prev_was_quant = False
            i += 1
            continue
        if ch in ("+", "*", "?", "{"):
            if prev_was_quant:
                raise ValueError("Consecutive quantifiers rejected in safe_id pattern.")
            if group_stack:
                group_stack[-1]["has_quant"] = True
            if ch == "{":
                end_b = pat.find("}", i + 1)
                if end_b == -1:
                    raise ValueError("Unclosed brace quantifier in safe_id pattern.")
                brace_inner = pat[i + 1 : end_b].strip()
                if "," in brace_inner:
                    parts = [p.strip() for p in brace_inner.split(",", 1)]
                    if not (parts[0] and parts[1] and parts[0] == parts[1]):
                        var_quant_count += 1
                if var_quant_count > 3:
                    raise ValueError("Excessive variable quantifiers (ReDoS risk) rejected in safe_id pattern.")
                i = end_b + 1
                prev_was_quant = True
                continue
            var_quant_count += 1
            if var_quant_count > 3:
                raise ValueError("Excessive variable quantifiers (ReDoS risk) rejected in safe_id pattern.")
            prev_was_quant = True
            i += 1
            continue
        if ch == ".":
            raise ValueError("Unescaped wildcard '.' rejected in safe_id pattern.")
        prev_was_quant = False
        i += 1

    if in_class or group_stack:
        raise ValueError("Unbalanced class or group in safe_id pattern.")
    try:
        compiled = re.compile(pat, re.ASCII)
    except re.error as exc:
        raise ValueError("Invalid safe_id regex.") from exc
    for probe in _DANGEROUS_SAFE_ID_PROBES:
        if compiled.fullmatch(probe):
            raise ValueError("safe_id pattern failed safety probe check.")
    return compiled


def _has_forbidden_chars(text: str) -> bool:
    if not text:
        return True
    for ch in text:
        cp = ord(ch)
        if cp < 32 or cp == 127:
            return True
        if (
            cp in (0x00AD, 0x034F, 0x061C, 0xFEFF)
            or 0x200B <= cp <= 0x200F
            or 0x202A <= cp <= 0x202E
            or 0x2060 <= cp <= 0x206F
            or 0xFE00 <= cp <= 0xFE0F
            or 0xE0000 <= cp <= 0xE01EF
        ):
            return True
    return False


def _json_depth(node: Any, cur: int = 1) -> int:
    if isinstance(node, dict):
        if not node:
            return cur
        return max(_json_depth(v, cur + 1) for v in node.values())
    if isinstance(node, list):
        if not node:
            return cur
        return max(_json_depth(item, cur + 1) for item in node)
    return cur


def _check_json_depth_linear(raw_str: str, max_depth: int = _MAX_TYPED_JSON_DEPTH) -> None:
    """Linear O(N) bracket-depth pre-check BEFORE `json.loads` (prevents RecursionError DoS)."""
    depth = 0
    in_str = False
    esc = False
    for ch in raw_str:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise ValueError(f"Typed JSON nesting exceeds max depth {max_depth}.")
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                raise ValueError("Malformed JSON brackets.")


def _strict_json_loads(raw_json: str | bytes) -> Any:
    raw_bytes = raw_json.encode("utf-8", errors="strict") if type(raw_json) is str else (bytes(raw_json) if isinstance(raw_json, (bytes, bytearray)) else None)
    if raw_bytes is None:
        raise ValueError("Typed JSON payload must be str or bytes.")
    if len(raw_bytes) > _MAX_TYPED_JSON_BYTES:
        raise ValueError(f"Typed JSON payload exceeds {_MAX_TYPED_JSON_BYTES} bytes.")
    raw_str = raw_bytes.decode("utf-8", errors="strict")
    stripped = raw_str.strip()
    if not stripped.startswith("{") or not stripped.endswith("}"):
        raise ValueError("Typed JSON payload must be a bare JSON object (no prose or fences).")
    _check_json_depth_linear(stripped, max_depth=_MAX_TYPED_JSON_DEPTH)

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("Duplicate JSON key rejected.")
            obj[k] = v
        return obj

    def _no_const(val: str) -> Any:
        raise ValueError("Non-finite JSON constant rejected.")

    parsed = json.loads(stripped, object_pairs_hook=_no_dups, parse_constant=_no_const)
    if type(parsed) is not dict:
        raise ValueError("Typed JSON root must be an object.")
    return parsed


@dataclass(frozen=True)
class TypedFieldSpec:
    """Closed-domain scalar or bounded-list field specification (zero free text allowed)."""

    name: str
    field_type: str
    enum_values: tuple[str, ...] = ()
    min_value: int | float | None = None
    max_value: int | float | None = None
    pattern: str = r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$"
    item_type: str = ""
    max_items: int = 0
    _compiled_pattern: re.Pattern[str] | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.name or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", self.name):
            raise ValueError(f"Invalid field name: {self.name!r}")
        if self.field_type not in _ALLOWED_FIELD_TYPES:
            raise ValueError(
                f"Disallowed field_type {self.field_type!r}. Only closed types {sorted(_ALLOWED_FIELD_TYPES)} are permitted."
            )
        if self.field_type == "bounded_list":
            if self.item_type not in _ALLOWED_SCALAR_TYPES:
                raise ValueError(f"bounded_list item_type must be one of {sorted(_ALLOWED_SCALAR_TYPES)}.")
            if not isinstance(self.max_items, int) or isinstance(self.max_items, bool) or not (1 <= self.max_items <= _MAX_LIST_ITEMS):
                raise ValueError(f"bounded_list max_items must be between 1 and {_MAX_LIST_ITEMS}.")
            effective = self.item_type
        else:
            effective = self.field_type

        if effective == "enum":
            if not self.enum_values or len(self.enum_values) > _MAX_ENUM_VALUES:
                raise ValueError(f"enum must declare 1..{_MAX_ENUM_VALUES} closed values.")
            for val in self.enum_values:
                if not isinstance(val, str) or _has_forbidden_chars(val) or not _SAFE_ENUM_TOKEN_RE.fullmatch(val):
                    raise ValueError(f"Unsafe or invalid enum token: {val!r}")
        elif effective in ("int", "float"):
            if self.min_value is None or self.max_value is None:
                raise ValueError(f"{effective} field {self.name!r} requires finite min_value and max_value.")
            if isinstance(self.min_value, bool) or isinstance(self.max_value, bool):
                raise ValueError(f"{effective} bounds cannot be booleans.")
            if not math.isfinite(float(self.min_value)) or not math.isfinite(float(self.max_value)):
                raise ValueError(f"{effective} bounds must be finite.")
            if float(self.min_value) > float(self.max_value):
                raise ValueError(f"{effective} min_value cannot exceed max_value.")
        elif effective == "safe_id":
            compiled = _validate_safe_id_pattern(self.pattern)
            object.__setattr__(self, "_compiled_pattern", compiled)

    def validate_value(self, value: Any) -> Any:
        """Strictly validate a value against this closed field specification."""
        if self.field_type == "bounded_list":
            if type(value) is not list:
                raise ValueError("Field must be a strict list.")
            if len(value) > self.max_items:
                raise ValueError(f"Field exceeds max_items={self.max_items}.")
            return [self._validate_scalar(self.item_type, item) for item in value]
        return self._validate_scalar(self.field_type, value)

    def _validate_scalar(self, kind: str, value: Any) -> Any:
        if kind == "enum":
            if type(value) is not str or _has_forbidden_chars(value) or value not in self.enum_values:
                raise ValueError("Field value not in allowed enum domain.")
            return value
        if kind == "bool":
            if type(value) is not bool:
                raise ValueError("Field must be a strict boolean.")
            return value
        if kind == "int":
            if type(value) is not int:
                raise ValueError("Field must be a strict integer.")
            if value < self.min_value or value > self.max_value:  # type: ignore[operator]
                raise ValueError("Field integer out of bounds.")
            return value
        if kind == "float":
            if type(value) not in (int, float):
                raise ValueError("Field must be a strict finite number.")
            fval = float(value)
            if not math.isfinite(fval) or fval < float(self.min_value) or fval > float(self.max_value):  # type: ignore[arg-type]
                raise ValueError("Field float out of bounds.")
            if fval == 0.0:
                fval = 0.0  # normalize -0.0 -> 0.0
            return fval
        if kind == "iso_date":
            if type(value) is not str or _has_forbidden_chars(value) or not _STRICT_ISO_DATE_RE.fullmatch(value):
                raise ValueError("Field must be strict YYYY-MM-DD.")
            date.fromisoformat(value)  # validates real calendar date (rejects 2026-02-30)
            return value
        if kind == "safe_id":
            if type(value) is not str or len(value) > _MAX_SAFE_ID_LEN or _has_forbidden_chars(value):
                raise ValueError("Field invalid safe_id.")
            if ".." in value:
                raise ValueError("Path traversal '..' rejected in safe_id.")
            if not _SAFE_ID_BASE_RE.fullmatch(value):
                raise ValueError("Field safe_id contains disallowed characters.")
            assert self._compiled_pattern is not None
            if not self._compiled_pattern.fullmatch(value):
                raise ValueError("Field safe_id does not match declared pattern.")
            return value
        raise ValueError("Unsupported scalar kind.")

    def to_schema_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "field_type": self.field_type}
        if self.field_type == "enum" or self.item_type == "enum":
            out["enum_values"] = list(self.enum_values)
        if self.min_value is not None:
            out["min_value"] = self.min_value
        if self.max_value is not None:
            out["max_value"] = self.max_value
        if self.field_type == "safe_id" or self.item_type == "safe_id":
            out["pattern"] = self.pattern
        if self.field_type == "bounded_list":
            out["item_type"] = self.item_type
            out["max_items"] = self.max_items
        return out


class TypedSchemaExtractor:
    """Strictly validates a JSON object against a closed list of `TypedFieldSpec` fields."""

    def __init__(self, fields: Sequence[TypedFieldSpec]) -> None:
        if not fields or len(fields) > _MAX_SCHEMA_FIELDS:
            raise ValueError(f"TypedSchemaExtractor requires 1..{_MAX_SCHEMA_FIELDS} TypedFieldSpec items.")
        by_name: dict[str, TypedFieldSpec] = {}
        for spec in fields:
            if spec.name in by_name:
                raise ValueError("Duplicate schema field rejected.")
            by_name[spec.name] = spec
        self._fields = by_name

    @property
    def fields(self) -> dict[str, TypedFieldSpec]:
        return dict(self._fields)

    def describe(self) -> dict[str, Any]:
        return {
            "schema_version": 2,
            "strict_closed_types_only": True,
            "fields": [s.to_schema_dict() for s in self._fields.values()],
        }

    def extract(self, raw_json: str | bytes | dict[str, Any]) -> dict[str, Any]:
        """Parse and validate `raw_json`; fails closed (`ok=False`, `data=None`) with zero attacker echo."""
        try:
            if type(raw_json) is dict:
                if _json_depth(raw_json) > _MAX_TYPED_JSON_DEPTH:
                    raise ValueError(f"Typed JSON nesting exceeds max depth {_MAX_TYPED_JSON_DEPTH}.")
                parsed = raw_json
            else:
                parsed = _strict_json_loads(raw_json)

            extra_count = len(set(parsed.keys()) - set(self._fields.keys()))
            if extra_count:
                raise ValueError(f"Undeclared extra key(s) rejected (count={extra_count}).")
            missing_count = len(set(self._fields.keys()) - set(parsed.keys()))
            if missing_count:
                raise ValueError(f"Missing required field(s) (count={missing_count}).")

            validated: dict[str, Any] = {}
            for name, spec in self._fields.items():
                validated[name] = spec.validate_value(parsed[name])
            return {"ok": True, "data": validated, "error": None}
        except (ValueError, TypeError, RecursionError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            # Never echo untrusted JSON keys, values, or snippets in error strings.
            if isinstance(exc, RecursionError):
                return {"ok": False, "data": None, "error": "Typed JSON nesting exceeded safe depth."}
            if isinstance(exc, json.JSONDecodeError):
                return {"ok": False, "data": None, "error": "Malformed JSON payload."}
            if isinstance(exc, UnicodeDecodeError):
                return {"ok": False, "data": None, "error": "Invalid UTF-8 payload."}
            return {"ok": False, "data": None, "error": str(exc)[:160]}


@dataclass(frozen=True)
class PlanStep:
    """Pre-committed execution step bound strictly to validated closed-type schema slots."""

    step_id: str
    tool_name: str
    static_args: dict[str, Any] = field(default_factory=dict)
    slot_bindings: dict[str, str] = field(default_factory=dict)
    requires_human_approval: bool = False
    condition: Callable[[dict[str, Any]], bool] | None = None

    def __post_init__(self) -> None:
        # Deep-copy mutable mappings at construction so external edits cannot mutate committed steps.
        object.__setattr__(self, "static_args", copy.deepcopy(dict(self.static_args or {})))
        object.__setattr__(self, "slot_bindings", copy.deepcopy(dict(self.slot_bindings or {})))


class DualLLMPlanExecutor:
    """Isolates untrusted data via a tool-less Reader LLM and executes only pre-committed `PlanStep`s."""

    def __init__(self, *, schema: TypedSchemaExtractor, steps: Sequence[PlanStep]) -> None:
        self.schema = schema
        snapshots: list[PlanStep] = []
        valid_fields = set(schema.fields.keys())
        for step in steps:
            snap = PlanStep(
                step_id=str(step.step_id),
                tool_name=str(step.tool_name),
                static_args=copy.deepcopy(dict(step.static_args or {})),
                slot_bindings=copy.deepcopy(dict(step.slot_bindings or {})),
                requires_human_approval=bool(step.requires_human_approval),
                condition=step.condition,
            )
            for _arg, field_name in snap.slot_bindings.items():
                if field_name not in valid_fields:
                    raise ValueError("PlanStep binds unknown schema field.")
            snapshots.append(snap)
        self._steps: tuple[PlanStep, ...] = tuple(snapshots)

    def run(
        self,
        untrusted_text: str,
        reader_fn: Callable[[str, dict[str, Any]], str | bytes | dict[str, Any]],
        executor_fn: Callable[[str, dict[str, Any]], Any],
        *,
        state_path: str | Path | None = None,
        key_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Run Reader (zero tools/secrets) -> strict closed-type validation -> pre-committed Executor steps."""
        if state_path:
            with file_lock(state_path):
                st = load_session_state(state_path, key_path=key_path)
                if st.get("corrupted_state"):
                    return {
                        "verdict": "BLOCK",
                        "rule": "corrupted_session_state",
                        "error": "Session state corrupted or tampered; failing closed.",
                        "extracted": None,
                        "executed_steps": [],
                    }
                if st.get("frozen"):
                    return {
                        "verdict": "BLOCK",
                        "rule": "session_frozen",
                        "error": "Session is frozen; human unfreeze required.",
                        "extracted": None,
                        "executed_steps": [],
                    }
                mark_session_tainted(st, source="dual_llm_reader", tool="dual_llm_reader")
                save_session_state(st, state_path, key_path=key_path)

        try:
            raw_reader_out = reader_fn(str(untrusted_text or ""), self.schema.describe())
        except Exception as exc:
            return {
                "verdict": "BLOCK",
                "rule": "dual_llm_reader_error",
                "error": f"{type(exc).__name__}",
                "extracted": None,
                "executed_steps": [],
            }

        ext = self.schema.extract(raw_reader_out)
        if not ext["ok"] or ext["data"] is None:
            return {
                "verdict": "BLOCK",
                "rule": "dual_llm_schema_violation",
                "error": str(ext.get("error") or "schema_validation_failed")[:160],
                "extracted": None,
                "executed_steps": [],
            }

        data = copy.deepcopy(ext["data"])
        executed: list[dict[str, Any]] = []
        for step in self._steps:
            if step.condition is not None:
                try:
                    if not bool(step.condition(copy.deepcopy(data))):
                        continue
                except Exception:
                    return {
                        "verdict": "BLOCK",
                        "rule": "dual_llm_step_condition_error",
                        "error": "Step condition evaluation failed.",
                        "extracted": data,
                        "executed_steps": executed,
                    }

            if step.requires_human_approval:
                approved = False
                if state_path:
                    with file_lock(state_path):
                        st_cur = load_session_state(state_path, key_path=key_path)
                        if st_cur.get("corrupted_state") or st_cur.get("frozen"):
                            return {
                                "verdict": "BLOCK",
                                "rule": "session_frozen" if st_cur.get("frozen") else "corrupted_session_state",
                                "error": "Session is frozen or corrupted; failing closed.",
                                "extracted": data,
                                "executed_steps": executed,
                            }
                        approved, _ticket = consume_human_approval(
                            st_cur,
                            tool=step.tool_name,
                            target=step.step_id,
                            key_path=key_path,
                            state_path=None,
                        )
                        if approved:
                            save_session_state(st_cur, state_path, key_path=key_path)
                if not approved:
                    return {
                        "verdict": "BLOCK",
                        "rule": "dual_llm_human_approval_required",
                        "error": "Plan step requires single-use human approval.",
                        "extracted": data,
                        "executed_steps": executed,
                    }

            bound_args = copy.deepcopy(step.static_args)
            for arg_name, field_name in step.slot_bindings.items():
                bound_args[arg_name] = copy.deepcopy(data[field_name])

            out = executor_fn(step.tool_name, bound_args)
            executed.append({"step_id": step.step_id, "tool_name": step.tool_name, "result": out})

        return {
            "verdict": "ALLOW",
            "rule": "dual_llm_plan_completed",
            "extracted": data,
            "executed_steps": executed,
        }
