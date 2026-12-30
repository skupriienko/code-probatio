"""Contract decorators, fail-closed 4 MiB input guards, and canonical SHA-256 receipts."""

from __future__ import annotations

import functools
import hashlib
import json
from collections.abc import Callable
from typing import Any, TypeVar

MAX_STDIN_BYTES = 4_194_304
MAX_AST_DEPTH = 64
MAX_JSON_DEPTH = 96
MAX_WP_NODES = 10_000
MAX_STEP_CAP = 10_000
MAX_MUTANT_BUDGET = 256
MAX_ENV_BUDGET = 4096
MAX_WIRE_CHARS = 8000

INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
UINT64_MIN = 0
UINT64_MAX = (1 << 64) - 1

F = TypeVar("F", bound=Callable[..., Any])

_BIDI_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069))


def is_strict_int(val: Any) -> bool:
    """Return True when val is an int and not a bool."""
    return isinstance(val, int) and not isinstance(val, bool)


def has_bidi_or_nul(text: str) -> bool:
    """Return True if text contains NUL bytes or Unicode BiDi control characters."""
    for ch in text:
        code = ord(ch)
        if code == 0:
            return True
        if any(lo <= code <= hi for lo, hi in _BIDI_RANGES):
            return True
    return False


def sanitize_text_fail_closed(text: str, *, label: str = "input") -> str:
    """Enforce <= 4 MiB UTF-8 byte cap and reject BiDi/NUL characters before parsing."""
    raw_len = len(text.encode("utf-8"))
    if raw_len > MAX_STDIN_BYTES:
        raise ValueError(f"PAYLOAD_TOO_LARGE: {label} ({raw_len} > {MAX_STDIN_BYTES} bytes)")
    if has_bidi_or_nul(text):
        raise ValueError(f"REJECTED_BIDI_OR_NUL in {label}")
    return text


def guard_payload_bytes(data: bytes | str, *, label: str = "payload") -> str:
    """Validate raw bytes or str against the 4 MiB cap and BiDi/NUL firewall."""
    if isinstance(data, bytes):
        if len(data) > MAX_STDIN_BYTES:
            raise ValueError(
                f"PAYLOAD_TOO_LARGE: {label} ({len(data)} > {MAX_STDIN_BYTES} bytes)"
            )
        try:
            decoded = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"INVALID_UTF8 in {label}") from exc
        return sanitize_text_fail_closed(decoded, label=label)
    return sanitize_text_fail_closed(data, label=label)


def guard_json_depth(obj: Any, *, max_depth: int = MAX_AST_DEPTH) -> None:
    """Iteratively verify nested dict/list depth without triggering recursion limits."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"AST_DEPTH_CAP_EXCEEDED: depth {depth} > {max_depth}")
        if isinstance(current, dict):
            for val in current.values():
                stack.append((val, depth + 1))
        elif isinstance(current, (list, tuple)):
            for item in current:
                stack.append((item, depth + 1))


def _guard_call_arguments(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
    for idx, arg in enumerate(args):
        _guard_single_value(arg, label=f"arg[{idx}]")
    for key, val in kwargs.items():
        _guard_single_value(val, label=f"kwarg[{key}]")


def _guard_single_value(val: Any, *, label: str) -> None:
    if isinstance(val, (str, bytes)):
        guard_payload_bytes(val, label=label)
    elif isinstance(val, (dict, list, tuple)):
        guard_json_depth(val, max_depth=MAX_JSON_DEPTH)
        raw = canonical_json(val).encode("utf-8")
        if len(raw) > MAX_STDIN_BYTES:
            raise ValueError(
                f"PAYLOAD_TOO_LARGE: {label} ({len(raw)} > {MAX_STDIN_BYTES} bytes)"
            )


def canonical_json(obj: Any) -> str:
    """Serialize obj deterministically with sorted keys, compact separators, and ASCII output."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_text(text: str) -> str:
    """Return lowercase hexadecimal SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def seal_receipt(core: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical SHA-256 receipt_sha256 to a verification result dictionary."""
    digest = sha256_text(canonical_json(core))
    out = dict(core)
    out["receipt_sha256"] = digest
    return out


def invariant_contract(
    expression: str,
    *,
    domain: str = "int64",
) -> Callable[[F], F]:
    """Attach a Hoare/refinement invariant contract and enforce the <= 4 MiB input guard."""
    sanitize_text_fail_closed(expression, label="invariant_expression")
    if domain not in ("int64", "uint64", "bigint"):
        raise ValueError(f"UNSUPPORTED_DOMAIN: {domain}")

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            _guard_call_arguments(args, kwargs)
            return func(*args, **kwargs)

        existing = list(getattr(func, "_invariant_contracts", []))
        existing.append({"domain": domain, "expression": expression})
        wrapper._invariant_contracts = existing  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorator


def rule_contract(
    *,
    rung: str = "R3_SEVERE_CORROBORATION",
    min_severity: str = "19/20",
    modality: str = "MUST",
) -> Callable[[F], F]:
    """Attach an epistemic ladder and Mayo severity rule contract with <= 4 MiB input guard."""
    sanitize_text_fail_closed(rung, label="rung")
    sanitize_text_fail_closed(min_severity, label="min_severity")
    sanitize_text_fail_closed(modality, label="modality")

    def decorator(func: F) -> F:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            _guard_call_arguments(args, kwargs)
            return func(*args, **kwargs)

        wrapper._rule_contract = {  # type: ignore[attr-defined]
            "min_severity": min_severity,
            "modality": modality,
            "rung": rung,
        }
        return wrapper  # type: ignore[return-value]

    return decorator
