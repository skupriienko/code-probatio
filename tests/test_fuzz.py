"""Tier 4: Deterministic fuzz tests, BiDi/NUL pre-parse firewall, and > 4 MiB rejection."""

from __future__ import annotations

import io
import json
from typing import Any

import pytest

from code_probatio.ast_core import parse_expr_string
from code_probatio.contracts import (
    MAX_STDIN_BYTES,
    guard_payload_bytes,
    invariant_contract,
    rule_contract,
)
from code_probatio.epistemic_ladder import audit_ladder
from code_probatio.mcp_server import serve_stdio
from code_probatio.rust_bridge import call_rust_worker


def _splitmix64(seed: int) -> int:
    z = (seed + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF


def test_fuzz_over_4mib_rejected_across_all_boundaries(monkeypatch: Any) -> None:
    oversized = b"a" * (MAX_STDIN_BYTES + 1)
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        guard_payload_bytes(oversized)

    @invariant_contract("x >= 0")
    @rule_contract(rung="R2_EMPIRICAL_TEST")
    def guarded_fn(blob: bytes) -> int:
        return len(blob)

    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        guarded_fn(oversized)

    huge_dict = {"cmd": "ping", "pad": "x" * (MAX_STDIN_BYTES + 16)}
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        call_rust_worker(huge_dict)

    fake_in = io.BytesIO(oversized + b"\n")
    fake_out = io.StringIO()
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(fake_in, encoding="utf-8"))
    monkeypatch.setattr("sys.stdout", fake_out)
    assert serve_stdio() == 0
    resp = json.loads(fake_out.getvalue().strip())
    assert resp["error"]["message"] == "PAYLOAD_TOO_LARGE"


def test_fuzz_bidi_and_nul_rejected_fail_closed() -> None:
    malicious_vectors = [
        "x + 1\x00",
        "x >= \u202e0",
        "\u2066true\u2069",
        "\u202ax == 1",
    ]
    for vec in malicious_vectors:
        with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
            parse_expr_string(vec)
        with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
            call_rust_worker({"cmd": "ping", "note": vec})


def test_fuzz_splitmix64_expression_parser_never_crashes_unhandled() -> None:
    alphabet = ["x", "y", "0", "1", "+", "-", "*", "//", "(", ")", "and", "==", "@", ""]
    state = 0xC0DEBEEF2026
    for _ in range(120):
        state = _splitmix64(state)
        length = int(state % 12)
        parts: list[str] = []
        for _ in range(length):
            state = _splitmix64(state)
            parts.append(alphabet[int(state % len(alphabet))])
        candidate = " ".join(parts)
        try:
            ast_node = parse_expr_string(candidate)
            assert isinstance(ast_node, dict)
            assert "kind" in ast_node
        except ValueError:
            pass


def test_fuzz_splitmix64_random_epistemic_dags_and_cycles() -> None:
    state = 0x5EC0DE2026
    for trial in range(40):
        state = _splitmix64(state)
        n_nodes = 2 + int(state % 6)
        nodes = []
        for i in range(n_nodes):
            state = _splitmix64(state)
            has_assert = bool(state & 1)
            tested = bool(state & 2)
            nodes.append({
                "evidence": {
                    "has_assertions": has_assert,
                    "test_count": 2 if tested else 0,
                    "tests_passed": tested,
                },
                "id": f"fn_{trial}_{i}",
                "required_rung": "R1_ASSERTION",
            })
        edges = []
        for i in range(n_nodes):
            state = _splitmix64(state)
            if state & 1:
                dst = int((state >> 8) % n_nodes)
                edges.append({
                    "callee": f"fn_{trial}_{dst}",
                    "caller": f"fn_{trial}_{i}",
                    "guarded": bool(state & 4),
                    "guard_rung": "R1_ASSERTION",
                })
        spec = {"edges": edges, "nodes": nodes}
        r_rust = audit_ladder(spec, use_rust=True)
        r_py = audit_ladder(spec, use_rust=False)
        assert r_rust == r_py
