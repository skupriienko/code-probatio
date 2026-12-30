"""Tier 5: 9 Mandatory FMEA Poka-Yoke tests verified across both Rust and Python backends."""

from __future__ import annotations

from typing import Any

import pytest

from code_probatio.contracts import INT64_MAX, MAX_AST_DEPTH, MAX_STDIN_BYTES, guard_payload_bytes
from code_probatio.epistemic_ladder import audit_ladder
from code_probatio.mayo_mut import prove_severity
from code_probatio.wp_probatio import prove_wp


@pytest.mark.parametrize("use_rust", [True, False])
def test_poka_yoke_01_missing_loop_variant(use_rust: bool) -> None:
    """FMEA-1: While loop missing variant (or non-decreasing variant) fails closed."""
    missing_spec = {
        "domain": "int64",
        "post": "i == 5",
        "pre": "i == 0",
        "program": {
            "body": {"expr": "i + 1", "op": "assign", "target": "i"},
            "cond": "i < 5",
            "invariant": "i >= 0 and i <= 5",
            "op": "while",
            "variant": None,
        },
        "variables": {"i": {"max": 5, "min": 0}},
    }
    res = prove_wp(missing_spec, use_rust=use_rust)
    assert res["verdict"] == "BLACK"
    assert res["failure_code"] == "MISSING_LOOP_VARIANT"

    non_dec_spec = dict(missing_spec)
    non_dec_spec["program"] = {
        "body": {"op": "skip"},
        "cond": "i < 5",
        "invariant": "i >= 0 and i <= 5",
        "op": "while",
        "variant": "5 - i",
    }
    res_nd = prove_wp(non_dec_spec, use_rust=use_rust)
    assert res_nd["verdict"] == "BLACK"
    assert res_nd["failure_code"] == "NON_DECREASING_LOOP_VARIANT"


@pytest.mark.parametrize("use_rust", [True, False])
def test_poka_yoke_02_i64_overflow_boundary(use_rust: bool) -> None:
    """FMEA-2: Signed 64-bit overflow at INT64_MAX emits exact boundary witness x*."""
    spec_i64 = {
        "domain": "int64",
        "post": "y > x",
        "pre": "x >= 0",
        "program": {"expr": "x + 1", "op": "assign", "target": "y"},
        "variables": {"x": {"max": INT64_MAX, "min": 0}},
    }
    res = prove_wp(spec_i64, use_rust=use_rust)
    assert res["verdict"] == "BLACK"
    assert res["failure_code"] == "ARITHMETIC_OVERFLOW"
    assert res["counterexample"] == {"x": INT64_MAX}

    spec_big = dict(spec_i64)
    spec_big["domain"] = "bigint"
    res_big = prove_wp(spec_big, use_rust=use_rust)
    assert res_big["verdict"] == "WHITE"


@pytest.mark.parametrize("use_rust", [True, False])
def test_poka_yoke_03_4mib_and_ast_depth_cap(use_rust: bool) -> None:
    """FMEA-3: Payloads > 4 MiB and ASTs nested > MAX_AST_DEPTH fail closed pre-traversal."""
    with pytest.raises(ValueError, match="PAYLOAD_TOO_LARGE"):
        guard_payload_bytes(b"x" * (MAX_STDIN_BYTES + 1))

    deep_expr: dict[str, Any] = {"kind": "var", "name": "x"}
    for _ in range(MAX_AST_DEPTH + 4):
        deep_expr = {"arg": deep_expr, "kind": "unary", "op": "-"}

    deep_spec = {
        "domain": "int64",
        "post": "true",
        "pre": "true",
        "program": {"expr": deep_expr, "op": "assign", "target": "y"},
        "variables": {"x": {"max": 1, "min": 0}},
    }
    with pytest.raises(ValueError, match="AST_DEPTH_CAP_EXCEEDED"):
        prove_wp(deep_spec, use_rust=use_rust)


@pytest.mark.parametrize("use_rust", [True, False])
def test_poka_yoke_04_infinite_loop_mutant_step_cap(use_rust: bool) -> None:
    """FMEA-4: Infinite-loop mutants halt at step_cap; infinite originals fail closed."""
    terminating_spec = {
        "domain": "int64",
        "include_off_by_one": False,
        "min_severity": "1/1",
        "output_vars": ["i"],
        "program": [
            {"expr": 0, "op": "assign", "target": "i"},
            {
                "body": {"expr": "i + 1", "op": "assign", "target": "i"},
                "cond": "i < 3",
                "invariant": "i <= 3",
                "op": "while",
                "variant": "3 - i",
            },
        ],
        "step_cap": 60,
        "test_suite": [{"i": 0}],
        "variables": {"i": {"max": 3, "min": 0}},
    }
    res = prove_severity(terminating_spec, use_rust=use_rust)
    assert res["verdict"] == "WHITE"
    assert res["timeout_kills"] >= 1

    infinite_orig = dict(terminating_spec)
    infinite_orig["program"] = {
        "body": {"op": "skip"},
        "cond": "true",
        "invariant": "true",
        "op": "while",
        "variant": 1,
    }
    res_inf = prove_severity(infinite_orig, use_rust=use_rust)
    assert res_inf["verdict"] == "BLACK"
    assert res_inf["failure_code"] == "ORIGINAL_STEP_CAP_EXCEEDED"


@pytest.mark.parametrize("use_rust", [True, False])
def test_poka_yoke_05_equivalent_mutant_witness_pruning(use_rust: bool) -> None:
    """FMEA-5: Equivalent mutants (e.g. x < 0 -> x <= 0 in max(0, x)) are pruned."""
    spec = {
        "domain": "int64",
        "min_severity": "1/1",
        "output_vars": ["y"],
        "program": {
            "cond": "x < 0",
            "else": {"expr": "x", "op": "assign", "target": "y"},
            "op": "if",
            "then": {"expr": 0, "op": "assign", "target": "y"},
        },
        "test_suite": [{"x": -1}, {"x": 1}],
        "variables": {"x": {"max": 4, "min": -4}},
    }
    res = prove_severity(spec, use_rust=use_rust)
    assert res["verdict"] == "WHITE"
    assert res["equivalent_pruned"] == 2
    assert res["non_equivalent_mutants"] == res["total_mutants"] - 2
    assert res["severity_ratio"] == "1/1"


@pytest.mark.parametrize("use_rust", [True, False])
def test_poka_yoke_06_mutant_budget_cap(use_rust: bool) -> None:
    """FMEA-6: Exceeding mutant_budget fails closed against combinatorial explosion."""
    spec = {
        "domain": "int64",
        "mutant_budget": 2,
        "output_vars": ["y"],
        "program": {"expr": "x + 10 - 3", "op": "assign", "target": "y"},
        "test_suite": [{"x": 1}],
        "variables": {"x": {"max": 5, "min": 0}},
    }
    res = prove_severity(spec, use_rust=use_rust)
    assert res["verdict"] == "BLACK"
    assert res["failure_code"] == "MUTANT_BUDGET_EXCEEDED"


@pytest.mark.parametrize("use_rust", [True, False])
def test_poka_yoke_07_recursive_scc_rung_clamp(use_rust: bool) -> None:
    """FMEA-7: Recursive Tarjan SCC without termination proof clamps above R2 to R2."""
    sha = "f" * 64
    spec = {
        "edges": [
            {"callee": "fn_b", "caller": "fn_a", "guarded": False},
            {"callee": "fn_a", "caller": "fn_b", "guarded": False},
        ],
        "nodes": [
            {
                "evidence": {
                    "termination_verified": False,
                    "wp_receipt_sha256": sha,
                    "wp_verdict": "WHITE",
                },
                "id": "fn_a",
                "required_rung": "R3_SEVERE_CORROBORATION",
            },
            {
                "evidence": {
                    "termination_verified": False,
                    "wp_receipt_sha256": sha,
                    "wp_verdict": "WHITE",
                },
                "id": "fn_b",
            },
        ],
    }
    res = audit_ladder(spec, use_rust=use_rust)
    assert res["verdict"] == "BLACK"
    assert res["failure_code"] == "RECURSIVE_SCC_CLAMP"
    assert res["recursive_sccs"] == [["fn_a", "fn_b"]]
    assert res["scc_clamped_nodes"] == ["fn_a", "fn_b"]
    assert res["min_effective_rung"] == "R2_EMPIRICAL_TEST"


@pytest.mark.parametrize("use_rust", [True, False])
def test_poka_yoke_08_docstring_self_claim_blocked(use_rust: bool) -> None:
    """FMEA-8: Docstring or claimed_rung self-claiming R4 without proof receipt is blocked."""
    py_src = (
        "def spoofed_prover(x: int) -> int:\n"
        '    """Verified at R4_DEDUCTIVE_PROOF by trust-me."""\n'
        "    return x + 1\n"
    )
    res = audit_ladder(
        {"global_min_rung": "R1_ASSERTION", "python_source": py_src},
        use_rust=use_rust,
    )
    assert res["verdict"] == "BLACK"
    assert res["failure_code"] == "DOCSTRING_SELF_CLAIM_BLOCKED"
    assert res["blocked_self_claims"] == ["spoofed_prover"]
    assert res["node_reports"][0]["intrinsic_rung"] == "R0_HEARSAY"


@pytest.mark.parametrize("use_rust", [True, False])
def test_poka_yoke_09_unguarded_call_chain(use_rust: bool) -> None:
    """FMEA-9: Unguarded transitive dependency emits exact weakest-link call chain."""
    sha = "1" * 64
    spec = {
        "edges": [
            {"callee": "service_step", "caller": "api_handler", "guarded": False},
            {"callee": "legacy_eval", "caller": "service_step", "guarded": False},
        ],
        "nodes": [
            {
                "evidence": {"wp_receipt_sha256": sha, "wp_verdict": "WHITE"},
                "id": "api_handler",
                "required_rung": "R3_SEVERE_CORROBORATION",
            },
            {
                "evidence": {
                    "mayo_severity": "1/1",
                    "mayo_verdict": "WHITE",
                    "test_count": 4,
                    "tests_passed": True,
                },
                "id": "service_step",
            },
            {
                "evidence": {"has_assertions": False},
                "id": "legacy_eval",
            },
        ],
    }
    res = audit_ladder(spec, use_rust=use_rust)
    assert res["verdict"] == "BLACK"
    assert res["failure_code"] == "WEAKEST_LINK_VIOLATION"
    assert (
        res["weakest_link_chain"]
        == "api_handler [R4_DEDUCTIVE_PROOF] -> "
        "service_step [R3_SEVERE_CORROBORATION] -> "
        "legacy_eval [R0_HEARSAY]"
    )
