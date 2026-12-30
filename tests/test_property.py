"""Tier 3: Hypothesis property tests including Rust vs --no-rust canonical SHA-256 parity."""

from __future__ import annotations

from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from code_probatio.epistemic_ladder import RUNG_ORDER, audit_ladder, parse_rung_rank
from code_probatio.mayo_mut import prove_severity, synth_boundary_witness
from code_probatio.pipeline import certify_pipeline
from code_probatio.wp_probatio import check_certificate, prove_wp


@settings(max_examples=30, deadline=None, database=None)
@given(
    lo=st.integers(min_value=-12, max_value=4),
    span=st.integers(min_value=1, max_value=12),
    delta=st.integers(min_value=-8, max_value=8),
    threshold=st.integers(min_value=-15, max_value=15),
    domain=st.sampled_from(["int64", "bigint"]),
)
def test_prop_wp_rust_vs_python_canonical_sha256_parity(
    lo: int,
    span: int,
    delta: int,
    threshold: int,
    domain: str,
) -> None:
    hi = lo + span
    spec: dict[str, Any] = {
        "domain": domain,
        "post": f"y >= {threshold}",
        "pre": f"x >= {lo} and x <= {hi}",
        "program": {"expr": f"x + ({delta})", "op": "assign", "target": "y"},
        "variables": {"x": {"max": hi, "min": lo}},
    }
    res_rust = prove_wp(spec, use_rust=True)
    res_py = prove_wp(spec, use_rust=False)
    assert res_rust == res_py
    assert res_rust["receipt_sha256"] == res_py["receipt_sha256"]

    if res_rust["verdict"] == "WHITE":
        c_rust = check_certificate(res_rust["certificate"], use_rust=True)
        c_py = check_certificate(res_py["certificate"], use_rust=False)
        assert c_rust == c_py
        assert c_rust["valid_certificate"] is True
    else:
        cex = res_rust["counterexample"]
        assert cex is not None
        xv = int(cex["x"])
        assert lo <= xv <= hi
        assert xv + delta < threshold


@settings(max_examples=20, deadline=None, database=None)
@given(
    pivot=st.integers(min_value=-4, max_value=4),
    sample_input=st.integers(min_value=-6, max_value=6),
)
def test_prop_mayo_parity_and_witness_augmentation_reaches_full_severity(
    pivot: int,
    sample_input: int,
) -> None:
    spec: dict[str, Any] = {
        "domain": "int64",
        "min_severity": "1/1",
        "output_vars": ["y"],
        "program": {
            "cond": f"x < ({pivot})",
            "else": {"expr": "x + 2", "op": "assign", "target": "y"},
            "op": "if",
            "then": {"expr": "x - 2", "op": "assign", "target": "y"},
        },
        "test_suite": [{"x": sample_input}],
        "variables": {"x": {"max": 6, "min": -6}},
    }
    r_rust = prove_severity(spec, use_rust=True)
    r_py = prove_severity(spec, use_rust=False)
    assert r_rust == r_py
    assert r_rust["receipt_sha256"] == r_py["receipt_sha256"]

    wit_rust = synth_boundary_witness(spec, use_rust=True)
    wit_py = synth_boundary_witness(spec, use_rust=False)
    assert wit_rust == wit_py

    augmented = dict(spec)
    augmented["test_suite"] = list(spec["test_suite"]) + list(wit_rust["witnesses"])
    upgraded = prove_severity(augmented, use_rust=True)
    assert upgraded["verdict"] == "WHITE"
    assert upgraded["severity_ratio"] == "1/1"


@settings(max_examples=25, deadline=None, database=None)
@given(
    r_a=st.integers(min_value=0, max_value=4),
    r_b=st.integers(min_value=0, max_value=4),
    r_c=st.integers(min_value=0, max_value=4),
    add_back_edge=st.booleans(),
)
def test_prop_ladder_tarjan_scc_parity_and_weakest_link_monotonicity(
    r_a: int,
    r_b: int,
    r_c: int,
    add_back_edge: bool,
) -> None:
    def ev_for(rank: int) -> dict[str, Any]:
        if rank == 4:
            return {
                "termination_verified": True,
                "wp_receipt_sha256": "e" * 64,
                "wp_verdict": "WHITE",
            }
        if rank == 3:
            return {
                "mayo_severity": "1/1",
                "mayo_verdict": "WHITE",
                "termination_verified": True,
                "test_count": 3,
                "tests_passed": True,
            }
        if rank == 2:
            return {"termination_verified": True, "test_count": 2, "tests_passed": True}
        if rank == 1:
            return {"has_assertions": True}
        return {"has_assertions": False}

    edges = [
        {"callee": "node_b", "caller": "node_a", "guarded": False},
        {"callee": "node_c", "caller": "node_b", "guarded": False},
    ]
    if add_back_edge:
        edges.append({"callee": "node_a", "caller": "node_c", "guarded": False})

    spec: dict[str, Any] = {
        "edges": edges,
        "global_min_rung": RUNG_ORDER[2],
        "nodes": [
            {"evidence": ev_for(r_a), "id": "node_a"},
            {"evidence": ev_for(r_b), "id": "node_b"},
            {"evidence": ev_for(r_c), "id": "node_c"},
        ],
    }
    res_rust = audit_ladder(spec, use_rust=True)
    res_py = audit_ladder(spec, use_rust=False)
    assert res_rust == res_py
    assert res_rust["receipt_sha256"] == res_py["receipt_sha256"]

    eff_map = {
        nr["id"]: parse_rung_rank(nr["effective_rung"])
        for nr in res_rust["node_reports"]
    }
    for edge in edges:
        assert eff_map[edge["caller"]] <= eff_map[edge["callee"]]


@settings(max_examples=15, deadline=None, database=None)
@given(offset=st.integers(min_value=1, max_value=5))
def test_prop_certify_pipeline_rust_vs_python_parity(offset: int) -> None:
    bundle: dict[str, Any] = {
        "mayo_spec": {
            "min_severity": "1/1",
            "output_vars": ["y"],
            "test_suite": [{"x": 0}, {"x": 3}],
        },
        "required_rung": "R4_DEDUCTIVE_PROOF",
        "wp_spec": {
            "domain": "int64",
            "post": "y > x",
            "pre": "x >= 0 and x <= 4",
            "program": {"expr": f"x + {offset}", "op": "assign", "target": "y"},
            "variables": {"x": {"max": 4, "min": 0}},
        },
    }
    p_rust = certify_pipeline(bundle, use_rust=True)
    p_py = certify_pipeline(bundle, use_rust=False)
    assert p_rust == p_py
    assert p_rust["receipt_sha256"] == p_py["receipt_sha256"]
