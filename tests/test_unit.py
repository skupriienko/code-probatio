"""Tier 1: Unit tests for WP prover, Mayo severity, 5-rung ladder, contracts, and reports."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from code_probatio.contracts import invariant_contract, rule_contract
from code_probatio.epistemic_ladder import audit_ladder, extract_ladder_from_python_source
from code_probatio.mayo_mut import prove_severity, synth_boundary_witness
from code_probatio.report import render_ascii_report, render_html_report, render_svg_report
from code_probatio.wp_probatio import check_certificate, prove_wp


def test_contract_decorators_attach_metadata_and_guard_bidi() -> None:
    @rule_contract(rung="R4_DEDUCTIVE_PROOF", min_severity="1/1", modality="MUST")
    @invariant_contract("x >= 0", domain="int64")
    def clamp_nonneg(payload: str) -> str:
        return payload

    assert clamp_nonneg._invariant_contracts == [  # type: ignore[attr-defined]
        {"domain": "int64", "expression": "x >= 0"}
    ]
    assert clamp_nonneg._rule_contract == {  # type: ignore[attr-defined]
        "min_severity": "1/1",
        "modality": "MUST",
        "rung": "R4_DEDUCTIVE_PROOF",
    }
    assert clamp_nonneg("clean") == "clean"
    with pytest.raises(ValueError, match="REJECTED_BIDI_OR_NUL"):
        clamp_nonneg("spoof\u202e")


def test_wp_proves_bounded_loop_with_variant_and_invariant() -> None:
    spec = {
        "domain": "int64",
        "post": "i == n",
        "pre": "n >= 0 and n <= 8",
        "program": [
            {"expr": 0, "op": "assign", "target": "i"},
            {
                "body": {"expr": "i + 1", "op": "assign", "target": "i"},
                "cond": "i < n",
                "invariant": "i >= 0 and i <= n",
                "op": "while",
                "variant": "n - i",
            },
        ],
        "variables": {"i": {"max": 8, "min": 0}, "n": {"max": 8, "min": 0}},
    }
    res_rust = prove_wp(spec, use_rust=True)
    res_py = prove_wp(spec, use_rust=False)
    assert res_rust == res_py
    assert res_rust["verdict"] == "WHITE"
    assert res_rust["obligations_total"] == 5
    assert res_rust["obligations_failed"] == 0

    cert_check = check_certificate(res_rust["certificate"], use_rust=True)
    assert cert_check["verdict"] == "WHITE"
    assert cert_check["valid_certificate"] is True


def test_wp_synthesizes_counterexample_on_false_postcondition() -> None:
    spec = {
        "domain": "int64",
        "post": "y > 10",
        "pre": "x >= 0 and x <= 10",
        "program": {"expr": "x + 1", "op": "assign", "target": "y"},
        "variables": {"x": {"max": 10, "min": 0}},
    }
    res = prove_wp(spec, use_rust=True)
    assert res["verdict"] == "BLACK"
    assert res["failure_code"] == "POSTCONDITION_VIOLATION"
    assert res["counterexample"] == {"x": 0}


def test_wp_bigint_handles_beyond_uint64_without_overflow() -> None:
    huge = (1 << 80) + 7
    spec = {
        "domain": "bigint",
        "post": "y > x",
        "pre": "x >= 0",
        "program": {"expr": "x + 100", "op": "assign", "target": "y"},
        "variables": {"x": {"max": huge + 5, "min": huge}},
    }
    res_rust = prove_wp(spec, use_rust=True)
    res_py = prove_wp(spec, use_rust=False)
    assert res_rust == res_py
    assert res_rust["verdict"] == "WHITE"


def test_check_certificate_rejects_unsound_holes_and_digest_tampering() -> None:
    spec = {
        "domain": "int64",
        "post": "y == x",
        "pre": "true",
        "program": {"expr": "x", "op": "assign", "target": "y"},
        "variables": {"x": {"max": 4, "min": 0}},
    }
    proved = prove_wp(spec)
    cert = dict(proved["certificate"])
    hole_cert = dict(cert)
    hole_cert["proof_term"] = {"rule": "sorry"}
    res_hole = check_certificate(hole_cert)
    assert res_hole["verdict"] == "BLACK"
    assert res_hole["failure_code"] == "UNSOUND_PROOF_HOLE"

    tampered_cert = dict(cert)
    tampered_cert["wp_sha256"] = "0" * 64
    res_tampered = check_certificate(tampered_cert)
    assert res_tampered["verdict"] == "BLACK"
    assert res_tampered["failure_code"] == "CERTIFICATE_DIGEST_MISMATCH"


def test_mayo_severity_emits_witness_when_boundary_untested() -> None:
    spec = {
        "domain": "int64",
        "min_severity": "1/1",
        "output_vars": ["passed"],
        "program": {
            "cond": "score >= 10",
            "else": {"expr": 0, "op": "assign", "target": "passed"},
            "op": "if",
            "then": {"expr": 1, "op": "assign", "target": "passed"},
        },
        "test_suite": [{"score": 20}],
        "variables": {"score": {"max": 20, "min": 0}},
    }
    res = prove_severity(spec, use_rust=True)
    assert res["verdict"] == "BLACK"
    assert res["failure_code"] == "INSUFFICIENT_SEVERITY"
    assert len(res["unkilled_mutants"]) >= 1

    wit = synth_boundary_witness(spec, use_rust=True)
    assert wit["witness_count"] >= 1
    augmented = dict(spec)
    augmented["test_suite"] = list(spec["test_suite"]) + list(wit["witnesses"])
    res_after = prove_severity(augmented, use_rust=True)
    assert res_after["verdict"] == "WHITE"
    assert res_after["severity_ratio"] == "1/1"


def test_epistemic_ladder_guarded_edge_isolates_low_rung_callee() -> None:
    sha = "b" * 64
    spec = {
        "edges": [
            {
                "callee": "untrusted_parser",
                "caller": "verified_kernel",
                "guard_rung": "R3_SEVERE_CORROBORATION",
                "guarded": True,
            }
        ],
        "nodes": [
            {
                "evidence": {"wp_receipt_sha256": sha, "wp_verdict": "WHITE"},
                "id": "verified_kernel",
                "required_rung": "R3_SEVERE_CORROBORATION",
            },
            {
                "evidence": {"has_assertions": False},
                "id": "untrusted_parser",
            },
        ],
    }
    res_rust = audit_ladder(spec, use_rust=True)
    res_py = audit_ladder(spec, use_rust=False)
    assert res_rust == res_py
    assert res_rust["verdict"] == "WHITE"


def test_extract_ladder_from_python_source_detects_asserts_and_calls() -> None:
    src = (
        "def helper(x: int) -> int:\n"
        "    assert x >= 0\n"
        "    return x + 1\n\n"
        "def entry(v: int) -> int:\n"
        "    assert v >= 0\n"
        "    return helper(v)\n"
    )
    extracted = extract_ladder_from_python_source(src, required_rung="R1_ASSERTION")
    res = audit_ladder(extracted)
    assert res["verdict"] == "WHITE"
    assert res["min_effective_rung"] == "R1_ASSERTION"


def test_monochrome_reports_strictly_black_and_white_and_escaped() -> None:
    sample = {
        "counterexample": {"x": 42},
        "domain": "int64",
        "failure_code": "ARITHMETIC_<OVERFLOW>",
        "obligations_total": 1,
        "receipt_sha256": "c" * 64,
        "verdict": "BLACK",
        "wp_formula": "(x >= 0) -> (y > x)",
    }
    ascii_out = render_ascii_report(sample)
    svg_out = render_svg_report(sample)
    html_out = render_html_report(sample)

    assert "CODE-PROBATIO VERIFICATION CERTIFICATE" in ascii_out
    assert "&lt;OVERFLOW&gt;" in svg_out
    assert "&lt;OVERFLOW&gt;" in html_out

    hex_colors = set(re.findall(r"#[0-9A-Fa-f]{6}\b", svg_out + "\n" + html_out))
    assert hex_colors <= {"#000000", "#FFFFFF"}


def test_internal_package_imports_are_acyclic() -> None:
    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "code_probatio"
    graph: dict[str, set[str]] = {}
    for py_file in sorted(pkg_dir.glob("*.py")):
        if py_file.name == "__init__.py":
            continue
        mod = py_file.stem
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        deps: set[str] = set()
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.module.startswith("code_probatio.")
            ):
                target = node.module.split(".")[1]
                if target != mod:
                    deps.add(target)
        graph[mod] = deps

    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str) -> None:
        assert node not in visiting, f"Import cycle detected at {node}"
        if node in visited:
            return
        visiting.add(node)
        for nxt in graph.get(node, ()):
            dfs(nxt)
        visiting.remove(node)
        visited.add(node)

    for module_name in graph:
        dfs(module_name)
