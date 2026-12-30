"""Tier 2: Integration tests for unified pipeline, CLI subcommands, and Stdio MCP server."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from code_probatio.cli import main as cli_main
from code_probatio.contracts import MAX_WIRE_CHARS
from code_probatio.mcp_server import handle_request, run_self_test
from code_probatio.pipeline import certify_pipeline


def _valid_bundle() -> dict[str, Any]:
    return {
        "focal_node_id": "guarded_abs",
        "ladder_spec": {
            "edges": [{"callee": "leaf_guard", "caller": "guarded_abs", "guarded": False}],
            "nodes": [
                {"id": "guarded_abs", "required_rung": "R4_DEDUCTIVE_PROOF"},
                {
                    "evidence": {
                        "wp_receipt_sha256": "d" * 64,
                        "wp_verdict": "WHITE",
                    },
                    "id": "leaf_guard",
                },
            ],
        },
        "mayo_spec": {
            "min_severity": "1/1",
            "output_vars": ["y"],
            "test_suite": [{"x": -1}, {"x": 1}],
        },
        "required_rung": "R4_DEDUCTIVE_PROOF",
        "wp_spec": {
            "domain": "int64",
            "post": "y >= 0",
            "pre": "x >= -5 and x <= 5",
            "program": {
                "cond": "x < 0",
                "else": {"expr": "x", "op": "assign", "target": "y"},
                "op": "if",
                "then": {"expr": 0, "op": "assign", "target": "y"},
            },
            "variables": {"x": {"max": 5, "min": -5}},
        },
    }


def test_certify_pipeline_achieves_r4_deductive_proof() -> None:
    bundle = _valid_bundle()
    res_rust = certify_pipeline(bundle, use_rust=True)
    res_py = certify_pipeline(bundle, use_rust=False)
    assert res_rust == res_py
    assert res_rust["verdict"] == "WHITE"
    assert res_rust["achieved_rung"] == "R4_DEDUCTIVE_PROOF"
    assert res_rust["certificate_verified"] is True


def test_certify_pipeline_fails_when_unguarded_hearsay_callee_present() -> None:
    bundle = _valid_bundle()
    bundle["ladder_spec"] = {
        "edges": [{"callee": "raw_helper", "caller": "guarded_abs", "guarded": False}],
        "nodes": [
            {"id": "guarded_abs", "required_rung": "R3_SEVERE_CORROBORATION"},
            {"evidence": {"has_assertions": False}, "id": "raw_helper"},
        ],
    }
    res = certify_pipeline(bundle, use_rust=True)
    assert res["verdict"] == "BLACK"
    assert res["achieved_rung"] == "R0_HEARSAY"
    assert (
        res["epistemic_ladder"]["weakest_link_chain"]
        == "guarded_abs [R4_DEDUCTIVE_PROOF] -> raw_helper [R0_HEARSAY]"
    )


def test_cli_all_seven_subcommands_with_rust_and_no_rust(
    tmp_path: Path,
    capsys: Any,
) -> None:
    bundle = _valid_bundle()
    wp_path = tmp_path / "wp.json"
    mayo_path = tmp_path / "mayo.json"
    lad_path = tmp_path / "ladder.json"
    bundle_path = tmp_path / "bundle.json"
    cert_path = tmp_path / "cert.json"
    out_path = tmp_path / "result.json"

    wp_path.write_text(json.dumps(bundle["wp_spec"]), encoding="utf-8")
    mayo_spec = dict(bundle["mayo_spec"])
    mayo_spec["program"] = bundle["wp_spec"]["program"]
    mayo_spec["variables"] = bundle["wp_spec"]["variables"]
    mayo_path.write_text(json.dumps(mayo_spec), encoding="utf-8")
    lad_path.write_text(json.dumps(bundle["ladder_spec"]), encoding="utf-8")
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")

    assert cli_main(["doctor", "--json"]) == 0
    doc_rust = json.loads(capsys.readouterr().out)
    assert doc_rust["rust_worker_healthy"] is True

    assert cli_main(["doctor", "--no-rust", "--json"]) == 0
    doc_py = json.loads(capsys.readouterr().out)
    assert doc_py["backend_active"] == "python"

    assert cli_main(["prove-wp", str(wp_path), "--json"]) == 0
    wp_out = json.loads(capsys.readouterr().out)
    cert_path.write_text(json.dumps(wp_out["certificate"]), encoding="utf-8")

    assert cli_main(["check-certificate", str(cert_path), "--no-rust", "--json"]) == 0
    cert_out = json.loads(capsys.readouterr().out)
    assert cert_out["valid_certificate"] is True

    assert cli_main(["prove-severity", str(mayo_path), "--json"]) == 0
    sev_out = json.loads(capsys.readouterr().out)
    assert sev_out["severity_ratio"] == "1/1"

    assert cli_main(["certify-pipeline", str(bundle_path), "--json"]) == 0
    pipe_out = json.loads(capsys.readouterr().out)
    out_path.write_text(json.dumps(pipe_out), encoding="utf-8")

    lad_fail_spec = {
        "edges": [],
        "nodes": [
            {
                "evidence": {"has_assertions": False},
                "id": "unverified",
                "required_rung": "R2_EMPIRICAL_TEST",
            }
        ],
    }
    lad_path.write_text(json.dumps(lad_fail_spec), encoding="utf-8")
    assert cli_main(["audit-ladder", str(lad_path), "--no-rust", "--json"]) == 1
    _ = capsys.readouterr()

    for fmt in ("ascii", "svg", "html"):
        assert cli_main(["render-report", str(out_path), "--format", fmt, "--no-rust"]) == 0
        rendered = capsys.readouterr().out
        assert "CODE-PROBATIO" in rendered or "code-probatio" in rendered


def test_mcp_self_test_and_all_seven_tools_wire_budget(capsys: Any) -> None:
    assert run_self_test() == 0
    self_out = json.loads(capsys.readouterr().out)
    assert self_out == {"ok": True, "tools_verified": 7}

    listed = handle_request({"id": 10, "jsonrpc": "2.0", "method": "tools/list"})
    names = [t["name"] for t in listed["result"]["tools"]]
    assert names == [
        "code_probatio_prove_wp",
        "code_probatio_check_certificate",
        "code_probatio_prove_severity",
        "code_probatio_synth_boundary_witness",
        "code_probatio_audit_ladder",
        "code_probatio_certify_pipeline",
        "code_probatio_doctor",
    ]


def test_mcp_large_result_respects_8000_char_wire_cap() -> None:
    stmts = [
        {"expr": f"x + {i}", "op": "assign", "target": f"v_{i:02d}"}
        for i in range(1, 55)
    ]
    spec = {
        "domain": "int64",
        "mutant_budget": 250,
        "output_vars": [f"v_{i:02d}" for i in range(1, 55)],
        "program": stmts,
        "test_suite": [],
        "variables": {"x": {"max": 5, "min": 0}},
    }
    resp = handle_request({
        "id": 99,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"arguments": {"spec": spec}, "name": "code_probatio_prove_severity"},
    })
    text = resp["result"]["content"][0]["text"]
    assert len(text) <= MAX_WIRE_CHARS
