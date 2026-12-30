"""Stdio JSON-RPC 2.0 MCP server for code-probatio."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from typing import Any

from code_probatio.cli import run_doctor
from code_probatio.contracts import (
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    canonical_json,
    guard_payload_bytes,
)
from code_probatio.epistemic_ladder import audit_ladder
from code_probatio.mayo_mut import prove_severity, synth_boundary_witness
from code_probatio.pipeline import certify_pipeline
from code_probatio.wp_probatio import check_certificate, prove_wp

TOOLS: list[dict[str, Any]] = [
    {
        "name": "code_probatio_prove_wp",
        "description": "Verify weakest-precondition Pre => wp(S, Post) and synthesize witness x*.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["spec"],
        },
    },
    {
        "name": "code_probatio_check_certificate",
        "description": "Verify a Curry-Howard refinement proof certificate independently.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "certificate": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["certificate"],
        },
    },
    {
        "name": "code_probatio_prove_severity",
        "description": "Compute exact Deborah Mayo post-data mutation severity fraction SEV(T, C).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["spec"],
        },
    },
    {
        "name": "code_probatio_synth_boundary_witness",
        "description": "Synthesize distinguishing boundary inputs x_witness for unkilled mutants.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["spec"],
        },
    },
    {
        "name": "code_probatio_audit_ladder",
        "description": "Audit 5-rung software epistemic escalation via Tarjan SCC propagation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "spec": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["spec"],
        },
    },
    {
        "name": "code_probatio_certify_pipeline",
        "description": "Run unified WP, Mayo severity, and 5-rung epistemic certification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle": {"type": "object"},
                "use_rust": {"type": "boolean"},
            },
            "required": ["bundle"],
        },
    },
    {
        "name": "code_probatio_doctor",
        "description": "Report Python and Pure Safe Rust worker health.",
        "inputSchema": {
            "type": "object",
            "properties": {"use_rust": {"type": "boolean"}},
        },
    },
]


def _compact_wire_payload(payload: dict[str, Any]) -> str:
    text = canonical_json(payload)
    if len(text) <= MAX_WIRE_CHARS:
        return text
    trimmed = dict(payload)
    if "certificate" in trimmed:
        trimmed["certificate"] = {"truncated": True}
    if "unkilled_mutants" in trimmed and isinstance(trimmed["unkilled_mutants"], list):
        trimmed["unkilled_mutants"] = trimmed["unkilled_mutants"][:10]
    if "wp_probatio" in trimmed and isinstance(trimmed["wp_probatio"], dict):
        wp_copy = dict(trimmed["wp_probatio"])
        wp_copy.pop("certificate", None)
        trimmed["wp_probatio"] = wp_copy
    text = canonical_json(trimmed)
    if len(text) <= MAX_WIRE_CHARS:
        return text
    minimal = {
        "receipt_sha256": payload.get("receipt_sha256"),
        "truncated": True,
        "verdict": payload.get("verdict", "BLACK"),
    }
    return canonical_json(minimal)


def _tool_prove_wp(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return prove_wp(dict(args["spec"]), use_rust=use_rust)


def _tool_check_cert(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return check_certificate(dict(args["certificate"]), use_rust=use_rust)


def _tool_prove_severity(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return prove_severity(dict(args["spec"]), use_rust=use_rust)


def _tool_synth_witness(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return synth_boundary_witness(dict(args["spec"]), use_rust=use_rust)


def _tool_audit_ladder(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return audit_ladder(dict(args["spec"]), use_rust=use_rust)


def _tool_certify_pipeline(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    return certify_pipeline(dict(args["bundle"]), use_rust=use_rust)


def _tool_doctor(args: dict[str, Any], use_rust: bool) -> dict[str, Any]:
    _ = args
    return run_doctor(use_rust=use_rust)


_TOOL_HANDLERS: dict[str, Callable[[dict[str, Any], bool], dict[str, Any]]] = {
    "code_probatio_audit_ladder": _tool_audit_ladder,
    "code_probatio_certify_pipeline": _tool_certify_pipeline,
    "code_probatio_check_certificate": _tool_check_cert,
    "code_probatio_doctor": _tool_doctor,
    "code_probatio_prove_severity": _tool_prove_severity,
    "code_probatio_prove_wp": _tool_prove_wp,
    "code_probatio_synth_boundary_witness": _tool_synth_witness,
}


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a single JSON-RPC 2.0 MCP request."""
    req_id = req.get("id")
    method = str(req.get("method", ""))
    if method == "initialize":
        return {
            "id": req_id,
            "jsonrpc": "2.0",
            "result": {
                "capabilities": {"tools": {}},
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "code-probatio", "version": "0.1.0"},
            },
        }
    if method == "notifications/initialized":
        return {"id": req_id, "jsonrpc": "2.0", "result": {}}
    if method == "tools/list":
        return {"id": req_id, "jsonrpc": "2.0", "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params") or {}
        tool_name = str(params.get("name", ""))
        tool_args = dict(params.get("arguments") or {})
        handler = _TOOL_HANDLERS.get(tool_name)
        if handler is None:
            return {
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
                "id": req_id,
                "jsonrpc": "2.0",
            }
        try:
            use_rust = bool(tool_args.get("use_rust", True))
            res = handler(tool_args, use_rust)
            wire_text = _compact_wire_payload(res)
            return {
                "id": req_id,
                "jsonrpc": "2.0",
                "result": {"content": [{"text": wire_text, "type": "text"}]},
            }
        except (ValueError, KeyError, OSError) as exc:
            return {
                "error": {"code": -32000, "message": str(exc)},
                "id": req_id,
                "jsonrpc": "2.0",
            }
    return {
        "error": {"code": -32601, "message": f"Method not found: {method}"},
        "id": req_id,
        "jsonrpc": "2.0",
    }


def _self_test_fixtures() -> tuple[dict[str, Any], dict[str, Any]]:
    wp_spec = {
        "domain": "int64",
        "post": "y == x + 1",
        "pre": "x >= 0 and x <= 10",
        "program": {"expr": "x + 1", "op": "assign", "target": "y"},
        "variables": {"x": {"max": 10, "min": 0}},
    }
    mayo_spec = {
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
        "variables": {"x": {"max": 3, "min": -3}},
    }
    return wp_spec, mayo_spec


def run_self_test() -> int:
    """Exercise initialize, tools/list, and all 7 MCP tools with <= 8,000 char checks."""
    init_r = handle_request({"id": 1, "jsonrpc": "2.0", "method": "initialize"})
    tools = handle_request({"id": 2, "jsonrpc": "2.0", "method": "tools/list"})["result"]["tools"]
    wp_spec, mayo_spec = _self_test_fixtures()
    r_wp = _call_and_decode(3, "code_probatio_prove_wp", {"spec": wp_spec})
    r_cert = _call_and_decode(
        4, "code_probatio_check_certificate", {"certificate": r_wp["certificate"]}
    )
    r_sev = _call_and_decode(5, "code_probatio_prove_severity", {"spec": mayo_spec})
    r_wit = _call_and_decode(6, "code_probatio_synth_boundary_witness", {"spec": mayo_spec})
    lad_node = {
        "evidence": {"wp_receipt_sha256": r_wp["receipt_sha256"], "wp_verdict": "WHITE"},
        "id": "entry",
        "required_rung": "R4_DEDUCTIVE_PROOF",
    }
    r_lad = _call_and_decode(
        7, "code_probatio_audit_ladder", {"spec": {"edges": [], "nodes": [lad_node]}}
    )
    r_pipe = _call_and_decode(
        8,
        "code_probatio_certify_pipeline",
        {"bundle": {"mayo_spec": mayo_spec, "wp_spec": wp_spec}},
    )
    r_doc = _call_and_decode(9, "code_probatio_doctor", {})
    ok = (
        init_r["result"]["serverInfo"]["name"] == "code-probatio"
        and len(tools) == 7
        and all(
            r["verdict"] == "WHITE"
            for r in (r_wp, r_cert, r_sev, r_lad, r_pipe)
        )
        and r_wit["witness_count"] == 0
        and r_doc["ok"] is True
    )
    print(json.dumps({"ok": ok, "tools_verified": len(tools)}, sort_keys=True))
    return 0 if ok else 1


def _call_and_decode(req_id: int, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    resp = handle_request({
        "id": req_id,
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"arguments": arguments, "name": name},
    })
    text = str(resp["result"]["content"][0]["text"])
    if len(text) > MAX_WIRE_CHARS:
        raise ValueError(f"MCP wire cap exceeded for {name}: {len(text)}")
    decoded = json.loads(text)
    assert isinstance(decoded, dict)
    return decoded


def serve_stdio() -> int:
    """Serve newline-delimited JSON-RPC 2.0 requests over stdio with 4 MiB line guard."""
    while True:
        raw_line = sys.stdin.buffer.readline(MAX_STDIN_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_STDIN_BYTES:
            err = {
                "error": {"code": -32001, "message": "PAYLOAD_TOO_LARGE"},
                "id": None,
                "jsonrpc": "2.0",
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue
        try:
            clean = guard_payload_bytes(raw_line, label="mcp_stdin").strip()
            if not clean:
                continue
            req = json.loads(clean)
            if not isinstance(req, dict):
                raise ValueError("JSON-RPC payload must be an object")
            resp = handle_request(req)
        except (ValueError, json.JSONDecodeError) as exc:
            resp = {
                "error": {"code": -32700, "message": str(exc)},
                "id": None,
                "jsonrpc": "2.0",
            }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for code-probatio-mcp."""
    parser = argparse.ArgumentParser(prog="code-probatio-mcp")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
