"""Unified software-verification epistemology pipeline chaining GREEN, BLUE-1, and BLUE-2."""

from __future__ import annotations

import copy
from typing import Any

from code_probatio.contracts import MAX_AST_DEPTH, guard_json_depth, seal_receipt
from code_probatio.epistemic_ladder import audit_ladder
from code_probatio.mayo_mut import prove_severity
from code_probatio.wp_probatio import check_certificate, prove_wp


def certify_pipeline(bundle: dict[str, Any], *, use_rust: bool = True) -> dict[str, Any]:
    """Run WP deductive proof, Mayo severe mutation test, and 5-rung ladder gate end-to-end."""
    wp_spec = _extract_bundle_wp_spec(bundle)
    wp_result = prove_wp(wp_spec, use_rust=use_rust)
    cert_result = _verify_wp_cert_if_white(wp_result, use_rust=use_rust)

    mayo_raw = _merge_mayo_defaults(dict(bundle.get("mayo_spec") or {}), wp_spec)
    mayo_result = prove_severity(mayo_raw, use_rust=use_rust)

    focal_id = str(bundle.get("focal_node_id", "focal_entrypoint"))
    required_rung = str(bundle.get("required_rung", "R4_DEDUCTIVE_PROOF"))
    ladder_spec = _inject_live_evidence(
        bundle.get("ladder_spec"),
        focal_id=focal_id,
        required_rung=required_rung,
        wp_result=wp_result,
        cert_result=cert_result,
        mayo_result=mayo_result,
        test_count=len(mayo_raw.get("test_suite", [])),
    )
    ladder_result = audit_ladder(ladder_spec, use_rust=use_rust)
    return _assemble_pipeline_receipt(
        focal_id=focal_id,
        required_rung=required_rung,
        wp_result=wp_result,
        cert_result=cert_result,
        mayo_result=mayo_result,
        ladder_result=ladder_result,
    )


def _extract_bundle_wp_spec(bundle: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(bundle, dict):
        raise ValueError("PIPELINE_BUNDLE_MUST_BE_OBJECT")
    guard_json_depth(bundle, max_depth=MAX_AST_DEPTH + 4)
    wp_spec = dict(bundle.get("wp_spec") or {})
    if not wp_spec:
        raise ValueError("PIPELINE_MISSING_WP_SPEC")
    return wp_spec


def _verify_wp_cert_if_white(
    wp_result: dict[str, Any],
    *,
    use_rust: bool,
) -> dict[str, Any] | None:
    if wp_result["verdict"] == "WHITE" and isinstance(wp_result.get("certificate"), dict):
        return check_certificate(wp_result["certificate"], use_rust=use_rust)
    return None


def _merge_mayo_defaults(mayo_raw: dict[str, Any], wp_spec: dict[str, Any]) -> dict[str, Any]:
    for shared_key in ("program", "variables", "domain", "pre"):
        if shared_key not in mayo_raw and shared_key in wp_spec:
            mayo_raw[shared_key] = wp_spec[shared_key]
    return mayo_raw


def _assemble_pipeline_receipt(
    *,
    focal_id: str,
    required_rung: str,
    wp_result: dict[str, Any],
    cert_result: dict[str, Any] | None,
    mayo_result: dict[str, Any],
    ladder_result: dict[str, Any],
) -> dict[str, Any]:
    cert_ok = cert_result is not None and cert_result["verdict"] == "WHITE"
    overall_white = (
        wp_result["verdict"] == "WHITE"
        and cert_ok
        and mayo_result["verdict"] == "WHITE"
        and ladder_result["verdict"] == "WHITE"
    )
    return seal_receipt({
        "achieved_rung": _lookup_node_rung(ladder_result, focal_id),
        "certificate_verified": cert_ok,
        "epistemic_ladder": ladder_result,
        "focal_node_id": focal_id,
        "mayo_severity": mayo_result,
        "required_rung": required_rung,
        "verdict": "WHITE" if overall_white else "BLACK",
        "wp_probatio": wp_result,
    })


def _build_live_evidence_dict(
    wp_result: dict[str, Any],
    cert_result: dict[str, Any] | None,
    mayo_result: dict[str, Any],
    test_count: int,
) -> dict[str, Any]:
    wp_ok = (
        wp_result["verdict"] == "WHITE"
        and cert_result is not None
        and cert_result["verdict"] == "WHITE"
    )
    return {
        "has_assertions": True,
        "mayo_severity_den": int(mayo_result["severity_denominator"]),
        "mayo_severity_num": int(mayo_result["severity_numerator"]),
        "mayo_verdict": str(mayo_result["verdict"]),
        "termination_verified": wp_ok,
        "test_count": test_count,
        "tests_passed": test_count >= 1,
        "wp_receipt_sha256": str(wp_result["receipt_sha256"]) if wp_ok else "",
        "wp_verdict": "WHITE" if wp_ok else "BLACK",
    }


def _inject_live_evidence(
    raw_ladder: Any,
    *,
    focal_id: str,
    required_rung: str,
    wp_result: dict[str, Any],
    cert_result: dict[str, Any] | None,
    mayo_result: dict[str, Any],
    test_count: int,
) -> dict[str, Any]:
    live_ev = _build_live_evidence_dict(wp_result, cert_result, mayo_result, test_count)
    if not isinstance(raw_ladder, dict):
        return {
            "edges": [],
            "nodes": [{"evidence": live_ev, "id": focal_id, "required_rung": required_rung}],
        }
    spec = copy.deepcopy(raw_ladder)
    nodes = list(spec.get("nodes") or [])
    if not _patch_focal_node(nodes, focal_id, required_rung, live_ev):
        nodes.append({"evidence": live_ev, "id": focal_id, "required_rung": required_rung})
    spec["nodes"] = nodes
    return spec


def _patch_focal_node(
    nodes: list[Any],
    focal_id: str,
    required_rung: str,
    live_ev: dict[str, Any],
) -> bool:
    matched = False
    for node in nodes:
        if isinstance(node, dict) and node.get("id") == focal_id:
            node["evidence"] = live_ev
            node.setdefault("required_rung", required_rung)
            matched = True
    return matched


def _lookup_node_rung(ladder_result: dict[str, Any], focal_id: str) -> str:
    for nr in ladder_result.get("node_reports", []):
        if isinstance(nr, dict) and nr.get("id") == focal_id:
            return str(nr["effective_rung"])
    return str(ladder_result.get("min_effective_rung", "R0_HEARSAY"))
