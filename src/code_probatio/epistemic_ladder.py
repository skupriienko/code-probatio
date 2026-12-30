"""BLUE-2: 5-Rung Software Epistemic Escalation Gate with Tarjan SCC Weakest-Link Propagation."""

from __future__ import annotations

import ast
import re
from collections import deque
from dataclasses import dataclass
from fractions import Fraction
from typing import Any

from code_probatio.contracts import (
    MAX_AST_DEPTH,
    canonical_json,
    guard_json_depth,
    is_strict_int,
    sanitize_text_fail_closed,
    seal_receipt,
)
from code_probatio.mayo_mut import parse_severity_fraction
from code_probatio.rust_bridge import call_rust_worker

RUNG_ORDER: tuple[str, ...] = (
    "R0_HEARSAY",
    "R1_ASSERTION",
    "R2_EMPIRICAL_TEST",
    "R3_SEVERE_CORROBORATION",
    "R4_DEDUCTIVE_PROOF",
)

_RUNG_TO_RANK = {name: idx for idx, name in enumerate(RUNG_ORDER)}
_DOC_CLAIM_RE = re.compile(
    r"\b(R1_ASSERTION|R2_EMPIRICAL_TEST|R3_SEVERE_CORROBORATION|R4_DEDUCTIVE_PROOF)\b"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass
class _NodeSpec:
    id: str
    claimed_rank: int | None
    docstring_self_claim: bool
    required_rank: int | None
    raw_intrinsic: int
    termination_verified: bool


@dataclass
class _EdgeSpec:
    caller_idx: int
    callee_idx: int
    guarded: bool
    guard_rank: int


def parse_rung_rank(name: str) -> int:
    """Convert canonical rung identifier to integer rank 0..4."""
    cleaned = sanitize_text_fail_closed(name, label="rung").strip()
    if cleaned not in _RUNG_TO_RANK:
        raise ValueError(f"UNKNOWN_RUNG: {cleaned}")
    return _RUNG_TO_RANK[cleaned]


def extract_ladder_from_python_source(
    source: str,
    *,
    required_rung: str | None = None,
) -> dict[str, Any]:
    """Extract call graph, runtime assertions, and docstring self-claims from Python AST."""
    sanitize_text_fail_closed(source, label="python_source")
    tree = ast.parse(source)
    funcs = {
        node.name: node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    known = set(funcs.keys())
    nodes: list[dict[str, Any]] = []
    edges_set: set[tuple[str, str]] = set()
    for fname, fnode in sorted(funcs.items()):
        entry, calls = _extract_fn_entry(fname, fnode, known, required_rung)
        nodes.append(entry)
        edges_set.update(calls)

    edges = [{"callee": dst, "caller": src, "guarded": False} for src, dst in sorted(edges_set)]
    spec: dict[str, Any] = {"edges": edges, "nodes": nodes}
    if required_rung is not None:
        spec["global_min_rung"] = required_rung
    return spec


def _extract_fn_entry(
    fname: str,
    fnode: ast.FunctionDef | ast.AsyncFunctionDef,
    known: set[str],
    required_rung: str | None,
) -> tuple[dict[str, Any], set[tuple[str, str]]]:
    doc = ast.get_docstring(fnode) or ""
    claim_match = _DOC_CLAIM_RE.search(doc)
    has_assert = any(isinstance(sub, ast.Assert) for sub in ast.walk(fnode))
    calls = {
        (fname, sub.func.id)
        for sub in ast.walk(fnode)
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id in known
    }
    entry: dict[str, Any] = {
        "docstring_self_claim": claim_match is not None,
        "evidence": {"has_assertions": has_assert},
        "id": fname,
    }
    if claim_match is not None:
        entry["claimed_rung"] = claim_match.group(1)
    if required_rung is not None:
        entry["required_rung"] = required_rung
    return entry, calls


def normalize_ladder_spec(raw_spec: dict[str, Any]) -> dict[str, Any]:
    """Normalize a 5-rung epistemic ladder call-graph specification into canonical JSON form."""
    if not isinstance(raw_spec, dict):
        raise ValueError("LADDER_SPEC_MUST_BE_OBJECT")
    guard_json_depth(raw_spec, max_depth=MAX_AST_DEPTH)
    if "python_source" in raw_spec and "nodes" not in raw_spec:
        req = raw_spec.get("global_min_rung")
        raw_spec = extract_ladder_from_python_source(
            str(raw_spec["python_source"]),
            required_rung=str(req) if req else None,
        )

    raw_nodes = raw_spec.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        raise ValueError("LADDER_SPEC_MISSING_NODES")

    norm_nodes = [_normalize_single_node(item) for item in raw_nodes]
    norm_nodes.sort(key=lambda n: str(n["id"]))
    known_ids = {str(n["id"]) for n in norm_nodes}
    if len(known_ids) != len(norm_nodes):
        raise ValueError("DUPLICATE_NODE_IDS_IN_LADDER")

    norm_edges = _normalize_edges(raw_spec.get("edges", []), known_ids)
    out: dict[str, Any] = {"edges": norm_edges, "nodes": norm_nodes}
    gmin = raw_spec.get("global_min_rung")
    if isinstance(gmin, str) and gmin.strip():
        parse_rung_rank(gmin)
        out["global_min_rung"] = gmin.strip()
    return out


def _opt_rung_str(val: Any) -> str | None:
    if isinstance(val, str) and val.strip():
        parse_rung_rank(val)
        return val.strip()
    return None


def _normalize_single_node(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("NODE_MUST_BE_OBJECT")
    nid = sanitize_text_fail_closed(str(raw.get("id", "")), label="node_id").strip()
    if not nid:
        raise ValueError("EMPTY_NODE_ID")
    doc_text = sanitize_text_fail_closed(str(raw.get("docstring", "")), label="docstring")
    doc_match = _DOC_CLAIM_RE.search(doc_text)
    doc_self = bool(raw.get("docstring_self_claim", False)) or (doc_match is not None)

    claimed = raw.get("claimed_rung") or (doc_match.group(1) if doc_match is not None else None)
    claimed_str = _opt_rung_str(claimed)
    req_str = _opt_rung_str(raw.get("required_rung"))

    ev = raw.get("evidence") or {}
    if not isinstance(ev, dict):
        raise ValueError("EVIDENCE_MUST_BE_OBJECT")
    node_out: dict[str, Any] = {
        "docstring_self_claim": doc_self,
        "evidence": _normalize_node_evidence(ev),
        "id": nid,
    }
    if claimed_str is not None:
        node_out["claimed_rung"] = claimed_str
    if req_str is not None:
        node_out["required_rung"] = req_str
    return node_out


def _extract_ratio_pair(
    ev: dict[str, Any],
    str_key: str,
    num_key: str,
    den_key: str,
    default_num: int,
    default_den: int,
) -> tuple[int, int]:
    if ev.get(str_key) is not None:
        frac = parse_severity_fraction(ev[str_key])
        return frac.numerator, frac.denominator
    raw_n = ev.get(num_key, default_num)
    raw_d = ev.get(den_key, default_den)
    num = int(raw_n) if is_strict_int(raw_n) else default_num
    den = max(1, int(raw_d) if is_strict_int(raw_d) else default_den)
    return num, den


def _normalize_node_evidence(ev: dict[str, Any]) -> dict[str, Any]:
    mnum, mden = _extract_ratio_pair(
        ev, "mayo_severity", "mayo_severity_num", "mayo_severity_den", 0, 1
    )
    rnum, rden = _extract_ratio_pair(
        ev, "min_mayo_severity", "min_mayo_num", "min_mayo_den", 19, 20
    )
    tcount_raw = ev.get("test_count", 0)
    tcount = int(tcount_raw) if is_strict_int(tcount_raw) and int(tcount_raw) >= 0 else 0
    return {
        "has_assertions": bool(ev.get("has_assertions", False)),
        "mayo_severity_den": mden,
        "mayo_severity_num": mnum,
        "mayo_verdict": sanitize_text_fail_closed(
            str(ev.get("mayo_verdict", "")), label="mayo_verdict"
        ),
        "min_mayo_den": rden,
        "min_mayo_num": rnum,
        "termination_verified": bool(ev.get("termination_verified", False)),
        "test_count": tcount,
        "tests_passed": bool(ev.get("tests_passed", False)),
        "wp_receipt_sha256": sanitize_text_fail_closed(
            str(ev.get("wp_receipt_sha256", "")), label="wp_sha"
        ).strip(),
        "wp_verdict": sanitize_text_fail_closed(str(ev.get("wp_verdict", "")), label="wp_verdict"),
    }


def _normalize_edges(raw_edges: Any, known_ids: set[str]) -> list[dict[str, Any]]:
    if not isinstance(raw_edges, list):
        raise ValueError("EDGES_MUST_BE_LIST")
    out: list[dict[str, Any]] = []
    for item in raw_edges:
        if not isinstance(item, dict):
            raise ValueError("EDGE_MUST_BE_OBJECT")
        caller = sanitize_text_fail_closed(str(item.get("caller", "")), label="caller").strip()
        callee = sanitize_text_fail_closed(str(item.get("callee", "")), label="callee").strip()
        if caller not in known_ids or callee not in known_ids:
            raise ValueError(f"UNKNOWN_EDGE_ENDPOINT: {caller} -> {callee}")
        guarded = bool(item.get("guarded", False))
        gr = item.get("guard_rung")
        edge_obj: dict[str, Any] = {
            "callee": callee,
            "caller": caller,
            "guarded": guarded,
        }
        if isinstance(gr, str) and gr.strip():
            parse_rung_rank(gr)
            edge_obj["guard_rung"] = gr.strip()
        out.append(edge_obj)
    out.sort(key=lambda e: (str(e["caller"]), str(e["callee"])))
    return out


def audit_ladder(spec: dict[str, Any], *, use_rust: bool = True) -> dict[str, Any]:
    """Audit interprocedural epistemic rungs via Tarjan SCC weakest-link propagation."""
    norm_spec = normalize_ladder_spec(spec)
    if use_rust:
        rust_res = call_rust_worker({"cmd": "audit_ladder", "spec": norm_spec})
        if rust_res is not None:
            return rust_res
    return _audit_ladder_python(norm_spec)


def _audit_ladder_python(norm_spec: dict[str, Any]) -> dict[str, Any]:
    gmin_raw = norm_spec.get("global_min_rung")
    global_min = parse_rung_rank(gmin_raw) if isinstance(gmin_raw, str) else None
    nodes = [_build_node_spec(item) for item in norm_spec["nodes"]]
    adj = _build_adj_lists(nodes, norm_spec["edges"])
    clamped, scc_flags, rec_sccs = _apply_tarjan_scc_clamps(nodes, adj)
    effective = _propagate_weakest_link(clamped, adj)
    return _assemble_ladder_result(nodes, clamped, effective, scc_flags, rec_sccs, adj, global_min)


def _build_adj_lists(
    nodes: list[_NodeSpec],
    raw_edges: list[dict[str, Any]],
) -> list[list[_EdgeSpec]]:
    id_to_idx = {n.id: idx for idx, n in enumerate(nodes)}
    adj: list[list[_EdgeSpec]] = [[] for _ in range(len(nodes))]
    for item in raw_edges:
        c_idx = id_to_idx[str(item["caller"])]
        d_idx = id_to_idx[str(item["callee"])]
        gr_str = item.get("guard_rung")
        gr_rank = parse_rung_rank(gr_str) if isinstance(gr_str, str) else 0
        adj[c_idx].append(_EdgeSpec(c_idx, d_idx, bool(item.get("guarded", False)), gr_rank))
    for bucket in adj:
        bucket.sort(key=lambda e: e.callee_idx)
    return adj


def _apply_tarjan_scc_clamps(
    nodes: list[_NodeSpec],
    adj: list[list[_EdgeSpec]],
) -> tuple[list[int], list[bool], list[list[str]]]:
    sccs = _tarjan_sccs(len(nodes), adj)
    clamped = [n.raw_intrinsic for n in nodes]
    scc_flags = [False] * len(nodes)
    rec_sccs: list[list[str]] = []
    for comp in sccs:
        if len(comp) > 1 or any(e.callee_idx == comp[0] for e in adj[comp[0]]):
            scomp = sorted(comp)
            rec_sccs.append([nodes[idx].id for idx in scomp])
            for idx in scomp:
                if not nodes[idx].termination_verified and clamped[idx] > 2:
                    clamped[idx] = 2
                    scc_flags[idx] = True
    rec_sccs.sort(key=canonical_json)
    return clamped, scc_flags, rec_sccs


def _compute_raw_intrinsic_rank(ev: dict[str, Any]) -> int:
    if ev["wp_verdict"] == "WHITE" and _SHA256_RE.match(str(ev["wp_receipt_sha256"])):
        return 4
    r2_ok = bool(ev["tests_passed"]) and int(ev["test_count"]) >= 1
    if r2_ok and _mayo_evidence_passes(ev):
        return 3
    if r2_ok:
        return 2
    return 1 if ev["has_assertions"] else 0


def _mayo_evidence_passes(ev: dict[str, Any]) -> bool:
    if ev["mayo_verdict"] != "WHITE":
        return False
    sev = Fraction(int(ev["mayo_severity_num"]), int(ev["mayo_severity_den"]))
    req = Fraction(int(ev["min_mayo_num"]), int(ev["min_mayo_den"]))
    return sev >= req


def _build_node_spec(item: dict[str, Any]) -> _NodeSpec:
    ev = item["evidence"]
    raw_rank = _compute_raw_intrinsic_rank(ev)
    cr = parse_rung_rank(item["claimed_rung"]) if "claimed_rung" in item else None
    rr = parse_rung_rank(item["required_rung"]) if "required_rung" in item else None
    return _NodeSpec(
        id=str(item["id"]),
        claimed_rank=cr,
        docstring_self_claim=bool(item.get("docstring_self_claim", False)),
        required_rank=rr,
        raw_intrinsic=raw_rank,
        termination_verified=bool(ev["termination_verified"]),
    )


def _tarjan_sccs(n: int, adj: list[list[_EdgeSpec]]) -> list[list[int]]:
    index_counter = [0]
    indices: list[int | None] = [None] * n
    lowlink = [0] * n
    stack: list[int] = []
    on_stack = [False] * n
    sccs: list[list[int]] = []

    def strongconnect(v: int) -> None:
        indices[v] = index_counter[0]
        lowlink[v] = index_counter[0]
        index_counter[0] += 1
        stack.append(v)
        on_stack[v] = True

        for edge in adj[v]:
            w = edge.callee_idx
            if indices[w] is None:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif on_stack[w]:
                w_idx = indices[w]
                assert w_idx is not None
                lowlink[v] = min(lowlink[v], w_idx)

        if lowlink[v] == indices[v]:
            comp: list[int] = []
            while stack:
                w = stack.pop()
                on_stack[w] = False
                comp.append(w)
                if w == v:
                    break
            sccs.append(comp)

    for v in range(n):
        if indices[v] is None:
            strongconnect(v)
    return sccs


def _edge_bound(edge: _EdgeSpec, callee_eff: int) -> int:
    return max(callee_eff, edge.guard_rank) if edge.guarded else callee_eff


def _propagate_weakest_link(clamped: list[int], adj: list[list[_EdgeSpec]]) -> list[int]:
    eff = list(clamped)
    changed = True
    while changed:
        changed = False
        for u in range(len(eff)):
            cur = eff[u]
            for edge in adj[u]:
                bound = _edge_bound(edge, eff[edge.callee_idx])
                if bound < cur:
                    cur = bound
            if cur < eff[u]:
                eff[u] = cur
                changed = True
    return eff


def _resolve_target_rank(node: _NodeSpec, global_min: int | None) -> int | None:
    if node.required_rank is not None:
        return node.required_rank
    return node.claimed_rank if node.claimed_rank is not None else global_min


def _evaluate_node_violation(
    idx: int,
    node: _NodeSpec,
    self_blocked: bool,
    target: int | None,
    clamped: list[int],
    effective: list[int],
    scc_flags: list[bool],
    nodes: list[_NodeSpec],
    adj: list[list[_EdgeSpec]],
) -> dict[str, Any] | None:
    eff = effective[idx]
    if self_blocked:
        req_rank = target if target is not None else (node.claimed_rank or 1)
        chain = f"{node.id} [{RUNG_ORDER[node.raw_intrinsic]}]"
        return _mk_violation(node.id, "DOCSTRING_SELF_CLAIM_BLOCKED", eff, req_rank, chain)
    if target is not None and eff < target:
        kind, chain = _classify_violation(idx, nodes, clamped, effective, scc_flags, adj)
        return _mk_violation(node.id, kind, eff, target, chain)
    return None


def _is_node_self_blocked(node: _NodeSpec) -> bool:
    if node.docstring_self_claim:
        return True
    return node.claimed_rank is not None and node.claimed_rank > node.raw_intrinsic


def _make_node_report_dict(
    node: _NodeSpec,
    clamped_rank: int,
    eff_rank: int,
    scc_clamped: bool,
    self_blocked: bool,
) -> dict[str, Any]:
    return {
        "effective_rung": RUNG_ORDER[eff_rank],
        "id": node.id,
        "intrinsic_rung": RUNG_ORDER[clamped_rank],
        "raw_intrinsic_rung": RUNG_ORDER[node.raw_intrinsic],
        "scc_clamped": scc_clamped,
        "self_claim_blocked": self_blocked,
    }


def _assemble_ladder_result(
    nodes: list[_NodeSpec],
    clamped: list[int],
    effective: list[int],
    scc_flags: list[bool],
    rec_sccs: list[list[str]],
    adj: list[list[_EdgeSpec]],
    global_min: int | None,
) -> dict[str, Any]:
    blocked_self_claims = [n.id for n in nodes if _is_node_self_blocked(n)]
    scc_clamped_nodes = [nodes[i].id for i, flag in enumerate(scc_flags) if flag]
    node_reports: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    for i, node in enumerate(nodes):
        self_blocked = _is_node_self_blocked(node)
        target = _resolve_target_rank(node, global_min)
        viol = _evaluate_node_violation(
            i, node, self_blocked, target, clamped, effective, scc_flags, nodes, adj
        )
        if viol is not None:
            violations.append(viol)
        node_reports.append(
            _make_node_report_dict(node, clamped[i], effective[i], scc_flags[i], self_blocked)
        )

    return _seal_ladder_payload(
        blocked_self_claims, scc_clamped_nodes, node_reports, rec_sccs, violations, effective
    )


def _seal_ladder_payload(
    blocked_self_claims: list[str],
    scc_clamped_nodes: list[str],
    node_reports: list[dict[str, Any]],
    rec_sccs: list[list[str]],
    violations: list[dict[str, Any]],
    effective: list[int],
) -> dict[str, Any]:
    primary_failure = violations[0]["kind"] if violations else None
    weakest_chain = violations[0]["weakest_link_chain"] if violations else None
    min_eff = min(effective) if effective else 4
    return seal_receipt({
        "blocked_self_claims": blocked_self_claims,
        "failure_code": primary_failure,
        "min_effective_rung": RUNG_ORDER[min_eff],
        "node_reports": node_reports,
        "recursive_sccs": rec_sccs,
        "scc_clamped_nodes": scc_clamped_nodes,
        "verdict": "WHITE" if not violations else "BLACK",
        "violations": violations,
        "weakest_link_chain": weakest_chain,
    })


def _classify_violation(
    start: int,
    nodes: list[_NodeSpec],
    clamped: list[int],
    effective: list[int],
    scc_flags: list[bool],
    adj: list[list[_EdgeSpec]],
) -> tuple[str, str]:
    target_eff = effective[start]
    if target_eff < clamped[start]:
        path = _shortest_weakest_chain(start, target_eff, clamped, effective, adj)
        chain = " -> ".join(f"{nodes[idx].id} [{RUNG_ORDER[clamped[idx]]}]" for idx in path)
        last = path[-1] if path else start
        is_scc_cause = (
            any(scc_flags[idx] for idx in path)
            and clamped[last] == 2
            and nodes[last].raw_intrinsic > 2
        )
        return ("RECURSIVE_SCC_CLAMP" if is_scc_cause else "WEAKEST_LINK_VIOLATION", chain)
    code = "RECURSIVE_SCC_CLAMP" if scc_flags[start] else "INSUFFICIENT_EVIDENCE_RUNG"
    return (code, f"{nodes[start].id} [{RUNG_ORDER[clamped[start]]}]")


def _shortest_weakest_chain(
    start: int,
    target_eff: int,
    clamped: list[int],
    effective: list[int],
    adj: list[list[_EdgeSpec]],
) -> list[int]:
    visited = [False] * len(clamped)
    parent: list[int | None] = [None] * len(clamped)
    queue: deque[int] = deque([start])
    visited[start] = True
    found = start

    while queue:
        u = queue.popleft()
        if u != start and clamped[u] == target_eff:
            found = u
            break
        for edge in adj[u]:
            v = edge.callee_idx
            if not visited[v] and _edge_bound(edge, effective[v]) == target_eff:
                visited[v] = True
                parent[v] = u
                queue.append(v)

    path: list[int] = []
    cur: int | None = found
    while cur is not None:
        path.append(cur)
        cur = parent[cur]
    path.reverse()
    return path


def _mk_violation(
    node_id: str,
    kind: str,
    eff_rank: int,
    req_rank: int,
    chain: str,
) -> dict[str, Any]:
    return {
        "effective_rung": RUNG_ORDER[eff_rank],
        "kind": kind,
        "node_id": node_id,
        "required_rung": RUNG_ORDER[req_rank],
        "weakest_link_chain": chain,
    }
