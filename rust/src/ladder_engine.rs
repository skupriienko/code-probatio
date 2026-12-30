use std::collections::{BTreeMap, VecDeque};

use crate::json_wire::{seal_receipt, JsonVal};

const RUNG_NAMES: [&str; 5] = [
    "R0_HEARSAY",
    "R1_ASSERTION",
    "R2_EMPIRICAL_TEST",
    "R3_SEVERE_CORROBORATION",
    "R4_DEDUCTIVE_PROOF",
];

struct NodeSpec {
    id: String,
    claimed_rank: Option<u8>,
    docstring_self_claim: bool,
    required_rank: Option<u8>,
    raw_intrinsic: u8,
    termination_verified: bool,
}

#[derive(Clone)]
struct EdgeSpec {
    caller_idx: usize,
    callee_idx: usize,
    guarded: bool,
    guard_rank: u8,
}

fn parse_rung_rank(name: &str) -> Result<u8, String> {
    for (idx, &rn) in RUNG_NAMES.iter().enumerate() {
        if rn == name {
            return Ok(idx as u8);
        }
    }
    Err(format!("UNKNOWN_RUNG: {name}"))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_opt_rung_field(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<Option<u8>, String> {
    match obj.get(key) {
        Some(JsonVal::Str(s)) if !s.is_empty() => parse_rung_rank(s).map(Some),
        _ => Ok(None),
    }
}

pub fn audit_ladder_json(spec_val: &JsonVal) -> Result<JsonVal, String> {
    let spec = spec_val.as_obj().ok_or("ladder spec must be JSON object")?;
    let global_min = parse_opt_rung_field(spec, "global_min_rung")?;
    let nodes = parse_nodes(spec)?;
    let adj_all = build_ladder_adjacency(spec, &nodes)?;
    let (clamped_intrinsic, scc_clamped_flags, recursive_sccs_json) =
        apply_tarjan_scc_clamps(&nodes, &adj_all);
    let effective = propagate_weakest_link(&clamped_intrinsic, &adj_all);

    Ok(assemble_ladder_core(
        &nodes,
        &clamped_intrinsic,
        &effective,
        &scc_clamped_flags,
        recursive_sccs_json,
        &adj_all,
        global_min,
    ))
}

fn build_ladder_adjacency(
    spec: &BTreeMap<String, JsonVal>,
    nodes: &[NodeSpec],
) -> Result<Vec<Vec<EdgeSpec>>, String> {
    let mut id_to_idx = BTreeMap::new();
    for (i, n) in nodes.iter().enumerate() {
        id_to_idx.insert(n.id.clone(), i);
    }
    let edges = parse_edges(spec, &id_to_idx)?;
    let mut adj = vec![Vec::new(); nodes.len()];
    for e in edges {
        adj[e.caller_idx].push(e);
    }
    for list in &mut adj {
        list.sort_by_key(|e| e.callee_idx);
    }
    Ok(adj)
}

fn apply_tarjan_scc_clamps(
    nodes: &[NodeSpec],
    adj_all: &[Vec<EdgeSpec>],
) -> (Vec<u8>, Vec<bool>, Vec<JsonVal>) {
    let sccs = tarjan_sccs(nodes.len(), adj_all);
    let mut recursive_sccs_json = Vec::new();
    let mut clamped: Vec<u8> = nodes.iter().map(|n| n.raw_intrinsic).collect();
    let mut flags = vec![false; nodes.len()];

    for comp in &sccs {
        let is_rec = comp.len() > 1 || adj_all[comp[0]].iter().any(|e| e.callee_idx == comp[0]);
        if is_rec {
            let mut sorted_comp = comp.clone();
            sorted_comp.sort();
            let names = sorted_comp
                .iter()
                .map(|&idx| JsonVal::Str(nodes[idx].id.clone()))
                .collect();
            recursive_sccs_json.push(JsonVal::Arr(names));
            clamp_scc_members(&sorted_comp, nodes, &mut clamped, &mut flags);
        }
    }
    recursive_sccs_json.sort_by_key(JsonVal::to_canonical_json);
    (clamped, flags, recursive_sccs_json)
}

fn clamp_scc_members(
    sorted_comp: &[usize],
    nodes: &[NodeSpec],
    clamped: &mut [u8],
    flags: &mut [bool],
) {
    for &idx in sorted_comp {
        if !nodes[idx].termination_verified && clamped[idx] > 2 {
            clamped[idx] = 2;
            flags[idx] = true;
        }
    }
}

fn assemble_ladder_core(
    nodes: &[NodeSpec],
    clamped: &[u8],
    effective: &[u8],
    scc_flags: &[bool],
    recursive_sccs_json: Vec<JsonVal>,
    adj_all: &[Vec<EdgeSpec>],
    global_min: Option<u8>,
) -> JsonVal {
    let mut blocked_self_claims = Vec::new();
    let mut scc_clamped_nodes = Vec::new();
    let mut node_reports = Vec::with_capacity(nodes.len());
    let mut violations = Vec::new();
    let mut primary_failure: Option<&'static str> = None;

    for (i, n) in nodes.iter().enumerate() {
        let self_blocked =
            n.docstring_self_claim || n.claimed_rank.is_some_and(|cr| cr > n.raw_intrinsic);
        if self_blocked {
            blocked_self_claims.push(JsonVal::Str(n.id.clone()));
        }
        if scc_flags[i] {
            scc_clamped_nodes.push(JsonVal::Str(n.id.clone()));
        }
        if let Some((kind, vobj)) = check_single_node_violation(
            i, n, self_blocked, global_min, nodes, clamped, effective, scc_flags, adj_all,
        ) {
            if primary_failure.is_none() {
                primary_failure = Some(kind);
            }
            violations.push(vobj);
        }
        node_reports.push(mk_node_report_obj(
            &n.id,
            n.raw_intrinsic,
            clamped[i],
            effective[i],
            scc_flags[i],
            self_blocked,
        ));
    }

    build_final_ladder_receipt(
        blocked_self_claims,
        primary_failure,
        effective.iter().copied().min().unwrap_or(4),
        node_reports,
        recursive_sccs_json,
        scc_clamped_nodes,
        violations,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_single_node_violation(
    i: usize,
    n: &NodeSpec,
    self_blocked: bool,
    global_min: Option<u8>,
    nodes: &[NodeSpec],
    clamped: &[u8],
    effective: &[u8],
    scc_flags: &[bool],
    adj_all: &[Vec<EdgeSpec>],
) -> Option<(&'static str, JsonVal)> {
    let target = n.required_rank.or(n.claimed_rank).or(global_min);
    let eff = effective[i];
    if self_blocked {
        let chain = format!("{} [{}]", n.id, RUNG_NAMES[n.raw_intrinsic as usize]);
        let req = target.unwrap_or(n.claimed_rank.unwrap_or(1));
        return Some((
            "DOCSTRING_SELF_CLAIM_BLOCKED",
            mk_violation_obj(&n.id, "DOCSTRING_SELF_CLAIM_BLOCKED", eff, req, &chain),
        ));
    }
    let req = target?;
    if eff < req {
        let (kind, chain) = classify_node_violation(i, nodes, clamped, effective, scc_flags, adj_all);
        return Some((kind, mk_violation_obj(&n.id, kind, eff, req, &chain)));
    }
    None
}

fn mk_node_report_obj(
    id: &str,
    raw_intrinsic: u8,
    clamped: u8,
    eff: u8,
    scc_clamped: bool,
    self_blocked: bool,
) -> JsonVal {
    let mut nr = BTreeMap::new();
    nr.insert(
        "effective_rung".to_string(),
        JsonVal::Str(RUNG_NAMES[eff as usize].to_string()),
    );
    nr.insert("id".to_string(), JsonVal::Str(id.to_string()));
    nr.insert(
        "intrinsic_rung".to_string(),
        JsonVal::Str(RUNG_NAMES[clamped as usize].to_string()),
    );
    nr.insert(
        "raw_intrinsic_rung".to_string(),
        JsonVal::Str(RUNG_NAMES[raw_intrinsic as usize].to_string()),
    );
    nr.insert("scc_clamped".to_string(), JsonVal::Bool(scc_clamped));
    nr.insert("self_claim_blocked".to_string(), JsonVal::Bool(self_blocked));
    JsonVal::Obj(nr)
}

fn build_final_ladder_receipt(
    blocked_self_claims: Vec<JsonVal>,
    primary_failure: Option<&'static str>,
    min_eff: u8,
    node_reports: Vec<JsonVal>,
    recursive_sccs_json: Vec<JsonVal>,
    scc_clamped_nodes: Vec<JsonVal>,
    violations: Vec<JsonVal>,
) -> JsonVal {
    let weakest_chain = violations
        .first()
        .and_then(JsonVal::as_obj)
        .and_then(|m| m.get("weakest_link_chain"))
        .cloned()
        .unwrap_or(JsonVal::Null);
    let verdict = if violations.is_empty() { "WHITE" } else { "BLACK" };

    let mut core = BTreeMap::new();
    core.insert("blocked_self_claims".to_string(), JsonVal::Arr(blocked_self_claims));
    core.insert(
        "failure_code".to_string(),
        primary_failure
            .map(|s| JsonVal::Str(s.to_string()))
            .unwrap_or(JsonVal::Null),
    );
    core.insert(
        "min_effective_rung".to_string(),
        JsonVal::Str(RUNG_NAMES[min_eff as usize].to_string()),
    );
    core.insert("node_reports".to_string(), JsonVal::Arr(node_reports));
    core.insert("recursive_sccs".to_string(), JsonVal::Arr(recursive_sccs_json));
    core.insert("scc_clamped_nodes".to_string(), JsonVal::Arr(scc_clamped_nodes));
    core.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    core.insert("violations".to_string(), JsonVal::Arr(violations));
    core.insert("weakest_link_chain".to_string(), weakest_chain);
    seal_receipt(core)
}

fn parse_nodes(spec: &BTreeMap<String, JsonVal>) -> Result<Vec<NodeSpec>, String> {
    let arr = spec
        .get("nodes")
        .and_then(JsonVal::as_arr)
        .ok_or("ladder spec missing nodes")?;
    let mut nodes = Vec::with_capacity(arr.len());
    for item in arr {
        nodes.push(parse_single_node(item)?);
    }
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(nodes)
}

fn parse_single_node(item: &JsonVal) -> Result<NodeSpec, String> {
    let obj = item.as_obj().ok_or("node must be object")?;
    let id = obj
        .get("id")
        .and_then(JsonVal::as_str)
        .ok_or("node missing id")?
        .to_string();
    let ev = obj
        .get("evidence")
        .and_then(JsonVal::as_obj)
        .ok_or("node missing evidence")?;
    let (raw_intrinsic, termination_verified) = compute_intrinsic_from_evidence(ev);
    Ok(NodeSpec {
        id,
        claimed_rank: parse_opt_rung_field(obj, "claimed_rung")?,
        docstring_self_claim: obj
            .get("docstring_self_claim")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false),
        required_rank: parse_opt_rung_field(obj, "required_rung")?,
        raw_intrinsic,
        termination_verified,
    })
}

fn compute_intrinsic_from_evidence(ev: &BTreeMap<String, JsonVal>) -> (u8, bool) {
    let has_assertions = ev
        .get("has_assertions")
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);
    let tests_passed = ev
        .get("tests_passed")
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);
    let test_count = ev
        .get("test_count")
        .and_then(JsonVal::as_bigint)
        .and_then(|b| b.to_usize_clamped())
        .unwrap_or(0);
    let mayo_verdict = ev
        .get("mayo_verdict")
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    let mayo_num = ev
        .get("mayo_severity_num")
        .and_then(JsonVal::as_bigint)
        .and_then(|b| b.to_usize_clamped())
        .unwrap_or(0) as u64;
    let mayo_den = ev
        .get("mayo_severity_den")
        .and_then(JsonVal::as_bigint)
        .and_then(|b| b.to_usize_clamped())
        .unwrap_or(1)
        .max(1) as u64;
    let min_num = ev
        .get("min_mayo_num")
        .and_then(JsonVal::as_bigint)
        .and_then(|b| b.to_usize_clamped())
        .unwrap_or(19) as u64;
    let min_den = ev
        .get("min_mayo_den")
        .and_then(JsonVal::as_bigint)
        .and_then(|b| b.to_usize_clamped())
        .unwrap_or(20)
        .max(1) as u64;
    let wp_verdict = ev.get("wp_verdict").and_then(JsonVal::as_str).unwrap_or("");
    let wp_sha = ev
        .get("wp_receipt_sha256")
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    let term_ok = ev
        .get("termination_verified")
        .and_then(JsonVal::as_bool)
        .unwrap_or(false);

    let r4_ok = wp_verdict == "WHITE" && is_valid_sha256_hex(wp_sha);
    let r2_ok = tests_passed && test_count >= 1;
    let r3_ok = r2_ok && mayo_verdict == "WHITE" && (mayo_num * min_den >= min_num * mayo_den);

    let rank = if r4_ok {
        4
    } else if r3_ok {
        3
    } else if r2_ok {
        2
    } else if has_assertions {
        1
    } else {
        0
    };
    (rank, term_ok)
}

fn parse_edges(
    spec: &BTreeMap<String, JsonVal>,
    id_to_idx: &BTreeMap<String, usize>,
) -> Result<Vec<EdgeSpec>, String> {
    let Some(arr) = spec.get("edges").and_then(JsonVal::as_arr) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(parse_single_edge(item, id_to_idx)?);
    }
    out.sort_by_key(|e| (e.caller_idx, e.callee_idx));
    Ok(out)
}

fn parse_single_edge(
    item: &JsonVal,
    id_to_idx: &BTreeMap<String, usize>,
) -> Result<EdgeSpec, String> {
    let obj = item.as_obj().ok_or("edge must be object")?;
    let caller = obj
        .get("caller")
        .and_then(JsonVal::as_str)
        .ok_or("edge missing caller")?;
    let callee = obj
        .get("callee")
        .and_then(JsonVal::as_str)
        .ok_or("edge missing callee")?;
    let &caller_idx = id_to_idx
        .get(caller)
        .ok_or_else(|| format!("unknown edge caller: {caller}"))?;
    let &callee_idx = id_to_idx
        .get(callee)
        .ok_or_else(|| format!("unknown edge callee: {callee}"))?;
    Ok(EdgeSpec {
        caller_idx,
        callee_idx,
        guarded: obj.get("guarded").and_then(JsonVal::as_bool).unwrap_or(false),
        guard_rank: parse_opt_rung_field(obj, "guard_rung")?.unwrap_or(0),
    })
}

struct TarjanState {
    index: usize,
    indices: Vec<Option<usize>>,
    lowlink: Vec<usize>,
    stack: Vec<usize>,
    on_stack: Vec<bool>,
    sccs: Vec<Vec<usize>>,
}

fn tarjan_sccs(n: usize, adj: &[Vec<EdgeSpec>]) -> Vec<Vec<usize>> {
    let mut st = TarjanState {
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        stack: Vec::new(),
        on_stack: vec![false; n],
        sccs: Vec::new(),
    };
    for v in 0..n {
        if st.indices[v].is_none() {
            strongconnect(v, adj, &mut st);
        }
    }
    st.sccs
}

fn strongconnect(v: usize, adj: &[Vec<EdgeSpec>], st: &mut TarjanState) {
    st.indices[v] = Some(st.index);
    st.lowlink[v] = st.index;
    st.index += 1;
    st.stack.push(v);
    st.on_stack[v] = true;

    for edge in &adj[v] {
        let w = edge.callee_idx;
        if st.indices[w].is_none() {
            strongconnect(w, adj, st);
            st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
        } else if st.on_stack[w] {
            if let Some(w_idx) = st.indices[w] {
                st.lowlink[v] = st.lowlink[v].min(w_idx);
            }
        }
    }

    if Some(st.lowlink[v]) == st.indices[v] {
        let mut comp = Vec::new();
        while let Some(w) = st.stack.pop() {
            st.on_stack[w] = false;
            comp.push(w);
            if w == v {
                break;
            }
        }
        st.sccs.push(comp);
    }
}

fn edge_effective_bound(edge: &EdgeSpec, callee_eff: u8) -> u8 {
    if edge.guarded {
        callee_eff.max(edge.guard_rank)
    } else {
        callee_eff
    }
}

fn propagate_weakest_link(clamped_intrinsic: &[u8], adj: &[Vec<EdgeSpec>]) -> Vec<u8> {
    let mut eff = clamped_intrinsic.to_vec();
    let mut changed = true;
    while changed {
        changed = false;
        for u in 0..eff.len() {
            let mut cur = eff[u];
            for e in &adj[u] {
                let bound = edge_effective_bound(e, eff[e.callee_idx]);
                if bound < cur {
                    cur = bound;
                }
            }
            if cur < eff[u] {
                eff[u] = cur;
                changed = true;
            }
        }
    }
    eff
}

fn classify_node_violation(
    start: usize,
    nodes: &[NodeSpec],
    clamped_intrinsic: &[u8],
    effective: &[u8],
    scc_clamped: &[bool],
    adj: &[Vec<EdgeSpec>],
) -> (&'static str, String) {
    let target_eff = effective[start];
    if target_eff < clamped_intrinsic[start] {
        let path = shortest_weakest_chain(start, target_eff, clamped_intrinsic, effective, adj);
        let formatted: Vec<String> = path
            .iter()
            .map(|&idx| {
                format!(
                    "{} [{}]",
                    nodes[idx].id, RUNG_NAMES[clamped_intrinsic[idx] as usize]
                )
            })
            .collect();
        let code = if path.iter().any(|&idx| scc_clamped[idx])
            && clamped_intrinsic[*path.last().unwrap_or(&start)] == 2
            && nodes[*path.last().unwrap_or(&start)].raw_intrinsic > 2
        {
            "RECURSIVE_SCC_CLAMP"
        } else {
            "WEAKEST_LINK_VIOLATION"
        };
        return (code, formatted.join(" -> "));
    }
    if scc_clamped[start] {
        return (
            "RECURSIVE_SCC_CLAMP",
            format!(
                "{} [{}]",
                nodes[start].id, RUNG_NAMES[clamped_intrinsic[start] as usize]
            ),
        );
    }
    (
        "INSUFFICIENT_EVIDENCE_RUNG",
        format!(
            "{} [{}]",
            nodes[start].id, RUNG_NAMES[clamped_intrinsic[start] as usize]
        ),
    )
}

fn shortest_weakest_chain(
    start: usize,
    target_eff: u8,
    clamped_intrinsic: &[u8],
    effective: &[u8],
    adj: &[Vec<EdgeSpec>],
) -> Vec<usize> {
    let mut visited = vec![false; clamped_intrinsic.len()];
    let mut parent: Vec<Option<usize>> = vec![None; clamped_intrinsic.len()];
    let mut queue = VecDeque::new();
    visited[start] = true;
    queue.push_back(start);

    let mut found = start;
    while let Some(u) = queue.pop_front() {
        if u != start && clamped_intrinsic[u] == target_eff {
            found = u;
            break;
        }
        for e in &adj[u] {
            let v = e.callee_idx;
            if !visited[v] && edge_effective_bound(e, effective[v]) == target_eff {
                visited[v] = true;
                parent[v] = Some(u);
                queue.push_back(v);
            }
        }
    }

    let mut path = Vec::new();
    let mut cur = Some(found);
    while let Some(idx) = cur {
        path.push(idx);
        cur = parent[idx];
    }
    path.reverse();
    path
}

fn mk_violation_obj(
    node_id: &str,
    kind: &str,
    effective_rank: u8,
    required_rank: u8,
    chain: &str,
) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert(
        "effective_rung".to_string(),
        JsonVal::Str(RUNG_NAMES[effective_rank as usize].to_string()),
    );
    m.insert("kind".to_string(), JsonVal::Str(kind.to_string()));
    m.insert("node_id".to_string(), JsonVal::Str(node_id.to_string()));
    m.insert(
        "required_rung".to_string(),
        JsonVal::Str(RUNG_NAMES[required_rank as usize].to_string()),
    );
    m.insert(
        "weakest_link_chain".to_string(),
        JsonVal::Str(chain.to_string()),
    );
    JsonVal::Obj(m)
}
