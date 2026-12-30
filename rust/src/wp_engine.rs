use std::collections::{BTreeMap, BTreeSet};

use crate::ast_eval::{
    build_boundary_envs, collect_expr_constants, collect_stmt_constants, env_to_json, eval_bool,
    eval_int, format_expr, parse_expr_json, parse_stmt_json, parse_variables_map, subst_expr,
    Domain, Env, Expr, Stmt, MAX_AST_DEPTH,
};
use crate::bigint::BigInt;
use crate::json_wire::{seal_receipt, JsonVal};
use crate::sha256::sha256_hex;

struct LoopTask {
    index: usize,
    cond: Expr,
    inv: Expr,
    var: Expr,
    body: Stmt,
    after_stmts: Vec<Stmt>,
    after_post: Expr,
}

struct LoopRecord {
    index: usize,
    f_preserve: String,
    f_nonneg: String,
    f_dec: String,
    f_exit: String,
    task: LoopTask,
}

const ALLOWED_PROOF_RULES: &[&str] = &[
    "refl",
    "interval_boundary_discharge",
    "arith_discharge",
    "conj_intro",
    "imp_intro",
    "hoare_wp_interval_discharge",
    "hoare_while_total",
];

const UNSOUND_PROOF_HOLES: &[&str] = &["sorry", "admit", "axiom", "trust_me", "hole"];

struct ParsedWpSpec {
    domain: Domain,
    pre: Expr,
    program: Stmt,
    post: Expr,
    vars_val: JsonVal,
}

fn parse_wp_spec_inputs(spec_val: &JsonVal) -> Result<ParsedWpSpec, String> {
    let spec = spec_val.as_obj().ok_or("spec must be JSON object")?;
    let dom_str = spec
        .get("domain")
        .and_then(JsonVal::as_str)
        .unwrap_or("int64");
    let domain = Domain::from_name(dom_str)?;
    let pre = parse_expr_json(spec.get("pre").ok_or("spec missing pre")?, 0)?;
    let program = parse_stmt_json(spec.get("program").ok_or("spec missing program")?, 0)?;
    let post = parse_expr_json(spec.get("post").ok_or("spec missing post")?, 0)?;
    let vars_val = spec
        .get("variables")
        .cloned()
        .ok_or("spec missing variables")?;
    Ok(ParsedWpSpec {
        domain,
        pre,
        program,
        post,
        vars_val,
    })
}

fn make_structural_black(domain: Domain, code: &str, obl: &str) -> JsonVal {
    seal_receipt(build_wp_core(
        domain,
        "BLACK",
        Some(code),
        Some(obl),
        None,
        0,
        1,
        1,
        "false",
        &sha256_hex(b"[]"),
        JsonVal::Null,
    ))
}

pub fn prove_wp_json(spec_val: &JsonVal) -> Result<JsonVal, String> {
    let parsed = parse_wp_spec_inputs(spec_val)?;
    let variables = match parse_variables_map(&parsed.vars_val, parsed.domain) {
        Ok(v) => v,
        Err(code) => return Ok(make_structural_black(parsed.domain, code, "DOMAIN_CHECK")),
    };
    if let Some(code) = check_loop_annotations(&parsed.program) {
        return Ok(make_structural_black(parsed.domain, code, "LOOP_STRUCTURE"));
    }
    run_wp_verification(spec_val, &parsed, &variables)
}

fn run_wp_verification(
    spec_val: &JsonVal,
    parsed: &ParsedWpSpec,
    variables: &BTreeMap<String, (BigInt, BigInt)>,
) -> Result<JsonVal, String> {
    let mut records = Vec::new();
    let mut next_id = 1usize;
    let wp_main = build_wp_chain(
        std::slice::from_ref(&parsed.program),
        &parsed.post,
        &mut records,
        &mut next_id,
        true,
    )?;
    records.sort_by_key(|r| r.index);

    let main_formula = format_expr(&mk_imp(parsed.pre.clone(), wp_main));
    let obligations_vec = build_obligations_list(&main_formula, &records);
    let wp_sha256 = sha256_hex(JsonVal::Arr(obligations_vec.clone()).to_canonical_json().as_bytes());
    let envs = collect_wp_envs(&parsed.pre, &parsed.program, &parsed.post, variables, parsed.domain);

    let (failed_count, first_failure) = evaluate_all_obligations(
        &parsed.pre,
        &parsed.program,
        &parsed.post,
        &records,
        &envs,
        parsed.domain,
    );
    let total_obls = obligations_vec.len();
    if let Some((obl_id, code, cex)) = first_failure {
        return Ok(seal_receipt(build_wp_core(
            parsed.domain,
            "BLACK",
            Some(code),
            Some(&obl_id),
            Some(&cex),
            envs.len(),
            total_obls,
            failed_count,
            &main_formula,
            &wp_sha256,
            JsonVal::Null,
        )));
    }
    let cert = build_certificate(
        parsed.domain,
        !records.is_empty(),
        &obligations_vec,
        spec_val,
        &wp_sha256,
    );
    Ok(seal_receipt(build_wp_core(
        parsed.domain,
        "WHITE",
        None,
        None,
        None,
        envs.len(),
        total_obls,
        0,
        &main_formula,
        &wp_sha256,
        cert,
    )))
}

fn collect_wp_envs(
    pre: &Expr,
    program: &Stmt,
    post: &Expr,
    variables: &BTreeMap<String, (BigInt, BigInt)>,
    domain: Domain,
) -> Vec<Env> {
    let mut constants = BTreeSet::new();
    collect_expr_constants(pre, &mut constants);
    collect_stmt_constants(program, &mut constants);
    collect_expr_constants(post, &mut constants);
    build_boundary_envs(variables, &constants, domain)
}

#[allow(clippy::too_many_arguments)]
fn build_wp_core(
    domain: Domain,
    verdict: &str,
    failure_code: Option<&str>,
    failed_obligation: Option<&str>,
    counterexample: Option<&Env>,
    checked_states: usize,
    obligations_total: usize,
    obligations_failed: usize,
    wp_formula: &str,
    wp_sha256: &str,
    certificate: JsonVal,
) -> BTreeMap<String, JsonVal> {
    let mut m = BTreeMap::new();
    m.insert("certificate".to_string(), certificate);
    m.insert(
        "checked_states".to_string(),
        JsonVal::Num(BigInt::from_u64(checked_states as u64)),
    );
    m.insert(
        "counterexample".to_string(),
        counterexample.map(env_to_json).unwrap_or(JsonVal::Null),
    );
    m.insert(
        "domain".to_string(),
        JsonVal::Str(domain.as_str().to_string()),
    );
    m.insert(
        "failed_obligation".to_string(),
        failed_obligation
            .map(|s| JsonVal::Str(s.to_string()))
            .unwrap_or(JsonVal::Null),
    );
    m.insert(
        "failure_code".to_string(),
        failure_code
            .map(|s| JsonVal::Str(s.to_string()))
            .unwrap_or(JsonVal::Null),
    );
    m.insert(
        "obligations_failed".to_string(),
        JsonVal::Num(BigInt::from_u64(obligations_failed as u64)),
    );
    m.insert(
        "obligations_total".to_string(),
        JsonVal::Num(BigInt::from_u64(obligations_total as u64)),
    );
    m.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    m.insert(
        "wp_formula".to_string(),
        JsonVal::Str(wp_formula.to_string()),
    );
    m.insert("wp_sha256".to_string(), JsonVal::Str(wp_sha256.to_string()));
    m
}

fn check_loop_annotations(stmt: &Stmt) -> Option<&'static str> {
    match stmt {
        Stmt::Skip | Stmt::Assign { .. } | Stmt::Assert { .. } => None,
        Stmt::Seq(stmts) => stmts.iter().find_map(check_loop_annotations),
        Stmt::If {
            then_branch,
            else_branch,
            ..
        } => check_loop_annotations(then_branch).or_else(|| check_loop_annotations(else_branch)),
        Stmt::While {
            invariant,
            variant,
            body,
            ..
        } => {
            if invariant.is_none() {
                return Some("MISSING_LOOP_INVARIANT");
            }
            if variant.is_none() {
                return Some("MISSING_LOOP_VARIANT");
            }
            check_loop_annotations(body)
        }
    }
}

fn mk_imp(a: Expr, b: Expr) -> Expr {
    Expr::Bin {
        op: "implies".to_string(),
        left: Box::new(a),
        right: Box::new(b),
    }
}

fn mk_and(a: Expr, b: Expr) -> Expr {
    Expr::Bin {
        op: "and".to_string(),
        left: Box::new(a),
        right: Box::new(b),
    }
}

fn mk_not(a: Expr) -> Expr {
    Expr::Unary {
        op: "not".to_string(),
        arg: Box::new(a),
    }
}

fn build_wp_chain(
    stmts: &[Stmt],
    post_expr: &Expr,
    records: &mut Vec<LoopRecord>,
    next_id: &mut usize,
    collect: bool,
) -> Result<Expr, String> {
    if stmts.is_empty() {
        return Ok(post_expr.clone());
    }
    let rest = &stmts[1..];
    match &stmts[0] {
        Stmt::Skip => build_wp_chain(rest, post_expr, records, next_id, collect),
        Stmt::Assign { target, expr } => {
            let q = build_wp_chain(rest, post_expr, records, next_id, collect)?;
            subst_expr(&q, target, expr)
        }
        Stmt::Assert { cond } => {
            let q = build_wp_chain(rest, post_expr, records, next_id, collect)?;
            Ok(mk_and(cond.clone(), q))
        }
        Stmt::Seq(sub) => {
            let mut combined = sub.clone();
            combined.extend_from_slice(rest);
            build_wp_chain(&combined, post_expr, records, next_id, collect)
        }
        Stmt::If {
            cond,
            then_branch,
            else_branch,
        } => build_wp_if(cond, then_branch, else_branch, rest, post_expr, records, next_id, collect),
        Stmt::While {
            cond,
            invariant,
            variant,
            body,
        } => build_wp_while(cond, invariant, variant, body, rest, post_expr, records, next_id, collect),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_wp_if(
    cond: &Expr,
    then_branch: &Stmt,
    else_branch: &Stmt,
    rest: &[Stmt],
    post_expr: &Expr,
    records: &mut Vec<LoopRecord>,
    next_id: &mut usize,
    collect: bool,
) -> Result<Expr, String> {
    let mut tc = vec![then_branch.clone()];
    tc.extend_from_slice(rest);
    let qt = build_wp_chain(&tc, post_expr, records, next_id, collect)?;
    let mut fc = vec![else_branch.clone()];
    fc.extend_from_slice(rest);
    let qf = build_wp_chain(&fc, post_expr, records, next_id, collect)?;
    Ok(mk_and(
        mk_imp(cond.clone(), qt),
        mk_imp(mk_not(cond.clone()), qf),
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_wp_while(
    cond: &Expr,
    invariant: &Option<Expr>,
    variant: &Option<Expr>,
    body: &Stmt,
    rest: &[Stmt],
    post_expr: &Expr,
    records: &mut Vec<LoopRecord>,
    next_id: &mut usize,
    collect: bool,
) -> Result<Expr, String> {
    let inv = invariant.clone().ok_or("MISSING_LOOP_INVARIANT")?;
    let var = variant.clone().ok_or("MISSING_LOOP_VARIANT")?;
    if collect {
        let k = *next_id;
        *next_id += 1;
        let q_after = build_wp_chain(rest, post_expr, records, next_id, true)?;
        let body_slice = std::slice::from_ref(body);
        let wp_body_inv = build_wp_chain(body_slice, &inv, records, next_id, true)?;
        let ghost = format!("__variant_old_{k}");
        let dec_goal = Expr::Bin {
            op: "<".to_string(),
            left: Box::new(var.clone()),
            right: Box::new(Expr::Var(ghost.clone())),
        };
        let mut dummy_id = *next_id;
        let wp_body_dec = build_wp_chain(body_slice, &dec_goal, records, &mut dummy_id, false)?;
        let inv_and_c = mk_and(inv.clone(), cond.clone());
        let nonneg_goal = Expr::Bin {
            op: ">=".to_string(),
            left: Box::new(var.clone()),
            right: Box::new(Expr::Const(BigInt::zero())),
        };
        let eq_ghost = Expr::Bin {
            op: "==".to_string(),
            left: Box::new(Expr::Var(ghost)),
            right: Box::new(var.clone()),
        };
        records.push(LoopRecord {
            index: k,
            f_preserve: format_expr(&mk_imp(inv_and_c.clone(), wp_body_inv)),
            f_nonneg: format_expr(&mk_imp(inv_and_c.clone(), nonneg_goal)),
            f_dec: format_expr(&mk_imp(mk_and(inv_and_c, eq_ghost), wp_body_dec)),
            f_exit: format_expr(&mk_imp(mk_and(inv.clone(), mk_not(cond.clone())), q_after)),
            task: LoopTask {
                index: k,
                cond: cond.clone(),
                inv: inv.clone(),
                var,
                body: body.clone(),
                after_stmts: rest.to_vec(),
                after_post: post_expr.clone(),
            },
        });
    }
    Ok(inv)
}

fn build_obligations_list(main_formula: &str, records: &[LoopRecord]) -> Vec<JsonVal> {
    let mut out = Vec::with_capacity(1 + records.len() * 4);
    out.push(mk_obligation_obj("VC_MAIN", main_formula));
    for r in records {
        let k = r.index;
        out.push(mk_obligation_obj(&format!("VC_LOOP_{k}_PRESERVE"), &r.f_preserve));
        out.push(mk_obligation_obj(&format!("VC_LOOP_{k}_VARIANT_NONNEG"), &r.f_nonneg));
        out.push(mk_obligation_obj(&format!("VC_LOOP_{k}_VARIANT_DEC"), &r.f_dec));
        out.push(mk_obligation_obj(&format!("VC_LOOP_{k}_EXIT"), &r.f_exit));
    }
    out
}

fn mk_obligation_obj(id: &str, formula: &str) -> JsonVal {
    let mut m = BTreeMap::new();
    m.insert("formula".to_string(), JsonVal::Str(formula.to_string()));
    m.insert("id".to_string(), JsonVal::Str(id.to_string()));
    JsonVal::Obj(m)
}

fn check_chain(
    stmts: &[Stmt],
    post_expr: &Expr,
    env: &Env,
    domain: Domain,
) -> Result<(), &'static str> {
    if stmts.is_empty() {
        return if eval_bool(post_expr, env, domain)? {
            Ok(())
        } else {
            Err("POSTCONDITION_VIOLATION")
        };
    }
    check_stmt_step(&stmts[0], &stmts[1..], post_expr, env, domain)
}

fn check_stmt_step(
    first: &Stmt,
    rest: &[Stmt],
    post_expr: &Expr,
    env: &Env,
    domain: Domain,
) -> Result<(), &'static str> {
    match first {
        Stmt::Skip => check_chain(rest, post_expr, env, domain),
        Stmt::Assign { target, expr } => {
            let v = eval_int(expr, env, domain)?;
            let mut next_env = env.clone();
            next_env.insert(target.clone(), v);
            check_chain(rest, post_expr, &next_env, domain)
        }
        Stmt::Assert { cond } => {
            if !eval_bool(cond, env, domain)? {
                return Err("ASSERTION_VIOLATION");
            }
            check_chain(rest, post_expr, env, domain)
        }
        Stmt::Seq(sub) => {
            let mut combined = sub.clone();
            combined.extend_from_slice(rest);
            check_chain(&combined, post_expr, env, domain)
        }
        Stmt::If {
            cond,
            then_branch,
            else_branch,
        } => check_if_step(cond, then_branch, else_branch, rest, post_expr, env, domain),
        Stmt::While { invariant, .. } => check_while_entry(invariant, env, domain),
    }
}

fn check_if_step(
    cond: &Expr,
    then_branch: &Stmt,
    else_branch: &Stmt,
    rest: &[Stmt],
    post_expr: &Expr,
    env: &Env,
    domain: Domain,
) -> Result<(), &'static str> {
    let branch = if eval_bool(cond, env, domain)? {
        then_branch
    } else {
        else_branch
    };
    let mut combined = vec![branch.clone()];
    combined.extend_from_slice(rest);
    check_chain(&combined, post_expr, env, domain)
}

fn check_while_entry(
    invariant: &Option<Expr>,
    env: &Env,
    domain: Domain,
) -> Result<(), &'static str> {
    let Some(inv) = invariant.as_ref() else {
        return Err("MISSING_LOOP_INVARIANT");
    };
    if !eval_bool(inv, env, domain)? {
        Err("LOOP_INVARIANT_ENTRY_VIOLATION")
    } else {
        Ok(())
    }
}

fn evaluate_all_obligations(
    pre: &Expr,
    program: &Stmt,
    post: &Expr,
    records: &[LoopRecord],
    envs: &[Env],
    domain: Domain,
) -> (usize, Option<(String, &'static str, Env)>) {
    let mut failed_count = 0usize;
    let mut first: Option<(String, &'static str, Env)> = None;

    if let Some((code, cex)) = check_main_vc(pre, program, post, envs, domain) {
        failed_count += 1;
        first = Some(("VC_MAIN".to_string(), code, cex));
    }
    for rec in records {
        for (obl_id, res) in check_loop_vcs(&rec.task, envs, domain) {
            if let Some((code, cex)) = res {
                failed_count += 1;
                if first.is_none() {
                    first = Some((obl_id, code, cex));
                }
            }
        }
    }
    (failed_count, first)
}

fn check_main_vc(
    pre: &Expr,
    program: &Stmt,
    post: &Expr,
    envs: &[Env],
    domain: Domain,
) -> Option<(&'static str, Env)> {
    let prog_slice = std::slice::from_ref(program);
    for env in envs {
        match eval_bool(pre, env, domain) {
            Err(code) => return Some((code, env.clone())),
            Ok(false) => continue,
            Ok(true) => {
                if let Err(code) = check_chain(prog_slice, post, env, domain) {
                    return Some((code, env.clone()));
                }
            }
        }
    }
    None
}

fn check_loop_vcs(
    task: &LoopTask,
    envs: &[Env],
    domain: Domain,
) -> Vec<(String, Option<(&'static str, Env)>)> {
    let k = task.index;
    vec![
        (
            format!("VC_LOOP_{k}_PRESERVE"),
            check_loop_preserve(task, envs, domain),
        ),
        (
            format!("VC_LOOP_{k}_VARIANT_NONNEG"),
            check_loop_nonneg(task, envs, domain),
        ),
        (
            format!("VC_LOOP_{k}_VARIANT_DEC"),
            check_loop_dec(task, envs, domain),
        ),
        (
            format!("VC_LOOP_{k}_EXIT"),
            check_loop_exit(task, envs, domain),
        ),
    ]
}

fn check_loop_preserve(task: &LoopTask, envs: &[Env], domain: Domain) -> Option<(&'static str, Env)> {
    let body_slice = std::slice::from_ref(&task.body);
    for env in envs {
        match eval_bool(&task.inv, env, domain) {
            Err(c) => return Some((c, env.clone())),
            Ok(false) => continue,
            Ok(true) => {}
        }
        match eval_bool(&task.cond, env, domain) {
            Err(c) => return Some((c, env.clone())),
            Ok(false) => continue,
            Ok(true) => {}
        }
        if let Err(c) = check_chain(body_slice, &task.inv, env, domain) {
            let mapped = if c == "POSTCONDITION_VIOLATION" {
                "LOOP_INVARIANT_NOT_PRESERVED"
            } else {
                c
            };
            return Some((mapped, env.clone()));
        }
    }
    None
}

fn check_loop_nonneg(task: &LoopTask, envs: &[Env], domain: Domain) -> Option<(&'static str, Env)> {
    for env in envs {
        if eval_bool(&task.inv, env, domain) != Ok(true)
            || eval_bool(&task.cond, env, domain) != Ok(true)
        {
            continue;
        }
        match eval_int(&task.var, env, domain) {
            Err(c) => return Some((c, env.clone())),
            Ok(v0) if v0.is_negative() => return Some(("NEGATIVE_LOOP_VARIANT", env.clone())),
            Ok(_) => {}
        }
    }
    None
}

fn check_loop_dec(task: &LoopTask, envs: &[Env], domain: Domain) -> Option<(&'static str, Env)> {
    let body_slice = std::slice::from_ref(&task.body);
    for env in envs {
        if eval_bool(&task.inv, env, domain) != Ok(true)
            || eval_bool(&task.cond, env, domain) != Ok(true)
        {
            continue;
        }
        let Ok(v0) = eval_int(&task.var, env, domain) else {
            continue;
        };
        let dec_goal = Expr::Bin {
            op: "<".to_string(),
            left: Box::new(task.var.clone()),
            right: Box::new(Expr::Const(v0)),
        };
        if let Err(c) = check_chain(body_slice, &dec_goal, env, domain) {
            let mapped = if c == "POSTCONDITION_VIOLATION" {
                "NON_DECREASING_LOOP_VARIANT"
            } else {
                c
            };
            return Some((mapped, env.clone()));
        }
    }
    None
}

fn check_loop_exit(task: &LoopTask, envs: &[Env], domain: Domain) -> Option<(&'static str, Env)> {
    for env in envs {
        match eval_bool(&task.inv, env, domain) {
            Err(c) => return Some((c, env.clone())),
            Ok(false) => continue,
            Ok(true) => {}
        }
        match eval_bool(&task.cond, env, domain) {
            Err(c) => return Some((c, env.clone())),
            Ok(true) => continue,
            Ok(false) => {}
        }
        if let Err(c) = check_chain(&task.after_stmts, &task.after_post, env, domain) {
            return Some((c, env.clone()));
        }
    }
    None
}

fn build_certificate(
    domain: Domain,
    has_loops: bool,
    obligations_vec: &[JsonVal],
    spec_val: &JsonVal,
    wp_sha256: &str,
) -> JsonVal {
    let subproofs: Vec<JsonVal> = obligations_vec
        .iter()
        .map(|o| {
            let oid = o
                .as_obj()
                .and_then(|m| m.get("id"))
                .and_then(JsonVal::as_str)
                .unwrap_or("VC_MAIN");
            let mut sm = BTreeMap::new();
            sm.insert("obligation_id".to_string(), JsonVal::Str(oid.to_string()));
            sm.insert(
                "rule".to_string(),
                JsonVal::Str("interval_boundary_discharge".to_string()),
            );
            JsonVal::Obj(sm)
        })
        .collect();
    let mut pt = BTreeMap::new();
    pt.insert(
        "obligations_discharged".to_string(),
        JsonVal::Num(BigInt::from_u64(obligations_vec.len() as u64)),
    );
    pt.insert(
        "rule".to_string(),
        JsonVal::Str(
            if has_loops {
                "hoare_while_total"
            } else {
                "hoare_wp_interval_discharge"
            }
            .to_string(),
        ),
    );
    pt.insert("subproofs".to_string(), JsonVal::Arr(subproofs));

    let mut cert = BTreeMap::new();
    cert.insert(
        "domain".to_string(),
        JsonVal::Str(domain.as_str().to_string()),
    );
    cert.insert(
        "obligations".to_string(),
        JsonVal::Arr(obligations_vec.to_vec()),
    );
    cert.insert("proof_term".to_string(), JsonVal::Obj(pt));
    cert.insert("spec".to_string(), spec_val.clone());
    cert.insert("wp_sha256".to_string(), JsonVal::Str(wp_sha256.to_string()));
    JsonVal::Obj(cert)
}

pub fn check_certificate_json(cert_val: &JsonVal) -> Result<JsonVal, String> {
    let cert = cert_val.as_obj().ok_or("certificate must be JSON object")?;
    let spec_val = cert.get("spec").ok_or("certificate missing spec")?;
    let pt_val = cert
        .get("proof_term")
        .ok_or("certificate missing proof_term")?;

    if let Err(code) = validate_proof_term(pt_val, 0) {
        return Ok(seal_receipt(build_cert_check_core(
            "BLACK",
            false,
            Some(code),
            JsonVal::Null,
            0,
            "",
        )));
    }

    let wp_res = prove_wp_json(spec_val)?;
    let wp_obj = wp_res.as_obj().ok_or("invalid wp result")?;
    Ok(finalize_cert_check(cert, pt_val, wp_obj))
}

fn finalize_cert_check(
    cert: &BTreeMap<String, JsonVal>,
    pt_val: &JsonVal,
    wp_obj: &BTreeMap<String, JsonVal>,
) -> JsonVal {
    let computed_sha = wp_obj
        .get("wp_sha256")
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    let obls_total = wp_obj
        .get("obligations_total")
        .and_then(JsonVal::as_bigint)
        .and_then(|b| b.to_usize_clamped())
        .unwrap_or(0);

    if let Some(meta_err) = check_cert_metadata(cert, pt_val, computed_sha, obls_total) {
        return seal_receipt(build_cert_check_core(
            "BLACK",
            false,
            Some(meta_err),
            JsonVal::Null,
            0,
            computed_sha,
        ));
    }

    if wp_obj.get("verdict").and_then(JsonVal::as_str) != Some("WHITE") {
        let code = wp_obj
            .get("failure_code")
            .and_then(JsonVal::as_str)
            .unwrap_or("WP_VERIFICATION_FAILED");
        let cex = wp_obj
            .get("counterexample")
            .cloned()
            .unwrap_or(JsonVal::Null);
        return seal_receipt(build_cert_check_core(
            "BLACK",
            false,
            Some(code),
            cex,
            0,
            computed_sha,
        ));
    }

    seal_receipt(build_cert_check_core(
        "WHITE",
        true,
        None,
        JsonVal::Null,
        obls_total,
        computed_sha,
    ))
}

fn check_cert_metadata(
    cert: &BTreeMap<String, JsonVal>,
    pt_val: &JsonVal,
    computed_sha: &str,
    obls_total: usize,
) -> Option<&'static str> {
    if let Some(expected_sha) = cert.get("wp_sha256").and_then(JsonVal::as_str) {
        if !expected_sha.is_empty() && expected_sha != computed_sha {
            return Some("CERTIFICATE_DIGEST_MISMATCH");
        }
    }
    let discharged_opt = pt_val
        .as_obj()
        .and_then(|m| m.get("obligations_discharged"))
        .and_then(JsonVal::as_bigint)
        .and_then(|b| b.to_usize_clamped());
    if let Some(discharged) = discharged_opt {
        if discharged != obls_total {
            return Some("INCOMPLETE_PROOF_OBLIGATIONS");
        }
    }
    None
}

fn validate_proof_term(val: &JsonVal, depth: usize) -> Result<(), &'static str> {
    if depth > MAX_AST_DEPTH {
        return Err("AST_DEPTH_CAP_EXCEEDED");
    }
    let obj = validate_proof_rule(val)?;
    validate_proof_children(obj, depth + 1)
}

fn validate_proof_rule(val: &JsonVal) -> Result<&BTreeMap<String, JsonVal>, &'static str> {
    let obj = val.as_obj().ok_or("INVALID_PROOF_TERM")?;
    let rule = obj
        .get("rule")
        .and_then(JsonVal::as_str)
        .ok_or("INVALID_PROOF_TERM")?;
    if UNSOUND_PROOF_HOLES.contains(&rule) {
        return Err("UNSOUND_PROOF_HOLE");
    }
    if !ALLOWED_PROOF_RULES.contains(&rule) {
        return Err("UNKNOWN_PROOF_RULE");
    }
    Ok(obj)
}

fn validate_proof_children(
    obj: &BTreeMap<String, JsonVal>,
    next_depth: usize,
) -> Result<(), &'static str> {
    if let Some(subs) = obj.get("subproofs").and_then(JsonVal::as_arr) {
        for sub in subs {
            validate_proof_term(sub, next_depth)?;
        }
    }
    for key in ["left", "right", "body"] {
        if let Some(child) = obj.get(key).filter(|c| c.as_obj().is_some()) {
            validate_proof_term(child, next_depth)?;
        }
    }
    Ok(())
}

fn build_cert_check_core(
    verdict: &str,
    valid: bool,
    failure_code: Option<&str>,
    counterexample: JsonVal,
    obligations_verified: usize,
    wp_sha256: &str,
) -> BTreeMap<String, JsonVal> {
    let mut m = BTreeMap::new();
    m.insert("counterexample".to_string(), counterexample);
    m.insert(
        "failure_code".to_string(),
        failure_code
            .map(|s| JsonVal::Str(s.to_string()))
            .unwrap_or(JsonVal::Null),
    );
    m.insert(
        "obligations_verified".to_string(),
        JsonVal::Num(BigInt::from_u64(obligations_verified as u64)),
    );
    m.insert("valid_certificate".to_string(), JsonVal::Bool(valid));
    m.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    m.insert("wp_sha256".to_string(), JsonVal::Str(wp_sha256.to_string()));
    m
}
