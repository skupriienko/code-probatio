use std::collections::{BTreeMap, BTreeSet};

use crate::ast_eval::{
    build_boundary_envs, collect_expr_constants, collect_stmt_constants, env_to_json, eval_bool,
    eval_int, format_expr, parse_expr_json, parse_stmt_json, parse_variables_map, Domain, Env,
    Expr, Stmt,
};
use crate::bigint::BigInt;
use crate::json_wire::{seal_receipt, JsonVal};

pub const MAX_STEP_CAP: usize = 10_000;
pub const MAX_MUTANT_BUDGET: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
enum ExecOutcome {
    Terminated(BTreeMap<String, BigInt>),
    RuntimeError(&'static str),
    Timeout,
}

struct MutantCandidate {
    path: String,
    diff: String,
    program: Stmt,
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

struct ParsedMayoSpec {
    domain: Domain,
    pre: Expr,
    program: Stmt,
    variables: BTreeMap<String, (BigInt, BigInt)>,
    output_vars: Vec<String>,
    test_suite: Vec<Env>,
    step_cap: usize,
    mutant_budget: usize,
    include_obo: bool,
    min_num_red: u64,
    min_den_red: u64,
    min_ratio_str: String,
}

fn parse_mayo_spec(spec_val: &JsonVal) -> Result<ParsedMayoSpec, String> {
    let spec = spec_val.as_obj().ok_or("mayo spec must be JSON object")?;
    let (domain, pre, program, variables) = parse_mayo_ast_parts(spec)?;
    let (step_cap, mutant_budget, include_obo) = parse_mayo_limits(spec)?;
    let (min_num_red, min_den_red, min_ratio_str) = extract_min_severity(spec);
    Ok(ParsedMayoSpec {
        domain,
        pre,
        program,
        variables,
        output_vars: parse_output_vars(spec)?,
        test_suite: parse_test_suite(spec)?,
        step_cap,
        mutant_budget,
        include_obo,
        min_num_red,
        min_den_red,
        min_ratio_str,
    })
}

#[allow(clippy::type_complexity)]
fn parse_mayo_ast_parts(
    spec: &BTreeMap<String, JsonVal>,
) -> Result<(Domain, Expr, Stmt, BTreeMap<String, (BigInt, BigInt)>), String> {
    let dom_str = spec
        .get("domain")
        .and_then(JsonVal::as_str)
        .unwrap_or("int64");
    let domain = Domain::from_name(dom_str)?;
    let pre = parse_mayo_pre(spec.get("pre"))?;
    let program = parse_stmt_json(spec.get("program").ok_or("spec missing program")?, 0)?;
    let variables = parse_variables_map(
        spec.get("variables").ok_or("spec missing variables")?,
        domain,
    )
    .map_err(str::to_string)?;
    Ok((domain, pre, program, variables))
}

fn parse_mayo_limits(spec: &BTreeMap<String, JsonVal>) -> Result<(usize, usize, bool), String> {
    let step_cap = parse_bounded_usize(spec, "step_cap", 1000, MAX_STEP_CAP)?;
    let budget = parse_bounded_usize(spec, "mutant_budget", 128, MAX_MUTANT_BUDGET)?;
    let include_obo = spec
        .get("include_off_by_one")
        .and_then(JsonVal::as_bool)
        .unwrap_or(true);
    Ok((step_cap, budget, include_obo))
}

fn parse_mayo_pre(val: Option<&JsonVal>) -> Result<Expr, String> {
    match val {
        Some(v) => parse_expr_json(v, 0),
        None => Ok(Expr::BoolLit(true)),
    }
}

fn extract_min_severity(spec: &BTreeMap<String, JsonVal>) -> (u64, u64, String) {
    let min_num = spec
        .get("min_severity_num")
        .and_then(JsonVal::as_bigint)
        .and_then(|b| b.to_usize_clamped())
        .unwrap_or(1) as u64;
    let min_den = spec
        .get("min_severity_den")
        .and_then(JsonVal::as_bigint)
        .and_then(|b| b.to_usize_clamped())
        .unwrap_or(1)
        .max(1) as u64;
    let g = gcd_u64(min_num, min_den);
    (min_num / g, min_den / g, format!("{}/{}", min_num / g, min_den / g))
}

fn early_black_mayo(code: &str, total: usize, min_str: &str, step_cap: usize) -> JsonVal {
    seal_receipt(build_mayo_core(
        "BLACK",
        Some(code),
        total,
        0,
        0,
        0,
        0,
        0,
        1,
        min_str,
        step_cap,
        Vec::new(),
    ))
}

pub fn prove_severity_json(spec_val: &JsonVal) -> Result<JsonVal, String> {
    let ms = parse_mayo_spec(spec_val)?;
    let mut mutants = Vec::new();
    enumerate_stmt_mutants(
        &ms.program,
        "program",
        ms.domain,
        ms.include_obo,
        ms.mutant_budget + 1,
        &mut mutants,
    );
    if mutants.len() > ms.mutant_budget {
        return Ok(early_black_mayo(
            "MUTANT_BUDGET_EXCEEDED",
            mutants.len(),
            &ms.min_ratio_str,
            ms.step_cap,
        ));
    }

    let Some(orig_test_outs) = eval_suite_baseline(&ms) else {
        return Ok(early_black_mayo(
            "ORIGINAL_STEP_CAP_EXCEEDED",
            mutants.len(),
            &ms.min_ratio_str,
            ms.step_cap,
        ));
    };
    let Some((valid_envs, orig_env_outs)) = eval_domain_baseline(&ms) else {
        return Ok(early_black_mayo(
            "ORIGINAL_STEP_CAP_EXCEEDED",
            mutants.len(),
            &ms.min_ratio_str,
            ms.step_cap,
        ));
    };

    Ok(score_mayo_mutants(
        &ms,
        &mutants,
        &orig_test_outs,
        &valid_envs,
        &orig_env_outs,
    ))
}

fn eval_suite_baseline(ms: &ParsedMayoSpec) -> Option<Vec<ExecOutcome>> {
    let mut outs = Vec::with_capacity(ms.test_suite.len());
    for t in &ms.test_suite {
        let out = exec_program(&ms.program, t, &ms.output_vars, ms.domain, ms.step_cap);
        if out == ExecOutcome::Timeout {
            return None;
        }
        outs.push(out);
    }
    Some(outs)
}

fn eval_domain_baseline(ms: &ParsedMayoSpec) -> Option<(Vec<Env>, Vec<ExecOutcome>)> {
    let mut constants = BTreeSet::new();
    collect_expr_constants(&ms.pre, &mut constants);
    collect_stmt_constants(&ms.program, &mut constants);
    let raw_envs = build_boundary_envs(&ms.variables, &constants, ms.domain);
    let mut valid_envs = Vec::new();
    let mut orig_outs = Vec::new();
    for env in raw_envs {
        if eval_bool(&ms.pre, &env, ms.domain) == Ok(true) {
            let out = exec_program(&ms.program, &env, &ms.output_vars, ms.domain, ms.step_cap);
            if out == ExecOutcome::Timeout {
                return None;
            }
            valid_envs.push(env);
            orig_outs.push(out);
        }
    }
    Some((valid_envs, orig_outs))
}

fn score_mayo_mutants(
    ms: &ParsedMayoSpec,
    mutants: &[MutantCandidate],
    orig_test_outs: &[ExecOutcome],
    valid_envs: &[Env],
    orig_env_outs: &[ExecOutcome],
) -> JsonVal {
    let mut killed = 0usize;
    let mut timeout_kills = 0usize;
    let mut equiv_pruned = 0usize;
    let mut unkilled = Vec::new();

    for (idx, m) in mutants.iter().enumerate() {
        let (was_killed, timed_out) = check_mutant_against_suite(m, ms, orig_test_outs);
        if was_killed {
            killed += 1;
            timeout_kills += usize::from(timed_out);
        } else if let Some(w) = find_mutant_witness(m, ms, valid_envs, orig_env_outs) {
            unkilled.push(mk_unkilled_json(&format!("M{:04}", idx + 1), m, &w));
        } else {
            equiv_pruned += 1;
        }
    }

    let non_equiv = mutants.len().saturating_sub(equiv_pruned);
    let (sev_num, sev_den) = compute_reduced_ratio(killed, non_equiv);
    let passes = sev_num * ms.min_den_red >= ms.min_num_red * sev_den;
    seal_receipt(build_mayo_core(
        if passes { "WHITE" } else { "BLACK" },
        if passes { None } else { Some("INSUFFICIENT_SEVERITY") },
        mutants.len(),
        equiv_pruned,
        non_equiv,
        killed,
        timeout_kills,
        sev_num,
        sev_den,
        &ms.min_ratio_str,
        ms.step_cap,
        unkilled,
    ))
}

fn check_mutant_against_suite(
    m: &MutantCandidate,
    ms: &ParsedMayoSpec,
    orig_test_outs: &[ExecOutcome],
) -> (bool, bool) {
    for (ti, t) in ms.test_suite.iter().enumerate() {
        let mout = exec_program(&m.program, t, &ms.output_vars, ms.domain, ms.step_cap);
        if mout != orig_test_outs[ti] {
            return (true, mout == ExecOutcome::Timeout);
        }
    }
    (false, false)
}

fn find_mutant_witness(
    m: &MutantCandidate,
    ms: &ParsedMayoSpec,
    valid_envs: &[Env],
    orig_env_outs: &[ExecOutcome],
) -> Option<Env> {
    for (ei, env) in valid_envs.iter().enumerate() {
        let mout = exec_program(&m.program, env, &ms.output_vars, ms.domain, ms.step_cap);
        if mout != orig_env_outs[ei] {
            return Some(env.clone());
        }
    }
    None
}

fn mk_unkilled_json(mid: &str, m: &MutantCandidate, w: &Env) -> JsonVal {
    let mut u = BTreeMap::new();
    u.insert("diff".to_string(), JsonVal::Str(m.diff.clone()));
    u.insert("id".to_string(), JsonVal::Str(mid.to_string()));
    u.insert("path".to_string(), JsonVal::Str(m.path.clone()));
    u.insert("x_witness".to_string(), env_to_json(w));
    JsonVal::Obj(u)
}

fn compute_reduced_ratio(killed: usize, non_equiv: usize) -> (u64, u64) {
    if non_equiv == 0 {
        (1, 1)
    } else {
        let g = gcd_u64(killed as u64, non_equiv as u64);
        ((killed as u64) / g, (non_equiv as u64) / g)
    }
}

pub fn synth_witness_json(spec_val: &JsonVal) -> Result<JsonVal, String> {
    let sev = prove_severity_json(spec_val)?;
    let obj = sev.as_obj().ok_or("invalid severity result")?;
    let unkilled = obj
        .get("unkilled_mutants")
        .and_then(JsonVal::as_arr)
        .map(<[JsonVal]>::to_vec)
        .unwrap_or_default();
    let mut seen = BTreeSet::new();
    let mut witnesses = Vec::new();
    for item in &unkilled {
        if let Some(w) = item.as_obj().and_then(|m| m.get("x_witness")) {
            let key = w.to_canonical_json();
            if seen.insert(key) {
                witnesses.push(w.clone());
            }
        }
    }
    let mut core = BTreeMap::new();
    core.insert(
        "failure_code".to_string(),
        obj.get("failure_code").cloned().unwrap_or(JsonVal::Null),
    );
    core.insert(
        "severity_ratio".to_string(),
        obj.get("severity_ratio")
            .cloned()
            .unwrap_or_else(|| JsonVal::Str("0/1".to_string())),
    );
    core.insert(
        "unkilled_count".to_string(),
        JsonVal::Num(BigInt::from_u64(unkilled.len() as u64)),
    );
    core.insert("unkilled_mutants".to_string(), JsonVal::Arr(unkilled));
    core.insert(
        "witness_count".to_string(),
        JsonVal::Num(BigInt::from_u64(witnesses.len() as u64)),
    );
    core.insert("witnesses".to_string(), JsonVal::Arr(witnesses));
    Ok(seal_receipt(core))
}

#[allow(clippy::too_many_arguments)]
fn build_mayo_core(
    verdict: &str,
    failure_code: Option<&str>,
    total_mutants: usize,
    equivalent_pruned: usize,
    non_equivalent_mutants: usize,
    killed_mutants: usize,
    timeout_kills: usize,
    sev_num: u64,
    sev_den: u64,
    min_severity: &str,
    step_cap: usize,
    unkilled_mutants: Vec<JsonVal>,
) -> BTreeMap<String, JsonVal> {
    let mut m = BTreeMap::new();
    m.insert(
        "equivalent_pruned".to_string(),
        JsonVal::Num(BigInt::from_u64(equivalent_pruned as u64)),
    );
    m.insert(
        "failure_code".to_string(),
        failure_code
            .map(|s| JsonVal::Str(s.to_string()))
            .unwrap_or(JsonVal::Null),
    );
    m.insert(
        "killed_mutants".to_string(),
        JsonVal::Num(BigInt::from_u64(killed_mutants as u64)),
    );
    m.insert(
        "min_severity".to_string(),
        JsonVal::Str(min_severity.to_string()),
    );
    m.insert(
        "non_equivalent_mutants".to_string(),
        JsonVal::Num(BigInt::from_u64(non_equivalent_mutants as u64)),
    );
    m.insert(
        "severity_denominator".to_string(),
        JsonVal::Num(BigInt::from_u64(sev_den)),
    );
    m.insert(
        "severity_numerator".to_string(),
        JsonVal::Num(BigInt::from_u64(sev_num)),
    );
    m.insert(
        "severity_ratio".to_string(),
        JsonVal::Str(format!("{sev_num}/{sev_den}")),
    );
    m.insert(
        "step_cap".to_string(),
        JsonVal::Num(BigInt::from_u64(step_cap as u64)),
    );
    m.insert(
        "timeout_kills".to_string(),
        JsonVal::Num(BigInt::from_u64(timeout_kills as u64)),
    );
    m.insert(
        "total_mutants".to_string(),
        JsonVal::Num(BigInt::from_u64(total_mutants as u64)),
    );
    m.insert(
        "unkilled_mutants".to_string(),
        JsonVal::Arr(unkilled_mutants),
    );
    m.insert("verdict".to_string(), JsonVal::Str(verdict.to_string()));
    m
}

fn parse_output_vars(spec: &BTreeMap<String, JsonVal>) -> Result<Vec<String>, String> {
    let arr = spec
        .get("output_vars")
        .and_then(JsonVal::as_arr)
        .ok_or("spec missing output_vars")?;
    let mut vars = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or("output_vars entry must be string")?;
        vars.push(s.to_string());
    }
    vars.sort();
    vars.dedup();
    Ok(vars)
}

fn parse_test_suite(spec: &BTreeMap<String, JsonVal>) -> Result<Vec<Env>, String> {
    let arr = spec
        .get("test_suite")
        .and_then(JsonVal::as_arr)
        .ok_or("spec missing test_suite")?;
    let mut suite = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_obj().ok_or("test vector must be object")?;
        let mut env = BTreeMap::new();
        for (k, v) in obj {
            let n = v.as_bigint().ok_or("test input value must be integer")?;
            env.insert(k.clone(), n);
        }
        suite.push(env);
    }
    Ok(suite)
}

fn parse_bounded_usize(
    spec: &BTreeMap<String, JsonVal>,
    key: &str,
    default_val: usize,
    max_val: usize,
) -> Result<usize, String> {
    let Some(v) = spec.get(key) else {
        return Ok(default_val);
    };
    let n = v
        .as_bigint()
        .and_then(|b| b.to_usize_clamped())
        .ok_or_else(|| format!("invalid {key}"))?;
    if n == 0 || n > max_val {
        return Err(format!("{key} out of bounds (1..={max_val})"));
    }
    Ok(n)
}

fn exec_program(
    stmt: &Stmt,
    init_env: &Env,
    output_vars: &[String],
    domain: Domain,
    step_cap: usize,
) -> ExecOutcome {
    let mut env = init_env.clone();
    let mut steps = 0usize;
    match exec_stmt(stmt, &mut env, domain, step_cap, &mut steps) {
        Ok(()) => {
            let mut projected = BTreeMap::new();
            for name in output_vars {
                let v = env.get(name).cloned().unwrap_or_else(BigInt::zero);
                projected.insert(name.clone(), v);
            }
            ExecOutcome::Terminated(projected)
        }
        Err("STEP_CAP_EXCEEDED") => ExecOutcome::Timeout,
        Err(code) => ExecOutcome::RuntimeError(code),
    }
}

fn bump_step(steps: &mut usize, step_cap: usize) -> Result<(), &'static str> {
    *steps += 1;
    if *steps > step_cap {
        Err("STEP_CAP_EXCEEDED")
    } else {
        Ok(())
    }
}

fn exec_stmt(
    stmt: &Stmt,
    env: &mut Env,
    domain: Domain,
    step_cap: usize,
    steps: &mut usize,
) -> Result<(), &'static str> {
    bump_step(steps, step_cap)?;
    match stmt {
        Stmt::Skip => Ok(()),
        Stmt::Assign { target, expr } => {
            let v = eval_int(expr, env, domain)?;
            env.insert(target.clone(), v);
            Ok(())
        }
        Stmt::Assert { cond } => exec_assert(cond, env, domain),
        Stmt::Seq(stmts) => exec_seq(stmts, env, domain, step_cap, steps),
        Stmt::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let branch = if eval_bool(cond, env, domain)? {
                then_branch
            } else {
                else_branch
            };
            exec_stmt(branch, env, domain, step_cap, steps)
        }
        Stmt::While { cond, body, .. } => exec_while(cond, body, env, domain, step_cap, steps),
    }
}

fn exec_assert(cond: &Expr, env: &Env, domain: Domain) -> Result<(), &'static str> {
    if !eval_bool(cond, env, domain)? {
        Err("ASSERTION_VIOLATION")
    } else {
        Ok(())
    }
}

fn exec_seq(
    stmts: &[Stmt],
    env: &mut Env,
    domain: Domain,
    step_cap: usize,
    steps: &mut usize,
) -> Result<(), &'static str> {
    for s in stmts {
        exec_stmt(s, env, domain, step_cap, steps)?;
    }
    Ok(())
}

fn exec_while(
    cond: &Expr,
    body: &Stmt,
    env: &mut Env,
    domain: Domain,
    step_cap: usize,
    steps: &mut usize,
) -> Result<(), &'static str> {
    while eval_bool(cond, env, domain)? {
        bump_step(steps, step_cap)?;
        exec_stmt(body, env, domain, step_cap, steps)?;
    }
    Ok(())
}

fn mutated_ops(op: &str) -> &'static [&'static str] {
    match op {
        "<" => &["<=", "=="],
        "<=" => &["<", ">"],
        ">" => &[">=", "=="],
        ">=" => &[">", "<"],
        "==" => &["!="],
        "!=" => &["=="],
        "+" => &["-"],
        "-" => &["+"],
        _ => &[],
    }
}

fn enumerate_expr_mutants(
    expr: &Expr,
    path: &str,
    domain: Domain,
    include_obo: bool,
    limit: usize,
) -> Vec<(String, String, Expr)> {
    let mut out = Vec::new();
    collect_expr_muts(expr, path, domain, include_obo, limit, &mut out);
    out
}

fn collect_expr_muts(
    expr: &Expr,
    path: &str,
    domain: Domain,
    include_obo: bool,
    limit: usize,
    out: &mut Vec<(String, String, Expr)>,
) {
    if out.len() >= limit {
        return;
    }
    match expr {
        Expr::Const(n) if include_obo => collect_const_muts(n, path, domain, limit, out),
        Expr::Unary { op, arg } => collect_unary_muts(op, arg, path, domain, include_obo, limit, out),
        Expr::Bin { op, left, right } => {
            collect_bin_muts(expr, op, left, right, path, domain, include_obo, limit, out);
        }
        _ => {}
    }
}

fn collect_const_muts(
    n: &BigInt,
    path: &str,
    domain: Domain,
    limit: usize,
    out: &mut Vec<(String, String, Expr)>,
) {
    let one = BigInt::from_i64(1);
    for cand in [n.sub(&one), n.add(&one)] {
        if domain.check_bounds(&cand) && out.len() < limit {
            out.push((path.to_string(), format!("{path}: {n} -> {cand}"), Expr::Const(cand)));
        }
    }
}

fn collect_unary_muts(
    op: &str,
    arg: &Expr,
    path: &str,
    domain: Domain,
    include_obo: bool,
    limit: usize,
    out: &mut Vec<(String, String, Expr)>,
) {
    for (p, d, ma) in enumerate_expr_mutants(arg, &format!("{path}.arg"), domain, include_obo, limit)
    {
        if out.len() < limit {
            out.push((
                p,
                d,
                Expr::Unary {
                    op: op.to_string(),
                    arg: Box::new(ma),
                },
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_bin_muts(
    expr: &Expr,
    op: &str,
    left: &Expr,
    right: &Expr,
    path: &str,
    domain: Domain,
    include_obo: bool,
    limit: usize,
    out: &mut Vec<(String, String, Expr)>,
) {
    for (p, d, ml) in
        enumerate_expr_mutants(left, &format!("{path}.left"), domain, include_obo, limit)
    {
        if out.len() < limit {
            out.push((
                p,
                d,
                Expr::Bin {
                    op: op.to_string(),
                    left: Box::new(ml),
                    right: Box::new(right.clone()),
                },
            ));
        }
    }
    let orig_str = format_expr(expr);
    for &mop in mutated_ops(op) {
        if out.len() < limit {
            let mexpr = Expr::Bin {
                op: mop.to_string(),
                left: Box::new(left.clone()),
                right: Box::new(right.clone()),
            };
            let diff = format!("{path}: {orig_str} -> {}", format_expr(&mexpr));
            out.push((path.to_string(), diff, mexpr));
        }
    }
    for (p, d, mr) in
        enumerate_expr_mutants(right, &format!("{path}.right"), domain, include_obo, limit)
    {
        if out.len() < limit {
            out.push((
                p,
                d,
                Expr::Bin {
                    op: op.to_string(),
                    left: Box::new(left.clone()),
                    right: Box::new(mr),
                },
            ));
        }
    }
}

fn enumerate_stmt_mutants(
    stmt: &Stmt,
    path: &str,
    domain: Domain,
    include_obo: bool,
    limit: usize,
    out: &mut Vec<MutantCandidate>,
) {
    if out.len() >= limit {
        return;
    }
    match stmt {
        Stmt::Skip => {}
        Stmt::Assign { target, expr } => {
            let rem = limit - out.len();
            for (p, diff, me) in
                enumerate_expr_mutants(expr, &format!("{path}.expr"), domain, include_obo, rem)
            {
                out.push(MutantCandidate {
                    path: p,
                    diff,
                    program: Stmt::Assign {
                        target: target.clone(),
                        expr: me,
                    },
                });
            }
        }
        Stmt::Assert { cond } => {
            let rem = limit - out.len();
            for (p, diff, mc) in
                enumerate_expr_mutants(cond, &format!("{path}.cond"), domain, include_obo, rem)
            {
                out.push(MutantCandidate {
                    path: p,
                    diff,
                    program: Stmt::Assert { cond: mc },
                });
            }
        }
        Stmt::Seq(stmts) => {
            for (i, s) in stmts.iter().enumerate() {
                if out.len() >= limit {
                    break;
                }
                let mut sub = Vec::new();
                enumerate_stmt_mutants(
                    s,
                    &format!("{path}.seq[{i}]"),
                    domain,
                    include_obo,
                    limit - out.len(),
                    &mut sub,
                );
                for mc in sub {
                    let mut cloned = stmts.clone();
                    cloned[i] = mc.program;
                    out.push(MutantCandidate {
                        path: mc.path,
                        diff: mc.diff,
                        program: Stmt::Seq(cloned),
                    });
                }
            }
        }
        Stmt::If {
            cond,
            then_branch,
            else_branch,
        } => enumerate_if_mutants(
            cond,
            then_branch,
            else_branch,
            path,
            domain,
            include_obo,
            limit,
            out,
        ),
        Stmt::While {
            cond,
            invariant,
            variant,
            body,
        } => enumerate_while_mutants(
            cond,
            invariant,
            variant,
            body,
            path,
            domain,
            include_obo,
            limit,
            out,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn enumerate_if_mutants(
    cond: &Expr,
    then_branch: &Stmt,
    else_branch: &Stmt,
    path: &str,
    domain: Domain,
    include_obo: bool,
    limit: usize,
    out: &mut Vec<MutantCandidate>,
) {
    let rem = limit - out.len();
    for (p, diff, mc) in
        enumerate_expr_mutants(cond, &format!("{path}.cond"), domain, include_obo, rem)
    {
        out.push(MutantCandidate {
            path: p,
            diff,
            program: Stmt::If {
                cond: mc,
                then_branch: Box::new(then_branch.clone()),
                else_branch: Box::new(else_branch.clone()),
            },
        });
    }
    if out.len() < limit {
        let mut tsub = Vec::new();
        enumerate_stmt_mutants(
            then_branch,
            &format!("{path}.then"),
            domain,
            include_obo,
            limit - out.len(),
            &mut tsub,
        );
        for mc in tsub {
            out.push(MutantCandidate {
                path: mc.path,
                diff: mc.diff,
                program: Stmt::If {
                    cond: cond.clone(),
                    then_branch: Box::new(mc.program),
                    else_branch: Box::new(else_branch.clone()),
                },
            });
        }
    }
    if out.len() < limit {
        let mut fsub = Vec::new();
        enumerate_stmt_mutants(
            else_branch,
            &format!("{path}.else"),
            domain,
            include_obo,
            limit - out.len(),
            &mut fsub,
        );
        for mc in fsub {
            out.push(MutantCandidate {
                path: mc.path,
                diff: mc.diff,
                program: Stmt::If {
                    cond: cond.clone(),
                    then_branch: Box::new(then_branch.clone()),
                    else_branch: Box::new(mc.program),
                },
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn enumerate_while_mutants(
    cond: &Expr,
    invariant: &Option<Expr>,
    variant: &Option<Expr>,
    body: &Stmt,
    path: &str,
    domain: Domain,
    include_obo: bool,
    limit: usize,
    out: &mut Vec<MutantCandidate>,
) {
    let rem = limit - out.len();
    for (p, diff, mc) in
        enumerate_expr_mutants(cond, &format!("{path}.cond"), domain, include_obo, rem)
    {
        out.push(MutantCandidate {
            path: p,
            diff,
            program: Stmt::While {
                cond: mc,
                invariant: invariant.clone(),
                variant: variant.clone(),
                body: Box::new(body.clone()),
            },
        });
    }
    if out.len() < limit {
        let mut bsub = Vec::new();
        enumerate_stmt_mutants(
            body,
            &format!("{path}.body"),
            domain,
            include_obo,
            limit - out.len(),
            &mut bsub,
        );
        for mc in bsub {
            out.push(MutantCandidate {
                path: mc.path,
                diff: mc.diff,
                program: Stmt::While {
                    cond: cond.clone(),
                    invariant: invariant.clone(),
                    variant: variant.clone(),
                    body: Box::new(mc.program),
                },
            });
        }
    }
}
