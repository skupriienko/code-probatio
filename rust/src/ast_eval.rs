use std::collections::{BTreeMap, BTreeSet};

use crate::bigint::BigInt;
use crate::json_wire::JsonVal;

pub const MAX_AST_DEPTH: usize = 64;
pub const MAX_WP_NODES: usize = 10_000;
pub const MAX_ENV_BUDGET: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Domain {
    Int64,
    Uint64,
    BigIntDom,
}

impl Domain {
    pub fn from_name(name: &str) -> Result<Self, String> {
        match name {
            "int64" => Ok(Self::Int64),
            "uint64" => Ok(Self::Uint64),
            "bigint" => Ok(Self::BigIntDom),
            other => Err(format!("UNSUPPORTED_DOMAIN: {other}")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Int64 => "int64",
            Self::Uint64 => "uint64",
            Self::BigIntDom => "bigint",
        }
    }

    pub fn check_bounds(self, val: &BigInt) -> bool {
        match self {
            Self::Int64 => val >= &BigInt::int64_min() && val <= &BigInt::int64_max(),
            Self::Uint64 => !val.is_negative() && val <= &BigInt::uint64_max(),
            Self::BigIntDom => true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Expr {
    BoolLit(bool),
    Const(BigInt),
    Var(String),
    Unary {
        op: String,
        arg: Box<Expr>,
    },
    Bin {
        op: String,
        left: Box<Expr>,
        right: Box<Expr>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Stmt {
    Skip,
    Assign {
        target: String,
        expr: Expr,
    },
    Assert {
        cond: Expr,
    },
    Seq(Vec<Stmt>),
    If {
        cond: Expr,
        then_branch: Box<Stmt>,
        else_branch: Box<Stmt>,
    },
    While {
        cond: Expr,
        invariant: Option<Expr>,
        variant: Option<Expr>,
        body: Box<Stmt>,
    },
}

pub type Env = BTreeMap<String, BigInt>;

pub fn parse_expr_json(val: &JsonVal, depth: usize) -> Result<Expr, String> {
    if depth > MAX_AST_DEPTH {
        return Err("AST_DEPTH_CAP_EXCEEDED".to_string());
    }
    let obj = val.as_obj().ok_or("expression must be JSON object")?;
    let kind = obj
        .get("kind")
        .and_then(JsonVal::as_str)
        .ok_or("expression missing kind")?;
    if kind == "bool" || kind == "const" || kind == "var" {
        return parse_leaf_expr(kind, obj);
    }
    parse_compound_expr(kind, obj, depth)
}

fn parse_leaf_expr(kind: &str, obj: &BTreeMap<String, JsonVal>) -> Result<Expr, String> {
    if kind == "bool" {
        return obj
            .get("value")
            .and_then(JsonVal::as_bool)
            .map(Expr::BoolLit)
            .ok_or_else(|| "bool expression missing value".to_string());
    }
    if kind == "const" {
        return obj
            .get("value")
            .and_then(JsonVal::as_bigint)
            .map(Expr::Const)
            .ok_or_else(|| "const expression missing integer value".to_string());
    }
    obj.get("name")
        .and_then(JsonVal::as_str)
        .map(|s| Expr::Var(s.to_string()))
        .ok_or_else(|| "var expression missing name".to_string())
}

fn parse_compound_expr(
    kind: &str,
    obj: &BTreeMap<String, JsonVal>,
    depth: usize,
) -> Result<Expr, String> {
    if kind == "unary" {
        return parse_unary_expr(obj, depth);
    }
    if kind == "bin" {
        return parse_bin_expr(obj, depth);
    }
    Err(format!("unknown expr kind: {kind}"))
}

fn parse_unary_expr(obj: &BTreeMap<String, JsonVal>, depth: usize) -> Result<Expr, String> {
    let op = obj
        .get("op")
        .and_then(JsonVal::as_str)
        .ok_or("unary expression missing op")?;
    let arg_v = obj.get("arg").ok_or("unary expression missing arg")?;
    Ok(Expr::Unary {
        op: op.to_string(),
        arg: Box::new(parse_expr_json(arg_v, depth + 1)?),
    })
}

fn parse_bin_expr(obj: &BTreeMap<String, JsonVal>, depth: usize) -> Result<Expr, String> {
    let op = obj
        .get("op")
        .and_then(JsonVal::as_str)
        .ok_or("bin expression missing op")?;
    let lv = obj.get("left").ok_or("bin expression missing left")?;
    let rv = obj.get("right").ok_or("bin expression missing right")?;
    Ok(Expr::Bin {
        op: op.to_string(),
        left: Box::new(parse_expr_json(lv, depth + 1)?),
        right: Box::new(parse_expr_json(rv, depth + 1)?),
    })
}

pub fn parse_stmt_json(val: &JsonVal, depth: usize) -> Result<Stmt, String> {
    if depth > MAX_AST_DEPTH {
        return Err("AST_DEPTH_CAP_EXCEEDED".to_string());
    }
    let obj = val.as_obj().ok_or("statement must be JSON object")?;
    let op = obj
        .get("op")
        .and_then(JsonVal::as_str)
        .ok_or("statement missing op")?;
    match op {
        "skip" => Ok(Stmt::Skip),
        "assign" => parse_assign_json(obj, depth),
        "assert" => parse_assert_json(obj, depth),
        "seq" => parse_seq_json(obj, depth),
        "if" => parse_if_json(obj, depth),
        "while" => parse_while_json(obj, depth),
        other => Err(format!("unknown stmt op: {other}")),
    }
}

fn parse_assign_json(obj: &BTreeMap<String, JsonVal>, depth: usize) -> Result<Stmt, String> {
    let target = obj
        .get("target")
        .and_then(JsonVal::as_str)
        .ok_or("assign missing target")?;
    let ev = obj.get("expr").ok_or("assign missing expr")?;
    Ok(Stmt::Assign {
        target: target.to_string(),
        expr: parse_expr_json(ev, depth + 1)?,
    })
}

fn parse_assert_json(obj: &BTreeMap<String, JsonVal>, depth: usize) -> Result<Stmt, String> {
    let cv = obj.get("cond").ok_or("assert missing cond")?;
    Ok(Stmt::Assert {
        cond: parse_expr_json(cv, depth + 1)?,
    })
}

fn parse_seq_json(obj: &BTreeMap<String, JsonVal>, depth: usize) -> Result<Stmt, String> {
    let arr = obj
        .get("stmts")
        .and_then(JsonVal::as_arr)
        .ok_or("seq missing stmts")?;
    let mut stmts = Vec::with_capacity(arr.len());
    for item in arr {
        stmts.push(parse_stmt_json(item, depth + 1)?);
    }
    Ok(Stmt::Seq(stmts))
}

fn parse_if_json(obj: &BTreeMap<String, JsonVal>, depth: usize) -> Result<Stmt, String> {
    let cv = obj.get("cond").ok_or("if missing cond")?;
    let tv = obj.get("then").ok_or("if missing then")?;
    let else_stmt = match obj.get("else") {
        Some(JsonVal::Null) | None => Stmt::Skip,
        Some(ev) => parse_stmt_json(ev, depth + 1)?,
    };
    Ok(Stmt::If {
        cond: parse_expr_json(cv, depth + 1)?,
        then_branch: Box::new(parse_stmt_json(tv, depth + 1)?),
        else_branch: Box::new(else_stmt),
    })
}

fn parse_while_json(obj: &BTreeMap<String, JsonVal>, depth: usize) -> Result<Stmt, String> {
    let cv = obj.get("cond").ok_or("while missing cond")?;
    let inv = parse_opt_expr(obj.get("invariant"), depth + 1)?;
    let var = parse_opt_expr(obj.get("variant"), depth + 1)?;
    let bv = obj.get("body").ok_or("while missing body")?;
    Ok(Stmt::While {
        cond: parse_expr_json(cv, depth + 1)?,
        invariant: inv,
        variant: var,
        body: Box::new(parse_stmt_json(bv, depth + 1)?),
    })
}

fn parse_opt_expr(val: Option<&JsonVal>, depth: usize) -> Result<Option<Expr>, String> {
    match val {
        Some(JsonVal::Null) | None => Ok(None),
        Some(v) => parse_expr_json(v, depth).map(Some),
    }
}

pub fn format_expr(expr: &Expr) -> String {
    match expr {
        Expr::BoolLit(b) => if *b { "true" } else { "false" }.to_string(),
        Expr::Const(n) => n.to_string(),
        Expr::Var(name) => name.clone(),
        Expr::Unary { op, arg } => {
            if op == "-" {
                format!("(-{})", format_expr(arg))
            } else {
                format!("(not {})", format_expr(arg))
            }
        }
        Expr::Bin { op, left, right } => {
            format!("({} {} {})", format_expr(left), op, format_expr(right))
        }
    }
}

pub fn expr_node_count(expr: &Expr) -> usize {
    match expr {
        Expr::BoolLit(_) | Expr::Const(_) | Expr::Var(_) => 1,
        Expr::Unary { arg, .. } => 1 + expr_node_count(arg),
        Expr::Bin { left, right, .. } => 1 + expr_node_count(left) + expr_node_count(right),
    }
}

pub fn subst_expr(expr: &Expr, target: &str, replacement: &Expr) -> Result<Expr, String> {
    let out = match expr {
        Expr::BoolLit(b) => Expr::BoolLit(*b),
        Expr::Const(n) => Expr::Const(n.clone()),
        Expr::Var(name) => {
            if name == target {
                replacement.clone()
            } else {
                Expr::Var(name.clone())
            }
        }
        Expr::Unary { op, arg } => Expr::Unary {
            op: op.clone(),
            arg: Box::new(subst_expr(arg, target, replacement)?),
        },
        Expr::Bin { op, left, right } => Expr::Bin {
            op: op.clone(),
            left: Box::new(subst_expr(left, target, replacement)?),
            right: Box::new(subst_expr(right, target, replacement)?),
        },
    };
    if expr_node_count(&out) > MAX_WP_NODES {
        return Err("AST_DEPTH_CAP_EXCEEDED".to_string());
    }
    Ok(out)
}

pub fn eval_int(expr: &Expr, env: &Env, domain: Domain) -> Result<BigInt, &'static str> {
    match expr {
        Expr::Const(n) => {
            if domain.check_bounds(n) {
                Ok(n.clone())
            } else {
                Err("ARITHMETIC_OVERFLOW")
            }
        }
        Expr::Var(name) => {
            let val = env.get(name).cloned().unwrap_or_else(BigInt::zero);
            if domain.check_bounds(&val) {
                Ok(val)
            } else {
                Err("ARITHMETIC_OVERFLOW")
            }
        }
        Expr::Unary { op, arg } if op == "-" => {
            let v = eval_int(arg, env, domain)?.neg();
            if domain.check_bounds(&v) {
                Ok(v)
            } else {
                Err("ARITHMETIC_OVERFLOW")
            }
        }
        Expr::Bin { op, left, right } => eval_bin_int(op, left, right, env, domain),
        _ => Err("TYPE_MISMATCH_INT"),
    }
}

fn eval_bin_int(
    op: &str,
    left: &Expr,
    right: &Expr,
    env: &Env,
    domain: Domain,
) -> Result<BigInt, &'static str> {
    let lv = eval_int(left, env, domain)?;
    let rv = eval_int(right, env, domain)?;
    let res = match op {
        "+" => lv.add(&rv),
        "-" => lv.sub(&rv),
        "*" => lv.mul(&rv),
        "//" => lv.div_mod_floor(&rv).ok_or("DIVISION_BY_ZERO")?.0,
        "%" => lv.div_mod_floor(&rv).ok_or("DIVISION_BY_ZERO")?.1,
        _ => return Err("TYPE_MISMATCH_INT"),
    };
    if domain.check_bounds(&res) {
        Ok(res)
    } else {
        Err("ARITHMETIC_OVERFLOW")
    }
}

pub fn eval_bool(expr: &Expr, env: &Env, domain: Domain) -> Result<bool, &'static str> {
    match expr {
        Expr::BoolLit(b) => Ok(*b),
        Expr::Unary { op, arg } if op == "not" => Ok(!eval_bool(arg, env, domain)?),
        Expr::Bin { op, left, right } => eval_bin_bool(op, left, right, env, domain),
        _ => Err("TYPE_MISMATCH_BOOL"),
    }
}

fn eval_bin_bool(
    op: &str,
    left: &Expr,
    right: &Expr,
    env: &Env,
    domain: Domain,
) -> Result<bool, &'static str> {
    if op == "and" || op == "or" || op == "implies" {
        return eval_logic_bin(op, left, right, env, domain);
    }
    if matches!(op, "==" | "!=" | "<" | "<=" | ">" | ">=") {
        let lv = eval_int(left, env, domain)?;
        let rv = eval_int(right, env, domain)?;
        return Ok(cmp_bigints(op, &lv, &rv));
    }
    Err("TYPE_MISMATCH_BOOL")
}

fn eval_logic_bin(
    op: &str,
    left: &Expr,
    right: &Expr,
    env: &Env,
    domain: Domain,
) -> Result<bool, &'static str> {
    let lb = eval_bool(left, env, domain)?;
    if op == "and" {
        return if !lb { Ok(false) } else { eval_bool(right, env, domain) };
    }
    if op == "or" {
        return if lb { Ok(true) } else { eval_bool(right, env, domain) };
    }
    if !lb { Ok(true) } else { eval_bool(right, env, domain) }
}

fn cmp_bigints(op: &str, lv: &BigInt, rv: &BigInt) -> bool {
    match op {
        "==" => lv == rv,
        "!=" => lv != rv,
        "<" => lv < rv,
        "<=" => lv <= rv,
        ">" => lv > rv,
        _ => lv >= rv,
    }
}

pub fn collect_expr_constants(expr: &Expr, out: &mut BTreeSet<BigInt>) {
    match expr {
        Expr::Const(n) => {
            out.insert(n.clone());
        }
        Expr::Unary { arg, .. } => collect_expr_constants(arg, out),
        Expr::Bin { left, right, .. } => {
            collect_expr_constants(left, out);
            collect_expr_constants(right, out);
        }
        Expr::BoolLit(_) | Expr::Var(_) => {}
    }
}

pub fn collect_stmt_constants(stmt: &Stmt, out: &mut BTreeSet<BigInt>) {
    match stmt {
        Stmt::Skip => {}
        Stmt::Assign { expr, .. } => collect_expr_constants(expr, out),
        Stmt::Assert { cond } => collect_expr_constants(cond, out),
        Stmt::Seq(stmts) => {
            for s in stmts {
                collect_stmt_constants(s, out);
            }
        }
        Stmt::If {
            cond,
            then_branch,
            else_branch,
        } => {
            collect_expr_constants(cond, out);
            collect_stmt_constants(then_branch, out);
            collect_stmt_constants(else_branch, out);
        }
        Stmt::While {
            cond,
            invariant,
            variant,
            body,
        } => {
            collect_expr_constants(cond, out);
            if let Some(inv) = invariant {
                collect_expr_constants(inv, out);
            }
            if let Some(var) = variant {
                collect_expr_constants(var, out);
            }
            collect_stmt_constants(body, out);
        }
    }
}

pub fn parse_variables_map(
    val: &JsonVal,
    domain: Domain,
) -> Result<BTreeMap<String, (BigInt, BigInt)>, &'static str> {
    let obj = val.as_obj().ok_or("INVALID_VARIABLE_DOMAIN")?;
    let mut out = BTreeMap::new();
    for (name, bounds_val) in obj {
        let bobj = bounds_val.as_obj().ok_or("INVALID_VARIABLE_DOMAIN")?;
        let lo = bobj
            .get("min")
            .and_then(JsonVal::as_bigint)
            .ok_or("INVALID_VARIABLE_DOMAIN")?;
        let hi = bobj
            .get("max")
            .and_then(JsonVal::as_bigint)
            .ok_or("INVALID_VARIABLE_DOMAIN")?;
        if lo > hi || !domain.check_bounds(&lo) || !domain.check_bounds(&hi) {
            return Err("INVALID_VARIABLE_DOMAIN");
        }
        out.insert(name.clone(), (lo, hi));
    }
    Ok(out)
}

fn candidate_points_for_interval(
    lo: &BigInt,
    hi: &BigInt,
    constants: &BTreeSet<BigInt>,
    domain: Domain,
) -> Vec<BigInt> {
    let span = hi.sub(lo);
    if let Some(span_u) = span.to_usize_clamped() {
        if span_u <= 32 {
            let mut pts = Vec::with_capacity(span_u + 1);
            let mut cur = lo.clone();
            let one = BigInt::from_i64(1);
            while &cur <= hi {
                pts.push(cur.clone());
                cur = cur.add(&one);
            }
            return pts;
        }
    }
    let mut set = BTreeSet::new();
    let one = BigInt::from_i64(1);
    let two = BigInt::from_i64(2);
    let mid = lo
        .add(hi)
        .div_mod_floor(&two)
        .map_or_else(BigInt::zero, |(q, _)| q);
    let mut anchors = vec![
        lo.clone(),
        lo.add(&one),
        lo.add(&two),
        hi.sub(&two),
        hi.sub(&one),
        hi.clone(),
        mid.sub(&one),
        mid.clone(),
        mid.add(&one),
        BigInt::from_i64(-2),
        BigInt::from_i64(-1),
        BigInt::zero(),
        one.clone(),
        two,
    ];
    add_domain_anchors(&mut anchors, constants, domain);
    for p in anchors {
        if &p >= lo && &p <= hi {
            set.insert(p);
        }
    }
    let all: Vec<BigInt> = set.into_iter().collect();
    trim_symmetric(&all, 48)
}

fn add_domain_anchors(
    anchors: &mut Vec<BigInt>,
    constants: &BTreeSet<BigInt>,
    domain: Domain,
) {
    let one = BigInt::from_i64(1);
    if domain == Domain::Int64 {
        let imin = BigInt::int64_min();
        let imax = BigInt::int64_max();
        anchors.extend([imin.clone(), imin.add(&one), imax.sub(&one), imax.clone()]);
        for c in constants {
            add_const_neighbors(anchors, c);
            if !c.is_zero() {
                let ca = c.abs();
                let qmax = imax.div_mod_floor(&ca).map_or_else(BigInt::zero, |(q, _)| q);
                let qmin = imin.div_mod_floor(&ca).map_or_else(BigInt::zero, |(q, _)| q);
                anchors.extend([
                    imax.sub(c),
                    imax.sub(c).add(&one),
                    imin.sub(c),
                    imin.sub(c).sub(&one),
                    qmax.clone(),
                    qmax.add(&one),
                    qmin.clone(),
                    qmin.sub(&one),
                ]);
            }
        }
    } else if domain == Domain::Uint64 {
        let umax = BigInt::uint64_max();
        anchors.extend([BigInt::zero(), one.clone(), umax.sub(&one), umax.clone()]);
        for c in constants {
            add_const_neighbors(anchors, c);
            if !c.is_zero() && !c.is_negative() {
                let qmax = umax.div_mod_floor(c).map_or_else(BigInt::zero, |(q, _)| q);
                anchors.extend([
                    umax.sub(c),
                    umax.sub(c).add(&one),
                    qmax.clone(),
                    qmax.add(&one),
                ]);
            }
        }
    } else {
        for c in constants {
            add_const_neighbors(anchors, c);
        }
    }
}

fn add_const_neighbors(anchors: &mut Vec<BigInt>, c: &BigInt) {
    let one = BigInt::from_i64(1);
    let nc = c.neg();
    anchors.extend([
        c.sub(&one),
        c.clone(),
        c.add(&one),
        nc.sub(&one),
        nc.clone(),
        nc.add(&one),
    ]);
}

pub fn trim_symmetric(items: &[BigInt], cap: usize) -> Vec<BigInt> {
    if items.len() <= cap {
        return items.to_vec();
    }
    let half = cap / 2;
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&items[..half]);
    out.extend_from_slice(&items[items.len() - (cap - half)..]);
    out
}

pub fn build_boundary_envs(
    variables: &BTreeMap<String, (BigInt, BigInt)>,
    constants: &BTreeSet<BigInt>,
    domain: Domain,
) -> Vec<Env> {
    if variables.is_empty() {
        return vec![BTreeMap::new()];
    }
    let names: Vec<String> = variables.keys().cloned().collect();
    let mut per_var: Vec<Vec<BigInt>> = names
        .iter()
        .map(|k| {
            let (lo, hi) = &variables[k];
            candidate_points_for_interval(lo, hi, constants, domain)
        })
        .collect();
    let mut cap = 48usize;
    while total_product(&per_var) > MAX_ENV_BUDGET && cap > 4 {
        cap = (cap / 2).max(4);
        per_var = per_var
            .iter()
            .map(|pts| trim_symmetric(pts, cap))
            .collect();
    }
    let mut envs = Vec::new();
    let mut current = BTreeMap::new();
    cartesian_fill(&names, &per_var, 0, &mut current, &mut envs);
    envs
}

fn total_product(lists: &[Vec<BigInt>]) -> usize {
    let mut acc = 1usize;
    for l in lists {
        acc = acc.saturating_mul(l.len().max(1));
    }
    acc
}

fn cartesian_fill(
    names: &[String],
    lists: &[Vec<BigInt>],
    idx: usize,
    current: &mut Env,
    out: &mut Vec<Env>,
) {
    if out.len() >= MAX_ENV_BUDGET {
        return;
    }
    if idx == names.len() {
        out.push(current.clone());
        return;
    }
    for val in &lists[idx] {
        current.insert(names[idx].clone(), val.clone());
        cartesian_fill(names, lists, idx + 1, current, out);
        if out.len() >= MAX_ENV_BUDGET {
            break;
        }
    }
}

pub fn env_to_json(env: &Env) -> JsonVal {
    let mut map = BTreeMap::new();
    for (k, v) in env {
        map.insert(k.clone(), JsonVal::Num(v.clone()));
    }
    JsonVal::Obj(map)
}
