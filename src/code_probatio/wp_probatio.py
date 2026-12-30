"""GREEN Anchor: Weakest-Precondition (wp) and Curry-Howard Proof-Certificate Verifier."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from code_probatio.ast_core import (
    EvalFailureError,
    build_boundary_envs,
    check_domain_bounds,
    check_domain_name,
    collect_expr_constants,
    collect_referenced_vars_expr,
    collect_referenced_vars_stmt,
    collect_stmt_constants,
    eval_bool,
    eval_int,
    format_expr,
    normalize_expr,
    normalize_stmt,
    normalize_variables,
    subst_expr,
)
from code_probatio.contracts import (
    MAX_AST_DEPTH,
    canonical_json,
    guard_json_depth,
    is_strict_int,
    seal_receipt,
    sha256_text,
)
from code_probatio.rust_bridge import call_rust_worker

ALLOWED_PROOF_RULES = frozenset({
    "refl",
    "interval_boundary_discharge",
    "arith_discharge",
    "conj_intro",
    "imp_intro",
    "hoare_wp_interval_discharge",
    "hoare_while_total",
})

UNSOUND_PROOF_HOLES = frozenset({"sorry", "admit", "axiom", "trust_me", "hole"})


@dataclass
class _LoopTask:
    index: int
    cond: dict[str, Any]
    inv: dict[str, Any]
    var: dict[str, Any]
    body: dict[str, Any]
    after_stmts: list[dict[str, Any]]
    after_post: dict[str, Any]


@dataclass
class _LoopRecord:
    index: int
    f_preserve: str
    f_nonneg: str
    f_dec: str
    f_exit: str
    task: _LoopTask


def normalize_wp_spec(raw_spec: dict[str, Any]) -> dict[str, Any]:
    """Normalize a user Hoare/WP specification into canonical JSON AST form."""
    if not isinstance(raw_spec, dict):
        raise ValueError("WP_SPEC_MUST_BE_OBJECT")
    guard_json_depth(raw_spec, max_depth=MAX_AST_DEPTH)
    domain = check_domain_name(str(raw_spec.get("domain", "int64")))
    pre = normalize_expr(raw_spec.get("pre", True))
    program = normalize_stmt(raw_spec.get("program", {"op": "skip"}))
    post = normalize_expr(raw_spec.get("post", True))

    refs: set[str] = set()
    assigned: set[str] = set()
    loop_vars: set[str] = set()
    collect_referenced_vars_expr(pre, refs)
    collect_referenced_vars_stmt(program, refs, assigned)
    _collect_loop_vars(program, loop_vars)
    raw_vars = raw_spec.get("variables")
    if isinstance(raw_vars, dict) and raw_vars:
        needed = set(raw_vars.keys()) | loop_vars
    else:
        collect_referenced_vars_expr(post, refs)
        needed = (refs - assigned) | loop_vars or (refs | assigned)
    variables = normalize_variables(raw_vars, domain, needed)
    return {
        "domain": domain,
        "post": post,
        "pre": pre,
        "program": program,
        "variables": variables,
    }


def _collect_loop_vars(stmt: dict[str, Any], out: set[str]) -> None:
    op = stmt["op"]
    if op == "seq":
        for sub in stmt["stmts"]:
            _collect_loop_vars(sub, out)
    elif op == "if":
        _collect_loop_vars(stmt["then"], out)
        _collect_loop_vars(stmt["else"], out)
    elif op == "while":
        assigned: set[str] = set()
        collect_referenced_vars_expr(stmt["cond"], out)
        if stmt["invariant"] is not None:
            collect_referenced_vars_expr(stmt["invariant"], out)
        if stmt["variant"] is not None:
            collect_referenced_vars_expr(stmt["variant"], out)
        collect_referenced_vars_stmt(stmt["body"], out, assigned)
        out.update(assigned)


def prove_wp(spec: dict[str, Any], *, use_rust: bool = True) -> dict[str, Any]:
    """Verify Pre => wp(Program, Post) and synthesize Curry-Howard certificate or witness x*."""
    norm_spec = normalize_wp_spec(spec)
    if use_rust:
        rust_res = call_rust_worker({"cmd": "prove_wp", "spec": norm_spec})
        if rust_res is not None:
            return rust_res
    return _prove_wp_python(norm_spec)


def _prove_wp_python(norm_spec: dict[str, Any]) -> dict[str, Any]:
    domain = str(norm_spec["domain"])
    pre, program, post = norm_spec["pre"], norm_spec["program"], norm_spec["post"]
    variables = norm_spec["variables"]

    precheck_err = _precheck_wp_spec(variables, domain, program)
    if precheck_err is not None:
        return seal_receipt(_make_structural_black_wp(domain, precheck_err[0], precheck_err[1]))

    records: list[_LoopRecord] = []
    wp_main = _build_wp_chain([program], post, records, [1], collect=True)
    records.sort(key=lambda r: r.index)

    main_formula = format_expr({"kind": "bin", "left": pre, "op": "implies", "right": wp_main})
    obligations = _build_obligations_list(main_formula, records)
    wp_sha256 = sha256_text(canonical_json(obligations))
    envs = _collect_wp_envs(pre, program, post, variables, domain)

    failed_count, first_failure = _evaluate_all_obligations(
        pre, program, post, records, envs, domain
    )
    return _finalize_wp_verdict(
        domain=domain,
        norm_spec=norm_spec,
        records=records,
        obligations=obligations,
        main_formula=main_formula,
        wp_sha256=wp_sha256,
        checked_states=len(envs),
        failed_count=failed_count,
        first_failure=first_failure,
    )


def _precheck_wp_spec(
    variables: dict[str, dict[str, int]],
    domain: str,
    program: dict[str, Any],
) -> tuple[str, str] | None:
    if not _validate_variable_intervals(variables, domain):
        return ("INVALID_VARIABLE_DOMAIN", "DOMAIN_CHECK")
    loop_err = _check_loop_annotations(program)
    if loop_err is not None:
        return (loop_err, "LOOP_STRUCTURE")
    return None


def _make_structural_black_wp(domain: str, code: str, obl: str) -> dict[str, Any]:
    return _build_wp_core(
        domain=domain,
        verdict="BLACK",
        failure_code=code,
        failed_obligation=obl,
        counterexample=None,
        checked_states=0,
        obligations_total=1,
        obligations_failed=1,
        wp_formula="false",
        wp_sha256=sha256_text("[]"),
        certificate=None,
    )


def _collect_wp_envs(
    pre: dict[str, Any],
    program: dict[str, Any],
    post: dict[str, Any],
    variables: dict[str, dict[str, int]],
    domain: str,
) -> list[dict[str, int]]:
    constants: set[int] = set()
    collect_expr_constants(pre, constants)
    collect_stmt_constants(program, constants)
    collect_expr_constants(post, constants)
    return build_boundary_envs(variables, constants, domain)


def _finalize_wp_verdict(
    *,
    domain: str,
    norm_spec: dict[str, Any],
    records: list[_LoopRecord],
    obligations: list[dict[str, str]],
    main_formula: str,
    wp_sha256: str,
    checked_states: int,
    failed_count: int,
    first_failure: tuple[str, str, dict[str, int]] | None,
) -> dict[str, Any]:
    total_obls = len(obligations)
    if failed_count == 0:
        cert = _build_certificate(domain, bool(records), obligations, norm_spec, wp_sha256)
        return seal_receipt(
            _build_wp_core(
                domain=domain,
                verdict="WHITE",
                failure_code=None,
                failed_obligation=None,
                counterexample=None,
                checked_states=checked_states,
                obligations_total=total_obls,
                obligations_failed=0,
                wp_formula=main_formula,
                wp_sha256=wp_sha256,
                certificate=cert,
            )
        )
    assert first_failure is not None
    obl_id, code, cex = first_failure
    return seal_receipt(
        _build_wp_core(
            domain=domain,
            verdict="BLACK",
            failure_code=code,
            failed_obligation=obl_id,
            counterexample=cex,
            checked_states=checked_states,
            obligations_total=total_obls,
            obligations_failed=failed_count,
            wp_formula=main_formula,
            wp_sha256=wp_sha256,
            certificate=None,
        )
    )


def _validate_variable_intervals(
    variables: dict[str, dict[str, int]],
    domain: str,
) -> bool:
    for bounds in variables.values():
        lo, hi = bounds["min"], bounds["max"]
        if lo > hi or not check_domain_bounds(domain, lo) or not check_domain_bounds(domain, hi):
            return False
    return True


def _check_loop_annotations(stmt: dict[str, Any]) -> str | None:
    op = stmt["op"]
    if op == "seq":
        for sub in stmt["stmts"]:
            err = _check_loop_annotations(sub)
            if err is not None:
                return err
        return None
    if op == "if":
        return _check_loop_annotations(stmt["then"]) or _check_loop_annotations(stmt["else"])
    if op == "while":
        if stmt["invariant"] is None:
            return "MISSING_LOOP_INVARIANT"
        if stmt["variant"] is None:
            return "MISSING_LOOP_VARIANT"
        return _check_loop_annotations(stmt["body"])
    return None


def _mk_bin(op: str, left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "bin", "left": left, "op": op, "right": right}


def _mk_not(arg: dict[str, Any]) -> dict[str, Any]:
    return {"arg": arg, "kind": "unary", "op": "not"}


def _build_wp_chain(
    stmts: list[dict[str, Any]],
    post_expr: dict[str, Any],
    records: list[_LoopRecord],
    next_id: list[int],
    *,
    collect: bool,
) -> dict[str, Any]:
    if not stmts:
        return post_expr
    first, rest = stmts[0], stmts[1:]
    op = first["op"]
    if op == "skip":
        return _build_wp_chain(rest, post_expr, records, next_id, collect=collect)
    if op == "assign":
        q = _build_wp_chain(rest, post_expr, records, next_id, collect=collect)
        return subst_expr(q, str(first["target"]), first["expr"])
    if op == "assert":
        q = _build_wp_chain(rest, post_expr, records, next_id, collect=collect)
        return _mk_bin("and", first["cond"], q)
    if op == "seq":
        return _build_wp_chain(first["stmts"] + rest, post_expr, records, next_id, collect=collect)
    if op == "if":
        return _build_wp_if(first, rest, post_expr, records, next_id, collect=collect)
    return _build_wp_while(first, rest, post_expr, records, next_id, collect=collect)


def _build_wp_if(
    first: dict[str, Any],
    rest: list[dict[str, Any]],
    post_expr: dict[str, Any],
    records: list[_LoopRecord],
    next_id: list[int],
    *,
    collect: bool,
) -> dict[str, Any]:
    qt = _build_wp_chain([first["then"]] + rest, post_expr, records, next_id, collect=collect)
    qf = _build_wp_chain([first["else"]] + rest, post_expr, records, next_id, collect=collect)
    return _mk_bin(
        "and",
        _mk_bin("implies", first["cond"], qt),
        _mk_bin("implies", _mk_not(first["cond"]), qf),
    )


def _build_wp_while(
    first: dict[str, Any],
    rest: list[dict[str, Any]],
    post_expr: dict[str, Any],
    records: list[_LoopRecord],
    next_id: list[int],
    *,
    collect: bool,
) -> dict[str, Any]:
    inv = first["invariant"]
    var = first["variant"]
    assert isinstance(inv, dict) and isinstance(var, dict)
    if collect:
        k = next_id[0]
        next_id[0] += 1
        q_after = _build_wp_chain(rest, post_expr, records, next_id, collect=True)
        body = first["body"]
        wp_body_inv = _build_wp_chain([body], inv, records, next_id, collect=True)
        ghost = f"__variant_old_{k}"
        dec_goal = _mk_bin("<", var, {"kind": "var", "name": ghost})
        wp_body_dec = _build_wp_chain([body], dec_goal, records, [next_id[0]], collect=False)
        inv_and_c = _mk_bin("and", inv, first["cond"])
        eq_ghost = _mk_bin("==", {"kind": "var", "name": ghost}, var)
        records.append(
            _LoopRecord(
                index=k,
                f_preserve=format_expr(_mk_bin("implies", inv_and_c, wp_body_inv)),
                f_nonneg=format_expr(
                    _mk_bin("implies", inv_and_c, _mk_bin(">=", var, {"kind": "const", "value": 0}))
                ),
                f_dec=format_expr(
                    _mk_bin("implies", _mk_bin("and", inv_and_c, eq_ghost), wp_body_dec)
                ),
                f_exit=format_expr(
                    _mk_bin("implies", _mk_bin("and", inv, _mk_not(first["cond"])), q_after)
                ),
                task=_LoopTask(k, first["cond"], inv, var, body, list(rest), post_expr),
            )
        )
    return inv


def _build_obligations_list(
    main_formula: str,
    records: list[_LoopRecord],
) -> list[dict[str, str]]:
    out: list[dict[str, str]] = [{"formula": main_formula, "id": "VC_MAIN"}]
    for rec in records:
        k = rec.index
        out.append({"formula": rec.f_preserve, "id": f"VC_LOOP_{k}_PRESERVE"})
        out.append({"formula": rec.f_nonneg, "id": f"VC_LOOP_{k}_VARIANT_NONNEG"})
        out.append({"formula": rec.f_dec, "id": f"VC_LOOP_{k}_VARIANT_DEC"})
        out.append({"formula": rec.f_exit, "id": f"VC_LOOP_{k}_EXIT"})
    return out


def _check_chain(
    stmts: list[dict[str, Any]],
    post_expr: dict[str, Any],
    env: dict[str, int],
    domain: str,
) -> str | None:
    try:
        if not stmts:
            return None if eval_bool(post_expr, env, domain) else "POSTCONDITION_VIOLATION"
        return _check_stmt_step(stmts[0], stmts[1:], post_expr, env, domain)
    except EvalFailureError as exc:
        return exc.code


def _check_stmt_step(
    first: dict[str, Any],
    rest: list[dict[str, Any]],
    post_expr: dict[str, Any],
    env: dict[str, int],
    domain: str,
) -> str | None:
    op = first["op"]
    if op == "skip":
        return _check_chain(rest, post_expr, env, domain)
    if op == "assign":
        next_env = dict(env)
        next_env[str(first["target"])] = eval_int(first["expr"], env, domain)
        return _check_chain(rest, post_expr, next_env, domain)
    if op == "assert":
        if not eval_bool(first["cond"], env, domain):
            return "ASSERTION_VIOLATION"
        return _check_chain(rest, post_expr, env, domain)
    if op == "seq":
        return _check_chain(first["stmts"] + rest, post_expr, env, domain)
    if op == "if":
        branch = first["then"] if eval_bool(first["cond"], env, domain) else first["else"]
        return _check_chain([branch] + rest, post_expr, env, domain)
    return None if eval_bool(first["invariant"], env, domain) else "LOOP_INVARIANT_ENTRY_VIOLATION"


def _evaluate_all_obligations(
    pre: dict[str, Any],
    program: dict[str, Any],
    post: dict[str, Any],
    records: list[_LoopRecord],
    envs: list[dict[str, int]],
    domain: str,
) -> tuple[int, tuple[str, str, dict[str, int]] | None]:
    failed = 0
    first: tuple[str, str, dict[str, int]] | None = None

    main_fail = _check_main_vc(pre, program, post, envs, domain)
    if main_fail is not None:
        failed += 1
        first = ("VC_MAIN", main_fail[0], main_fail[1])

    for rec in records:
        k = rec.index
        checks = [
            (f"VC_LOOP_{k}_PRESERVE", _check_loop_preserve(rec.task, envs, domain)),
            (f"VC_LOOP_{k}_VARIANT_NONNEG", _check_loop_nonneg(rec.task, envs, domain)),
            (f"VC_LOOP_{k}_VARIANT_DEC", _check_loop_dec(rec.task, envs, domain)),
            (f"VC_LOOP_{k}_EXIT", _check_loop_exit(rec.task, envs, domain)),
        ]
        for obl_id, res in checks:
            if res is not None:
                failed += 1
                if first is None:
                    first = (obl_id, res[0], res[1])
    return failed, first


def _check_main_vc(
    pre: dict[str, Any],
    program: dict[str, Any],
    post: dict[str, Any],
    envs: list[dict[str, int]],
    domain: str,
) -> tuple[str, dict[str, int]] | None:
    for env in envs:
        try:
            pre_holds = eval_bool(pre, env, domain)
        except EvalFailureError as exc:
            return (exc.code, dict(env))
        if not pre_holds:
            continue
        err = _check_chain([program], post, env, domain)
        if err is not None:
            return (err, dict(env))
    return None


def _safe_eval_bool(
    expr: dict[str, Any],
    env: dict[str, int],
    domain: str,
) -> tuple[bool, str | None]:
    try:
        return eval_bool(expr, env, domain), None
    except EvalFailureError as exc:
        return False, exc.code


def _check_loop_preserve(
    task: _LoopTask,
    envs: list[dict[str, int]],
    domain: str,
) -> tuple[str, dict[str, int]] | None:
    for env in envs:
        inv_ok, err = _safe_eval_bool(task.inv, env, domain)
        if err is not None:
            return (err, dict(env))
        if not inv_ok:
            continue
        cond_ok, err = _safe_eval_bool(task.cond, env, domain)
        if err is not None:
            return (err, dict(env))
        if not cond_ok:
            continue
        cerr = _check_chain([task.body], task.inv, env, domain)
        if cerr is not None:
            mapped = "LOOP_INVARIANT_NOT_PRESERVED" if cerr == "POSTCONDITION_VIOLATION" else cerr
            return (mapped, dict(env))
    return None


def _check_loop_nonneg(
    task: _LoopTask,
    envs: list[dict[str, int]],
    domain: str,
) -> tuple[str, dict[str, int]] | None:
    for env in envs:
        inv_ok, err1 = _safe_eval_bool(task.inv, env, domain)
        cond_ok, err2 = _safe_eval_bool(task.cond, env, domain)
        if err1 is not None or not inv_ok or err2 is not None or not cond_ok:
            continue
        try:
            v0 = eval_int(task.var, env, domain)
        except EvalFailureError as exc:
            return (exc.code, dict(env))
        if v0 < 0:
            return ("NEGATIVE_LOOP_VARIANT", dict(env))
    return None


def _check_loop_dec(
    task: _LoopTask,
    envs: list[dict[str, int]],
    domain: str,
) -> tuple[str, dict[str, int]] | None:
    for env in envs:
        inv_ok, err1 = _safe_eval_bool(task.inv, env, domain)
        cond_ok, err2 = _safe_eval_bool(task.cond, env, domain)
        if err1 is not None or not inv_ok or err2 is not None or not cond_ok:
            continue
        try:
            v0 = eval_int(task.var, env, domain)
        except EvalFailureError:
            continue
        goal = _mk_bin("<", task.var, {"kind": "const", "value": v0})
        cerr = _check_chain([task.body], goal, env, domain)
        if cerr is not None:
            mapped = "NON_DECREASING_LOOP_VARIANT" if cerr == "POSTCONDITION_VIOLATION" else cerr
            return (mapped, dict(env))
    return None


def _check_loop_exit(
    task: _LoopTask,
    envs: list[dict[str, int]],
    domain: str,
) -> tuple[str, dict[str, int]] | None:
    for env in envs:
        inv_ok, err = _safe_eval_bool(task.inv, env, domain)
        if err is not None:
            return (err, dict(env))
        if not inv_ok:
            continue
        cond_ok, err = _safe_eval_bool(task.cond, env, domain)
        if err is not None:
            return (err, dict(env))
        if cond_ok:
            continue
        cerr = _check_chain(task.after_stmts, task.after_post, env, domain)
        if cerr is not None:
            return (cerr, dict(env))
    return None


def _build_certificate(
    domain: str,
    has_loops: bool,
    obligations: list[dict[str, str]],
    norm_spec: dict[str, Any],
    wp_sha256: str,
) -> dict[str, Any]:
    return {
        "domain": domain,
        "obligations": obligations,
        "proof_term": {
            "obligations_discharged": len(obligations),
            "rule": "hoare_while_total" if has_loops else "hoare_wp_interval_discharge",
            "subproofs": [
                {"obligation_id": obl["id"], "rule": "interval_boundary_discharge"}
                for obl in obligations
            ],
        },
        "spec": norm_spec,
        "wp_sha256": wp_sha256,
    }


def _build_wp_core(
    *,
    domain: str,
    verdict: str,
    failure_code: str | None,
    failed_obligation: str | None,
    counterexample: dict[str, int] | None,
    checked_states: int,
    obligations_total: int,
    obligations_failed: int,
    wp_formula: str,
    wp_sha256: str,
    certificate: dict[str, Any] | None,
) -> dict[str, Any]:
    return {
        "certificate": certificate,
        "checked_states": checked_states,
        "counterexample": counterexample,
        "domain": domain,
        "failed_obligation": failed_obligation,
        "failure_code": failure_code,
        "obligations_failed": obligations_failed,
        "obligations_total": obligations_total,
        "verdict": verdict,
        "wp_formula": wp_formula,
        "wp_sha256": wp_sha256,
    }


def check_certificate(certificate: dict[str, Any], *, use_rust: bool = True) -> dict[str, Any]:
    """Verify a Curry-Howard proof certificate independently against recomputed WP obligations."""
    if not isinstance(certificate, dict):
        raise ValueError("CERTIFICATE_MUST_BE_OBJECT")
    guard_json_depth(certificate, max_depth=MAX_AST_DEPTH + 8)
    raw_spec = certificate.get("spec")
    if not isinstance(raw_spec, dict):
        raise ValueError("CERTIFICATE_MISSING_SPEC")
    if "proof_term" not in certificate:
        raise ValueError("CERTIFICATE_MISSING_PROOF_TERM")
    norm_cert: dict[str, Any] = {
        "proof_term": certificate["proof_term"],
        "spec": normalize_wp_spec(raw_spec),
    }
    if "wp_sha256" in certificate and certificate["wp_sha256"] is not None:
        norm_cert["wp_sha256"] = str(certificate["wp_sha256"])

    if use_rust:
        rust_res = call_rust_worker({"certificate": norm_cert, "cmd": "check_certificate"})
        if rust_res is not None:
            return rust_res
    return _check_certificate_python(norm_cert)


def _check_certificate_python(norm_cert: dict[str, Any]) -> dict[str, Any]:
    pt = norm_cert["proof_term"]
    pt_err = _validate_proof_term(pt, 0)
    if pt_err is not None:
        return seal_receipt(_build_cert_core("BLACK", False, pt_err, None, 0, ""))

    wp_res = _prove_wp_python(norm_cert["spec"])
    computed_sha = str(wp_res["wp_sha256"])
    obls_total = int(wp_res["obligations_total"])
    mismatch = _check_cert_metadata(norm_cert, pt, computed_sha, obls_total)
    if mismatch is not None:
        return seal_receipt(_build_cert_core("BLACK", False, mismatch, None, 0, computed_sha))

    if wp_res["verdict"] != "WHITE":
        code = str(wp_res["failure_code"] or "WP_VERIFICATION_FAILED")
        return seal_receipt(
            _build_cert_core("BLACK", False, code, wp_res["counterexample"], 0, computed_sha)
        )
    return seal_receipt(_build_cert_core("WHITE", True, None, None, obls_total, computed_sha))


def _check_cert_metadata(
    norm_cert: dict[str, Any],
    pt: Any,
    computed_sha: str,
    obls_total: int,
) -> str | None:
    expected_sha = norm_cert.get("wp_sha256", "")
    if isinstance(expected_sha, str) and expected_sha and expected_sha != computed_sha:
        return "CERTIFICATE_DIGEST_MISMATCH"
    if isinstance(pt, dict) and "obligations_discharged" in pt:
        discharged = pt["obligations_discharged"]
        if not is_strict_int(discharged) or int(discharged) != obls_total:
            return "INCOMPLETE_PROOF_OBLIGATIONS"
    return None


def _validate_proof_term(pt: Any, depth: int) -> str | None:
    if depth > MAX_AST_DEPTH:
        return "AST_DEPTH_CAP_EXCEEDED"
    rule_err = _validate_proof_rule(pt)
    if rule_err is not None:
        return rule_err
    return _validate_proof_children(pt, depth + 1)


def _validate_proof_rule(pt: Any) -> str | None:
    if not isinstance(pt, dict):
        return "INVALID_PROOF_TERM"
    rule = pt.get("rule")
    if not isinstance(rule, str) or not rule:
        return "INVALID_PROOF_TERM"
    if rule in UNSOUND_PROOF_HOLES:
        return "UNSOUND_PROOF_HOLE"
    return None if rule in ALLOWED_PROOF_RULES else "UNKNOWN_PROOF_RULE"


def _validate_proof_children(pt: dict[str, Any], next_depth: int) -> str | None:
    children: list[Any] = list(pt.get("subproofs") or [])
    for key in ("left", "right", "body"):
        if isinstance(pt.get(key), dict):
            children.append(pt[key])
    for child in children:
        err = _validate_proof_term(child, next_depth)
        if err is not None:
            return err
    return None


def _build_cert_core(
    verdict: str,
    valid: bool,
    failure_code: str | None,
    counterexample: Any,
    obligations_verified: int,
    wp_sha256: str,
) -> dict[str, Any]:
    return {
        "counterexample": counterexample,
        "failure_code": failure_code,
        "obligations_verified": obligations_verified,
        "valid_certificate": valid,
        "verdict": verdict,
        "wp_sha256": wp_sha256,
    }
