"""BLUE-1: Deborah Mayo Post-Data Severe-Testing Diff and Boundary Fault-Power Prover."""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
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
)
from code_probatio.contracts import (
    MAX_AST_DEPTH,
    MAX_MUTANT_BUDGET,
    MAX_STEP_CAP,
    canonical_json,
    guard_json_depth,
    is_strict_int,
     sanitize_text_fail_closed,
    seal_receipt,
)
from code_probatio.rust_bridge import call_rust_worker

_MUTATED_OPS: dict[str, tuple[str, ...]] = {
    "<": ("<=", "=="),
    "<=": ("<", ">"),
    ">": (">=", "=="),
    ">=": (">", "<"),
    "==": ("!=",),
    "!=": ("==",),
    "+": ("-",),
    "-": ("+",),
}


@dataclass
class _MutantCandidate:
    path: str
    diff: str
    program: dict[str, Any]


def parse_severity_fraction(raw: Any) -> Fraction:
    """Parse a severity threshold strictly as an exact fractions.Fraction in [0, 1]."""
    if isinstance(raw, Fraction):
        frac = raw
    elif is_strict_int(raw):
        frac = Fraction(int(raw), 1)
    elif isinstance(raw, str):
        cleaned = sanitize_text_fail_closed(raw, label="min_severity").strip()
        frac = Fraction(cleaned)
    else:
        raise ValueError("MIN_SEVERITY_MUST_BE_FRACTION_OR_STR")
    if frac < 0 or frac > 1:
        raise ValueError(f"MIN_SEVERITY_OUT_OF_RANGE: {frac}")
    return frac


def format_fraction(frac: Fraction) -> str:
    """Render Fraction deterministically as '<numerator>/<denominator>'."""
    return f"{frac.numerator}/{frac.denominator}"


def normalize_mayo_spec(raw_spec: dict[str, Any]) -> dict[str, Any]:
    """Normalize a Mayo mutation-severity specification into canonical JSON form."""
    if not isinstance(raw_spec, dict):
        raise ValueError("MAYO_SPEC_MUST_BE_OBJECT")
    guard_json_depth(raw_spec, max_depth=MAX_AST_DEPTH)
    domain = check_domain_name(str(raw_spec.get("domain", "int64")))
    pre = normalize_expr(raw_spec.get("pre", True))
    program = normalize_stmt(raw_spec["program"])

    refs: set[str] = set()
    assigned: set[str] = set()
    collect_referenced_vars_expr(pre, refs)
    collect_referenced_vars_stmt(program, refs, assigned)
    variables = normalize_variables(raw_spec.get("variables"), domain, refs)

    out_vars = _resolve_output_vars(raw_spec, assigned, refs)
    suite = _normalize_test_suite(raw_spec.get("test_suite", []))
    min_sev = parse_severity_fraction(raw_spec.get("min_severity", "1/1"))
    step_cap = _normalize_cap(raw_spec.get("step_cap", 1000), "step_cap", MAX_STEP_CAP)
    budget = _normalize_cap(
        raw_spec.get("mutant_budget", 128), "mutant_budget", MAX_MUTANT_BUDGET
    )
    include_obo = bool(raw_spec.get("include_off_by_one", True))

    return {
        "domain": domain,
        "include_off_by_one": include_obo,
        "min_severity_den": min_sev.denominator,
        "min_severity_num": min_sev.numerator,
        "mutant_budget": budget,
        "output_vars": out_vars,
        "pre": pre,
        "program": program,
        "step_cap": step_cap,
        "test_suite": suite,
        "variables": variables,
    }


def _resolve_output_vars(
    raw_spec: dict[str, Any],
    assigned: set[str],
    refs: set[str],
) -> list[str]:
    if "output_vars" in raw_spec and isinstance(raw_spec["output_vars"], list):
        names = [
            sanitize_text_fail_closed(str(v), label="output_var").strip()
            for v in raw_spec["output_vars"]
        ]
    elif "output_var" in raw_spec and raw_spec["output_var"] is not None:
        names = [sanitize_text_fail_closed(str(raw_spec["output_var"]), label="output_var").strip()]
    elif assigned:
        names = sorted(assigned)
    else:
        names = sorted(refs)
    return sorted({n for n in names if n})


def _normalize_test_suite(raw_suite: Any) -> list[dict[str, int]]:
    if not isinstance(raw_suite, list):
        raise ValueError("TEST_SUITE_MUST_BE_LIST")
    suite: list[dict[str, int]] = []
    for item in raw_suite:
        if not isinstance(item, dict):
            raise ValueError("TEST_CASE_MUST_BE_OBJECT")
        vec: dict[str, int] = {}
        for k, v in sorted(item.items()):
            key = sanitize_text_fail_closed(str(k), label="test_var").strip()
            if isinstance(v, str):
                vec[key] = int(sanitize_text_fail_closed(v, label="test_val").strip())
            elif is_strict_int(v):
                vec[key] = int(v)
            else:
                raise ValueError(f"TEST_VALUE_MUST_BE_INTEGER: {key}")
        suite.append(vec)
    return suite


def _normalize_cap(raw_val: Any, name: str, max_val: int) -> int:
    if not is_strict_int(raw_val):
        raise ValueError(f"{name.upper()}_MUST_BE_INTEGER")
    val = int(raw_val)
    if val < 1 or val > max_val:
        raise ValueError(f"{name.upper()}_OUT_OF_BOUNDS: {val} not in 1..{max_val}")
    return val


def prove_severity(spec: dict[str, Any], *, use_rust: bool = True) -> dict[str, Any]:
    """Compute exact Deborah Mayo severity ratio SEV(T, Delta_C) and boundary witnesses."""
    norm_spec = normalize_mayo_spec(spec)
    if use_rust:
        rust_res = call_rust_worker({"cmd": "prove_severity", "spec": norm_spec})
        if rust_res is not None:
            return rust_res
    return _prove_severity_python(norm_spec)


def synth_boundary_witness(spec: dict[str, Any], *, use_rust: bool = True) -> dict[str, Any]:
    """Synthesize deduplicated boundary witness vectors killing surviving non-equivalent mutants."""
    norm_spec = normalize_mayo_spec(spec)
    if use_rust:
        rust_res = call_rust_worker({"cmd": "synth_boundary_witness", "spec": norm_spec})
        if rust_res is not None:
            return rust_res
    sev = _prove_severity_python(norm_spec)
    unkilled: list[dict[str, Any]] = list(sev["unkilled_mutants"])
    seen: set[str] = set()
    witnesses: list[dict[str, int]] = []
    for item in unkilled:
        witness = item["x_witness"]
        key = canonical_json(witness)
        if key not in seen:
            seen.add(key)
            witnesses.append(witness)
    return seal_receipt({
        "failure_code": sev["failure_code"],
        "severity_ratio": sev["severity_ratio"],
        "unkilled_count": len(unkilled),
        "unkilled_mutants": unkilled,
        "witness_count": len(witnesses),
        "witnesses": witnesses,
    })


def _prove_severity_python(norm_spec: dict[str, Any]) -> dict[str, Any]:
    domain = str(norm_spec["domain"])
    pre, program = norm_spec["pre"], norm_spec["program"]
    variables = norm_spec["variables"]
    output_vars: list[str] = norm_spec["output_vars"]
    test_suite: list[dict[str, int]] = norm_spec["test_suite"]
    step_cap = int(norm_spec["step_cap"])
    budget = int(norm_spec["mutant_budget"])
    min_frac = Fraction(int(norm_spec["min_severity_num"]), int(norm_spec["min_severity_den"]))
    min_str = format_fraction(min_frac)

    _validate_mayo_bounds(variables, domain)
    mutants: list[_MutantCandidate] = []
    _enumerate_stmt_mutants(
        program, "program", domain, bool(norm_spec["include_off_by_one"]), budget + 1, mutants
    )
    if len(mutants) > budget:
        return _make_early_black_mayo("MUTANT_BUDGET_EXCEEDED", len(mutants), min_str, step_cap)

    orig_test_outs = _run_suite_outputs(program, test_suite, output_vars, domain, step_cap)
    if orig_test_outs is None:
        return _make_early_black_mayo("ORIGINAL_STEP_CAP_EXCEEDED", len(mutants), min_str, step_cap)

    env_pair = _prepare_valid_envs(pre, program, variables, output_vars, domain, step_cap)
    if env_pair is None:
        return _make_early_black_mayo("ORIGINAL_STEP_CAP_EXCEEDED", len(mutants), min_str, step_cap)
    valid_envs, orig_env_outs = env_pair

    return _score_mutants(
        mutants=mutants,
        test_suite=test_suite,
        orig_test_outs=orig_test_outs,
        valid_envs=valid_envs,
        orig_env_outs=orig_env_outs,
        output_vars=output_vars,
        domain=domain,
        step_cap=step_cap,
        min_frac=min_frac,
        min_str=min_str,
    )


def _validate_mayo_bounds(variables: dict[str, dict[str, int]], domain: str) -> None:
    for bounds in variables.values():
        lo, hi = bounds["min"], bounds["max"]
        if lo > hi or not check_domain_bounds(domain, lo) or not check_domain_bounds(domain, hi):
            raise ValueError("INVALID_VARIABLE_DOMAIN")


def _make_early_black_mayo(
    code: str,
    total_mutants: int,
    min_str: str,
    step_cap: int,
) -> dict[str, Any]:
    return seal_receipt(
        _build_mayo_core(
            verdict="BLACK",
            failure_code=code,
            total_mutants=total_mutants,
            equivalent_pruned=0,
            non_equivalent=0,
            killed=0,
            timeout_kills=0,
            sev=Fraction(0, 1),
            min_str=min_str,
            step_cap=step_cap,
            unkilled=[],
        )
    )


def _run_suite_outputs(
    program: dict[str, Any],
    test_suite: list[dict[str, int]],
    output_vars: list[str],
    domain: str,
    step_cap: int,
) -> list[tuple[str, Any]] | None:
    outs: list[tuple[str, Any]] = []
    for tvec in test_suite:
        out = _exec_program(program, tvec, output_vars, domain, step_cap)
        if out == ("TIMEOUT", None):
            return None
        outs.append(out)
    return outs


def _prepare_valid_envs(
    pre: dict[str, Any],
    program: dict[str, Any],
    variables: dict[str, dict[str, int]],
    output_vars: list[str],
    domain: str,
    step_cap: int,
) -> tuple[list[dict[str, int]], list[tuple[str, Any]]] | None:
    constants: set[int] = set()
    collect_expr_constants(pre, constants)
    collect_stmt_constants(program, constants)
    valid_envs: list[dict[str, int]] = []
    orig_outs: list[tuple[str, Any]] = []
    for env in build_boundary_envs(variables, constants, domain):
        if _pre_holds_safe(pre, env, domain):
            eout = _exec_program(program, env, output_vars, domain, step_cap)
            if eout == ("TIMEOUT", None):
                return None
            valid_envs.append(env)
            orig_outs.append(eout)
    return valid_envs, orig_outs


def _pre_holds_safe(pre: dict[str, Any], env: dict[str, int], domain: str) -> bool:
    try:
        return eval_bool(pre, env, domain)
    except EvalFailureError:
        return False


def _score_mutants(
    *,
    mutants: list[_MutantCandidate],
    test_suite: list[dict[str, int]],
    orig_test_outs: list[tuple[str, Any]],
    valid_envs: list[dict[str, int]],
    orig_env_outs: list[tuple[str, Any]],
    output_vars: list[str],
    domain: str,
    step_cap: int,
    min_frac: Fraction,
    min_str: str,
) -> dict[str, Any]:
    killed, timeout_kills, equiv_pruned = 0, 0, 0
    unkilled: list[dict[str, Any]] = []

    for idx, mutant in enumerate(mutants):
        was_killed, timed_out = _is_killed_by_suite(
            mutant.program, test_suite, orig_test_outs, output_vars, domain, step_cap
        )
        if was_killed:
            killed += 1
            timeout_kills += int(timed_out)
            continue
        witness = _find_distinguishing_witness(
            mutant.program, valid_envs, orig_env_outs, output_vars, domain, step_cap
        )
        if witness is not None:
            unkilled.append({
                "diff": mutant.diff,
                "id": f"M{idx + 1:04d}",
                "path": mutant.path,
                "x_witness": witness,
            })
        else:
            equiv_pruned += 1

    non_equiv = len(mutants) - equiv_pruned
    sev = Fraction(1, 1) if non_equiv == 0 else Fraction(killed, non_equiv)
    passes = sev >= min_frac
    return seal_receipt(
        _build_mayo_core(
            verdict="WHITE" if passes else "BLACK",
            failure_code=None if passes else "INSUFFICIENT_SEVERITY",
            total_mutants=len(mutants),
            equivalent_pruned=equiv_pruned,
            non_equivalent=non_equiv,
            killed=killed,
            timeout_kills=timeout_kills,
            sev=sev,
            min_str=min_str,
            step_cap=step_cap,
            unkilled=unkilled,
        )
    )


def _is_killed_by_suite(
    mprog: dict[str, Any],
    test_suite: list[dict[str, int]],
    orig_outs: list[tuple[str, Any]],
    output_vars: list[str],
    domain: str,
    step_cap: int,
) -> tuple[bool, bool]:
    for ti, tvec in enumerate(test_suite):
        mout = _exec_program(mprog, tvec, output_vars, domain, step_cap)
        if mout != orig_outs[ti]:
            return (True, mout == ("TIMEOUT", None))
    return (False, False)


def _find_distinguishing_witness(
    mprog: dict[str, Any],
    valid_envs: list[dict[str, int]],
    orig_env_outs: list[tuple[str, Any]],
    output_vars: list[str],
    domain: str,
    step_cap: int,
) -> dict[str, int] | None:
    for ei, env in enumerate(valid_envs):
        if _exec_program(mprog, env, output_vars, domain, step_cap) != orig_env_outs[ei]:
            return dict(env)
    return None


def _build_mayo_core(
    *,
    verdict: str,
    failure_code: str | None,
    total_mutants: int,
    equivalent_pruned: int,
    non_equivalent: int,
    killed: int,
    timeout_kills: int,
    sev: Fraction,
    min_str: str,
    step_cap: int,
    unkilled: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "equivalent_pruned": equivalent_pruned,
        "failure_code": failure_code,
        "killed_mutants": killed,
        "min_severity": min_str,
        "non_equivalent_mutants": non_equivalent,
        "severity_denominator": sev.denominator,
        "severity_numerator": sev.numerator,
        "severity_ratio": format_fraction(sev),
        "step_cap": step_cap,
        "timeout_kills": timeout_kills,
        "total_mutants": total_mutants,
        "unkilled_mutants": unkilled,
        "verdict": verdict,
    }


class _StepCapError(Exception):
    """Raised when bounded statement interpreter exceeds step_cap."""


def _exec_program(
    stmt: dict[str, Any],
    init_env: dict[str, int],
    output_vars: list[str],
    domain: str,
    step_cap: int,
) -> tuple[str, Any]:
    env = dict(init_env)
    steps = [0]
    try:
        _exec_stmt(stmt, env, domain, step_cap, steps)
    except _StepCapError:
        return ("TIMEOUT", None)
    except EvalFailureError as exc:
        return ("ERR", exc.code)
    projected = {name: int(env.get(name, 0)) for name in output_vars}
    return ("OK", projected)


def _bump_step(steps: list[int], step_cap: int) -> None:
    steps[0] += 1
    if steps[0] > step_cap:
        raise _StepCapError


def _exec_stmt(
    stmt: dict[str, Any],
    env: dict[str, int],
    domain: str,
    step_cap: int,
    steps: list[int],
) -> None:
    _bump_step(steps, step_cap)
    op = stmt["op"]
    if op == "skip":
        return
    if op == "assign":
        env[str(stmt["target"])] = eval_int(stmt["expr"], env, domain)
        return
    if op == "assert":
        if not eval_bool(stmt["cond"], env, domain):
            raise EvalFailureError("ASSERTION_VIOLATION")
        return
    if op == "seq":
        for sub in stmt["stmts"]:
            _exec_stmt(sub, env, domain, step_cap, steps)
        return
    if op == "if":
        branch = stmt["then"] if eval_bool(stmt["cond"], env, domain) else stmt["else"]
        _exec_stmt(branch, env, domain, step_cap, steps)
        return
    _exec_while(stmt, env, domain, step_cap, steps)


def _exec_while(
    stmt: dict[str, Any],
    env: dict[str, int],
    domain: str,
    step_cap: int,
    steps: list[int],
) -> None:
    while eval_bool(stmt["cond"], env, domain):
        _bump_step(steps, step_cap)
        _exec_stmt(stmt["body"], env, domain, step_cap, steps)


def _enumerate_expr_mutants(
    expr: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
) -> list[tuple[str, str, dict[str, Any]]]:
    out: list[tuple[str, str, dict[str, Any]]] = []
    _collect_expr_muts(expr, path, domain, include_obo, limit, out)
    return out


def _collect_expr_muts(
    expr: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
    out: list[tuple[str, str, dict[str, Any]]],
) -> None:
    if len(out) >= limit:
        return
    kind = expr["kind"]
    if kind == "const" and include_obo:
        _collect_const_muts(int(expr["value"]), path, domain, limit, out)
    elif kind == "unary":
        _collect_unary_muts(expr, path, domain, include_obo, limit, out)
    elif kind == "bin":
        _collect_bin_muts(expr, path, domain, include_obo, limit, out)


def _collect_const_muts(
    val: int,
    path: str,
    domain: str,
    limit: int,
    out: list[tuple[str, str, dict[str, Any]]],
) -> None:
    for cand in (val - 1, val + 1):
        if check_domain_bounds(domain, cand) and len(out) < limit:
            out.append((path, f"{path}: {val} -> {cand}", {"kind": "const", "value": cand}))


def _collect_unary_muts(
    expr: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
    out: list[tuple[str, str, dict[str, Any]]],
) -> None:
    for p, d, ma in _enumerate_expr_mutants(expr["arg"], f"{path}.arg", domain, include_obo, limit):
        if len(out) >= limit:
            break
        out.append((p, d, {"arg": ma, "kind": "unary", "op": expr["op"]}))


def _collect_bin_muts(
    expr: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
    out: list[tuple[str, str, dict[str, Any]]],
) -> None:
    for p, d, ml in _enumerate_expr_mutants(
        expr["left"], f"{path}.left", domain, include_obo, limit
    ):
        if len(out) < limit:
            mnode = {"kind": "bin", "left": ml, "op": expr["op"], "right": expr["right"]}
            out.append((p, d, mnode))
    orig_str = format_expr(expr)
    for mop in _MUTATED_OPS.get(str(expr["op"]), ()):
        if len(out) < limit:
            mexpr = {"kind": "bin", "left": expr["left"], "op": mop, "right": expr["right"]}
            out.append((path, f"{path}: {orig_str} -> {format_expr(mexpr)}", mexpr))
    for p, d, mr in _enumerate_expr_mutants(
        expr["right"], f"{path}.right", domain, include_obo, limit
    ):
        if len(out) < limit:
            out.append((p, d, {"kind": "bin", "left": expr["left"], "op": expr["op"], "right": mr}))


def _enumerate_stmt_mutants(
    stmt: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
    out: list[_MutantCandidate],
) -> None:
    if len(out) >= limit:
        return
    op = stmt["op"]
    if op == "assign":
        _enumerate_assign_mutants(stmt, path, domain, include_obo, limit, out)
    elif op == "assert":
        _enumerate_assert_mutants(stmt, path, domain, include_obo, limit, out)
    elif op == "seq":
        _enumerate_seq_mutants(stmt, path, domain, include_obo, limit, out)
    elif op == "if":
        _enumerate_if_mutants(stmt, path, domain, include_obo, limit, out)
    elif op == "while":
        _enumerate_while_mutants(stmt, path, domain, include_obo, limit, out)


def _enumerate_assign_mutants(
    stmt: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
    out: list[_MutantCandidate],
) -> None:
    for p, diff, me in _enumerate_expr_mutants(
        stmt["expr"], f"{path}.expr", domain, include_obo, limit - len(out)
    ):
        ast_assign = {"expr": me, "op": "assign", "target": stmt["target"]}
        out.append(_MutantCandidate(p, diff, ast_assign))


def _enumerate_assert_mutants(
    stmt: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
    out: list[_MutantCandidate],
) -> None:
    for p, diff, mc in _enumerate_expr_mutants(
        stmt["cond"], f"{path}.cond", domain, include_obo, limit - len(out)
    ):
        out.append(_MutantCandidate(p, diff, {"cond": mc, "op": "assert"}))


def _enumerate_seq_mutants(
    stmt: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
    out: list[_MutantCandidate],
) -> None:
    stmts = stmt["stmts"]
    for i, sub in enumerate(stmts):
        if len(out) >= limit:
            break
        sub_muts: list[_MutantCandidate] = []
        _enumerate_stmt_mutants(
            sub, f"{path}.seq[{i}]", domain, include_obo, limit - len(out), sub_muts
        )
        for cand in sub_muts:
            cloned = list(stmts)
            cloned[i] = cand.program
            out.append(_MutantCandidate(cand.path, cand.diff, {"op": "seq", "stmts": cloned}))


def _enumerate_if_mutants(
    stmt: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
    out: list[_MutantCandidate],
) -> None:
    for p, diff, mc in _enumerate_expr_mutants(
        stmt["cond"], f"{path}.cond", domain, include_obo, limit - len(out)
    ):
        out.append(
            _MutantCandidate(
                p, diff, {"cond": mc, "else": stmt["else"], "op": "if", "then": stmt["then"]}
            )
        )
    for branch_key in ("then", "else"):
        if len(out) >= limit:
            break
        bmuts: list[_MutantCandidate] = []
        _enumerate_stmt_mutants(
            stmt[branch_key], f"{path}.{branch_key}", domain, include_obo, limit - len(out), bmuts
        )
        for cand in bmuts:
            updated = dict(stmt)
            updated[branch_key] = cand.program
            out.append(_MutantCandidate(cand.path, cand.diff, updated))


def _enumerate_while_mutants(
    stmt: dict[str, Any],
    path: str,
    domain: str,
    include_obo: bool,
    limit: int,
    out: list[_MutantCandidate],
) -> None:
    for p, diff, mc in _enumerate_expr_mutants(
        stmt["cond"], f"{path}.cond", domain, include_obo, limit - len(out)
    ):
        updated = dict(stmt)
        updated["cond"] = mc
        out.append(_MutantCandidate(p, diff, updated))
    if len(out) < limit:
        bmuts: list[_MutantCandidate] = []
        _enumerate_stmt_mutants(
            stmt["body"], f"{path}.body", domain, include_obo, limit - len(out), bmuts
        )
        for cand in bmuts:
            updated = dict(stmt)
            updated["body"] = cand.program
            out.append(_MutantCandidate(cand.path, cand.diff, updated))
