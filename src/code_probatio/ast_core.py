"""Canonical expression and statement AST normalization, evaluation, and boundary synthesis."""

from __future__ import annotations

import re
from typing import Any

from code_probatio.contracts import (
    INT64_MAX,
    INT64_MIN,
    MAX_AST_DEPTH,
    MAX_ENV_BUDGET,
    MAX_WP_NODES,
    UINT64_MAX,
    UINT64_MIN,
    guard_json_depth,
    is_strict_int,
    sanitize_text_fail_closed,
)

SUPPORTED_DOMAINS = ("int64", "uint64", "bigint")

_TOKEN_RE = re.compile(
    r"\s*(?:(implies|and|or|not|true|false|True|False)"
    r"|(->|=>|//|==|!=|<=|>=|[+\-*/%<>()])"
    r"|([0-9]+)"
    r"|([A-Za-z_][A-Za-z0-9_]*))"
)


def check_domain_name(domain: str) -> str:
    """Validate integer verification domain identifier."""
    if domain not in SUPPORTED_DOMAINS:
        raise ValueError(f"UNSUPPORTED_DOMAIN: {domain}")
    return domain


def check_domain_bounds(domain: str, val: int) -> bool:
    """Return True if integer val falls within domain bounds."""
    if domain == "int64":
        return INT64_MIN <= val <= INT64_MAX
    if domain == "uint64":
        return UINT64_MIN <= val <= UINT64_MAX
    return True


def _tokenize_expr(text: str) -> list[tuple[str, str]]:
    sanitize_text_fail_closed(text, label="expression")
    pos = 0
    tokens: list[tuple[str, str]] = []
    while pos < len(text):
        if text[pos:].isspace():
            break
        match = _TOKEN_RE.match(text, pos)
        if match is None:
            raise ValueError(f"INVALID_EXPRESSION_SYNTAX near: {text[pos:pos + 16]!r}")
        kw, sym, num, ident = match.groups()
        if kw is not None:
            tokens.append(("KW", kw))
        elif sym is not None:
            tokens.append(("SYM", "implies" if sym in ("->", "=>") else sym))
        elif num is not None:
            tokens.append(("NUM", num))
        elif ident is not None:
            tokens.append(("IDENT", ident))
        pos = match.end()
    if not tokens:
        raise ValueError("EMPTY_EXPRESSION")
    return tokens


class _ExprParser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self._toks = tokens
        self._pos = 0

    def _peek(self) -> tuple[str, str] | None:
        return self._toks[self._pos] if self._pos < len(self._toks) else None

    def _consume(self) -> tuple[str, str]:
        tok = self._toks[self._pos]
        self._pos += 1
        return tok

    def parse(self) -> dict[str, Any]:
        node = self._parse_implies(0)
        if self._pos != len(self._toks):
            raise ValueError(f"UNEXPECTED_TOKEN: {self._toks[self._pos][1]}")
        return node

    def _guard(self, depth: int) -> None:
        if depth > MAX_AST_DEPTH:
            raise ValueError("AST_DEPTH_CAP_EXCEEDED")

    def _parse_implies(self, depth: int) -> dict[str, Any]:
        self._guard(depth)
        left = self._parse_or(depth + 1)
        tok = self._peek()
        if tok is not None and tok[1] == "implies":
            self._consume()
            right = self._parse_implies(depth + 1)
            return {"kind": "bin", "left": left, "op": "implies", "right": right}
        return left

    def _parse_or(self, depth: int) -> dict[str, Any]:
        self._guard(depth)
        node = self._parse_and(depth + 1)
        while (tok := self._peek()) is not None and tok == ("KW", "or"):
            self._consume()
            rhs = self._parse_and(depth + 1)
            node = {"kind": "bin", "left": node, "op": "or", "right": rhs}
        return node

    def _parse_and(self, depth: int) -> dict[str, Any]:
        self._guard(depth)
        node = self._parse_not(depth + 1)
        while (tok := self._peek()) is not None and tok == ("KW", "and"):
            self._consume()
            rhs = self._parse_not(depth + 1)
            node = {"kind": "bin", "left": node, "op": "and", "right": rhs}
        return node

    def _parse_not(self, depth: int) -> dict[str, Any]:
        self._guard(depth)
        if (tok := self._peek()) is not None and tok == ("KW", "not"):
            self._consume()
            return {"arg": self._parse_not(depth + 1), "kind": "unary", "op": "not"}
        return self._parse_cmp(depth + 1)

    def _parse_cmp(self, depth: int) -> dict[str, Any]:
        self._guard(depth)
        left = self._parse_add(depth + 1)
        tok = self._peek()
        if tok is not None and tok[0] == "SYM" and tok[1] in ("==", "!=", "<", "<=", ">", ">="):
            op = self._consume()[1]
            right = self._parse_add(depth + 1)
            return {"kind": "bin", "left": left, "op": op, "right": right}
        return left

    def _parse_add(self, depth: int) -> dict[str, Any]:
        self._guard(depth)
        node = self._parse_mul(depth + 1)
        while (tok := self._peek()) is not None and tok[0] == "SYM" and tok[1] in ("+", "-"):
            op = self._consume()[1]
            rhs = self._parse_mul(depth + 1)
            node = {"kind": "bin", "left": node, "op": op, "right": rhs}
        return node

    def _parse_mul(self, depth: int) -> dict[str, Any]:
        self._guard(depth)
        node = self._parse_unary(depth + 1)
        while (tok := self._peek()) is not None and tok[0] == "SYM" and tok[1] in ("*", "//", "%"):
            op = self._consume()[1]
            rhs = self._parse_unary(depth + 1)
            node = {"kind": "bin", "left": node, "op": op, "right": rhs}
        return node

    def _parse_unary(self, depth: int) -> dict[str, Any]:
        self._guard(depth)
        tok = self._peek()
        if tok == ("SYM", "-"):
            self._consume()
            sub = self._parse_unary(depth + 1)
            if sub.get("kind") == "const":
                return {"kind": "const", "value": -int(sub["value"])}
            return {"arg": sub, "kind": "unary", "op": "-"}
        return self._parse_atom(depth + 1)

    def _parse_atom(self, depth: int) -> dict[str, Any]:
        self._guard(depth)
        tok = self._peek()
        if tok is None:
            raise ValueError("UNEXPECTED_END_OF_EXPRESSION")
        kind, val = self._consume()
        if kind == "NUM":
            return {"kind": "const", "value": int(val)}
        if kind == "KW" and val in ("true", "True", "false", "False"):
            return {"kind": "bool", "value": val in ("true", "True")}
        if kind == "IDENT":
            return {"kind": "var", "name": val}
        if kind == "SYM" and val == "(":
            inner = self._parse_implies(depth + 1)
            if self._peek() != ("SYM", ")"):
                raise ValueError("UNCLOSED_PARENTHESIS")
            self._consume()
            return inner
        raise ValueError(f"UNEXPECTED_TOKEN: {val}")


def parse_expr_string(text: str) -> dict[str, Any]:
    """Parse an arithmetic/logical formula string into canonical JSON AST format."""
    return _ExprParser(_tokenize_expr(text)).parse()


def normalize_expr(raw: Any, depth: int = 0) -> dict[str, Any]:
    """Normalize string, literal, or dict expression into canonical AST dict."""
    if depth > MAX_AST_DEPTH:
        raise ValueError("AST_DEPTH_CAP_EXCEEDED")
    if isinstance(raw, (bool, int, str)):
        return _normalize_scalar_expr(raw, depth)
    if not isinstance(raw, dict):
        raise ValueError("INVALID_EXPRESSION_NODE")
    return _normalize_dict_expr(raw, depth)


def _normalize_scalar_expr(raw: bool | int | str, depth: int) -> dict[str, Any]:
    if isinstance(raw, bool):
        return {"kind": "bool", "value": raw}
    if is_strict_int(raw):
        return {"kind": "const", "value": int(raw)}
    parsed = parse_expr_string(str(raw))
    guard_json_depth(parsed, max_depth=MAX_AST_DEPTH - depth)
    return parsed


_ALLOWED_BIN_OPS = frozenset({
    "+", "-", "*", "//", "%", "==", "!=", "<", "<=", ">", ">=", "and", "or", "implies"
})


def _normalize_dict_expr(raw: dict[str, Any], depth: int) -> dict[str, Any]:
    kind = str(raw.get("kind", ""))
    if kind == "bool":
        return _norm_bool_node(raw)
    if kind == "const":
        return _norm_const_node(raw)
    if kind == "var":
        return _norm_var_node(raw)
    if kind == "unary":
        return _norm_unary_node(raw, depth)
    if kind == "bin":
        return _norm_bin_node(raw, depth)
    raise ValueError(f"UNKNOWN_EXPR_KIND: {kind}")


def _norm_bool_node(raw: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(raw.get("value"), bool):
        raise ValueError("INVALID_BOOL_LITERAL")
    return {"kind": "bool", "value": raw["value"]}


def _norm_const_node(raw: dict[str, Any]) -> dict[str, Any]:
    val = raw.get("value")
    if isinstance(val, str):
        parsed_int = int(sanitize_text_fail_closed(val, label="const").strip())
        return {"kind": "const", "value": parsed_int}
    if not is_strict_int(val):
        raise ValueError("INVALID_CONST_LITERAL")
    return {"kind": "const", "value": int(val)}  # type: ignore[arg-type]


def _norm_var_node(raw: dict[str, Any]) -> dict[str, Any]:
    name = sanitize_text_fail_closed(str(raw.get("name", "")), label="var_name").strip()
    if not name:
        raise ValueError("EMPTY_VAR_NAME")
    return {"kind": "var", "name": name}


def _norm_unary_node(raw: dict[str, Any], depth: int) -> dict[str, Any]:
    op = str(raw.get("op", ""))
    if op not in ("-", "not"):
        raise ValueError(f"INVALID_UNARY_OP: {op}")
    return {"arg": normalize_expr(raw.get("arg"), depth + 1), "kind": "unary", "op": op}


def _norm_bin_node(raw: dict[str, Any], depth: int) -> dict[str, Any]:
    op = "//" if raw.get("op") == "/" else str(raw.get("op", ""))
    if op not in _ALLOWED_BIN_OPS:
        raise ValueError(f"INVALID_BIN_OP: {op}")
    return {
        "kind": "bin",
        "left": normalize_expr(raw.get("left"), depth + 1),
        "op": op,
        "right": normalize_expr(raw.get("right"), depth + 1),
    }


def normalize_stmt(raw: Any, depth: int = 0) -> dict[str, Any]:
    """Normalize statement list or dict into canonical statement AST dict."""
    if depth > MAX_AST_DEPTH:
        raise ValueError("AST_DEPTH_CAP_EXCEEDED")
    if isinstance(raw, list):
        return {"op": "seq", "stmts": [normalize_stmt(item, depth + 1) for item in raw]}
    if not isinstance(raw, dict):
        raise ValueError("INVALID_STATEMENT_NODE")
    return _normalize_dict_stmt(raw, depth)


def _normalize_dict_stmt(raw: dict[str, Any], depth: int) -> dict[str, Any]:
    op = str(raw.get("op", ""))
    if op == "skip":
        return {"op": "skip"}
    if op == "assign":
        return _norm_assign_stmt(raw, depth)
    if op == "assert":
        return {"cond": normalize_expr(raw.get("cond"), depth + 1), "op": "assert"}
    if op == "seq":
        return _norm_seq_stmt(raw, depth)
    if op == "if":
        return _norm_if_stmt(raw, depth)
    if op == "while":
        return _norm_while_stmt(raw, depth)
    raise ValueError(f"UNKNOWN_STMT_OP: {op}")


def _norm_assign_stmt(raw: dict[str, Any], depth: int) -> dict[str, Any]:
    target = sanitize_text_fail_closed(str(raw.get("target", "")), label="target").strip()
    if not target:
        raise ValueError("EMPTY_ASSIGN_TARGET")
    return {
        "expr": normalize_expr(raw.get("expr"), depth + 1),
        "op": "assign",
        "target": target,
    }


def _norm_seq_stmt(raw: dict[str, Any], depth: int) -> dict[str, Any]:
    stmts = raw.get("stmts")
    if not isinstance(stmts, list):
        raise ValueError("SEQ_STMTS_MUST_BE_LIST")
    return {"op": "seq", "stmts": [normalize_stmt(s, depth + 1) for s in stmts]}


def _norm_if_stmt(raw: dict[str, Any], depth: int) -> dict[str, Any]:
    else_raw = raw.get("else")
    else_norm = {"op": "skip"} if else_raw is None else normalize_stmt(else_raw, depth + 1)
    return {
        "cond": normalize_expr(raw.get("cond"), depth + 1),
        "else": else_norm,
        "op": "if",
        "then": normalize_stmt(raw.get("then"), depth + 1),
    }


def _norm_while_stmt(raw: dict[str, Any], depth: int) -> dict[str, Any]:
    inv_raw = raw.get("invariant")
    var_raw = raw.get("variant")
    inv_norm = None if inv_raw in (None, "") else normalize_expr(inv_raw, depth + 1)
    var_norm = None if var_raw in (None, "") else normalize_expr(var_raw, depth + 1)
    return {
        "body": normalize_stmt(raw.get("body"), depth + 1),
        "cond": normalize_expr(raw.get("cond"), depth + 1),
        "invariant": inv_norm,
        "op": "while",
        "variant": var_norm,
    }


def collect_referenced_vars_expr(expr: dict[str, Any], out: set[str]) -> None:
    """Collect variable identifiers referenced inside a normalized expression."""
    kind = expr["kind"]
    if kind == "var":
        out.add(str(expr["name"]))
    elif kind == "unary":
        collect_referenced_vars_expr(expr["arg"], out)
    elif kind == "bin":
        collect_referenced_vars_expr(expr["left"], out)
        collect_referenced_vars_expr(expr["right"], out)


def collect_referenced_vars_stmt(stmt: dict[str, Any], out: set[str], assigned: set[str]) -> None:
    """Collect referenced and assigned variable identifiers inside a normalized statement."""
    op = stmt["op"]
    if op == "assign":
        collect_referenced_vars_expr(stmt["expr"], out)
        assigned.add(str(stmt["target"]))
    elif op == "assert":
        collect_referenced_vars_expr(stmt["cond"], out)
    elif op == "seq":
        for sub in stmt["stmts"]:
            collect_referenced_vars_stmt(sub, out, assigned)
    elif op == "if":
        collect_referenced_vars_expr(stmt["cond"], out)
        collect_referenced_vars_stmt(stmt["then"], out, assigned)
        collect_referenced_vars_stmt(stmt["else"], out, assigned)
    elif op == "while":
        collect_referenced_vars_expr(stmt["cond"], out)
        if stmt["invariant"] is not None:
            collect_referenced_vars_expr(stmt["invariant"], out)
        if stmt["variant"] is not None:
            collect_referenced_vars_expr(stmt["variant"], out)
        collect_referenced_vars_stmt(stmt["body"], out, assigned)


def normalize_variables(
    raw_vars: Any,
    domain: str,
    referenced: set[str],
) -> dict[str, dict[str, int]]:
    """Normalize variable interval bounds into sorted {'min': int, 'max': int} entries."""
    if raw_vars is None:
        raw_vars = {}
    if not isinstance(raw_vars, dict):
        raise ValueError("VARIABLES_MUST_BE_OBJECT")
    out: dict[str, dict[str, int]] = {}
    for name, spec in sorted(raw_vars.items()):
        vname = sanitize_text_fail_closed(str(name), label="var_name").strip()
        if isinstance(spec, (list, tuple)) and len(spec) == 2:
            lo_raw, hi_raw = spec[0], spec[1]
        elif isinstance(spec, dict):
            lo_raw, hi_raw = spec.get("min"), spec.get("max")
        else:
            raise ValueError(f"INVALID_BOUNDS_FOR_{vname}")
        lo = _coerce_bound_int(lo_raw)
        hi = _coerce_bound_int(hi_raw)
        out[vname] = {"max": hi, "min": lo}
    default_lo = 0 if domain == "uint64" else -16
    default_hi = 16
    for ref in sorted(referenced):
        if ref not in out:
            out[ref] = {"max": default_hi, "min": default_lo}
    return out


def _coerce_bound_int(val: Any) -> int:
    if isinstance(val, str):
        return int(sanitize_text_fail_closed(val, label="bound").strip())
    if is_strict_int(val):
        return int(val)
    raise ValueError("BOUND_MUST_BE_INTEGER")


def format_expr(expr: dict[str, Any]) -> str:
    """Format canonical expression AST identically to Rust format_expr."""
    kind = expr["kind"]
    if kind == "bool":
        return "true" if expr["value"] else "false"
    if kind == "const":
        return str(expr["value"])
    if kind == "var":
        return str(expr["name"])
    if kind == "unary":
        inner = format_expr(expr["arg"])
        return f"(-{inner})" if expr["op"] == "-" else f"(not {inner})"
    return f"({format_expr(expr['left'])} {expr['op']} {format_expr(expr['right'])})"


def expr_node_count(expr: dict[str, Any]) -> int:
    """Count AST nodes inside a normalized expression."""
    kind = expr["kind"]
    if kind in ("bool", "const", "var"):
        return 1
    if kind == "unary":
        return 1 + expr_node_count(expr["arg"])
    return 1 + expr_node_count(expr["left"]) + expr_node_count(expr["right"])


def subst_expr(
    expr: dict[str, Any],
    target: str,
    replacement: dict[str, Any],
) -> dict[str, Any]:
    """Substitute target variable with replacement expression, enforcing MAX_WP_NODES."""
    kind = expr["kind"]
    if kind in ("bool", "const"):
        out = dict(expr)
    elif kind == "var":
        out = replacement if expr["name"] == target else dict(expr)
    elif kind == "unary":
        out = {
            "arg": subst_expr(expr["arg"], target, replacement),
            "kind": "unary",
            "op": expr["op"],
        }
    else:
        out = {
            "kind": "bin",
            "left": subst_expr(expr["left"], target, replacement),
            "op": expr["op"],
            "right": subst_expr(expr["right"], target, replacement),
        }
    if expr_node_count(out) > MAX_WP_NODES:
        raise ValueError("AST_DEPTH_CAP_EXCEEDED")
    return out


class EvalFailureError(Exception):
    """Internal arithmetic or domain safety failure during AST evaluation."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def eval_int(expr: dict[str, Any], env: dict[str, int], domain: str) -> int:
    """Evaluate integer expression under domain overflow and division-by-zero checks."""
    kind = expr["kind"]
    if kind == "const":
        val = int(expr["value"])
        if not check_domain_bounds(domain, val):
            raise EvalFailureError("ARITHMETIC_OVERFLOW")
        return val
    if kind == "var":
        val = int(env.get(str(expr["name"]), 0))
        if not check_domain_bounds(domain, val):
            raise EvalFailureError("ARITHMETIC_OVERFLOW")
        return val
    if kind == "unary" and expr["op"] == "-":
        val = -eval_int(expr["arg"], env, domain)
        if not check_domain_bounds(domain, val):
            raise EvalFailureError("ARITHMETIC_OVERFLOW")
        return val
    if kind == "bin":
        return _eval_bin_int(str(expr["op"]), expr["left"], expr["right"], env, domain)
    raise EvalFailureError("TYPE_MISMATCH_INT")


def _eval_bin_int(
    op: str,
    left: dict[str, Any],
    right: dict[str, Any],
    env: dict[str, int],
    domain: str,
) -> int:
    lv = eval_int(left, env, domain)
    rv = eval_int(right, env, domain)
    if op == "+":
        res = lv + rv
    elif op == "-":
        res = lv - rv
    elif op == "*":
        res = lv * rv
    elif op == "//":
        if rv == 0:
            raise EvalFailureError("DIVISION_BY_ZERO")
        res = lv // rv
    elif op == "%":
        if rv == 0:
            raise EvalFailureError("DIVISION_BY_ZERO")
        res = lv % rv
    else:
        raise EvalFailureError("TYPE_MISMATCH_INT")
    if not check_domain_bounds(domain, res):
        raise EvalFailureError("ARITHMETIC_OVERFLOW")
    return res


def eval_bool(expr: dict[str, Any], env: dict[str, int], domain: str) -> bool:
    """Evaluate boolean expression under domain safety checks."""
    kind = expr["kind"]
    if kind == "bool":
        return bool(expr["value"])
    if kind == "unary" and expr["op"] == "not":
        return not eval_bool(expr["arg"], env, domain)
    if kind == "bin":
        return _eval_bin_bool(str(expr["op"]), expr["left"], expr["right"], env, domain)
    raise EvalFailureError("TYPE_MISMATCH_BOOL")


_CMP_OPS = frozenset({"==", "!=", "<", "<=", ">", ">="})


def _eval_bin_bool(
    op: str,
    left: dict[str, Any],
    right: dict[str, Any],
    env: dict[str, int],
    domain: str,
) -> bool:
    if op in ("and", "or", "implies"):
        return _eval_logic_op(op, left, right, env, domain)
    if op in _CMP_OPS:
        return _cmp_ints(op, eval_int(left, env, domain), eval_int(right, env, domain))
    raise EvalFailureError("TYPE_MISMATCH_BOOL")


def _eval_logic_op(
    op: str,
    left: dict[str, Any],
    right: dict[str, Any],
    env: dict[str, int],
    domain: str,
) -> bool:
    lb = eval_bool(left, env, domain)
    if op == "and":
        return False if not lb else eval_bool(right, env, domain)
    if op == "or":
        return True if lb else eval_bool(right, env, domain)
    return True if not lb else eval_bool(right, env, domain)


def _cmp_ints(op: str, lv: int, rv: int) -> bool:
    if op == "==":
        return lv == rv
    if op == "!=":
        return lv != rv
    if op == "<":
        return lv < rv
    if op == "<=":
        return lv <= rv
    if op == ">":
        return lv > rv
    return lv >= rv


def collect_expr_constants(expr: dict[str, Any], out: set[int]) -> None:
    """Collect all integer constants appearing in an expression AST."""
    kind = expr["kind"]
    if kind == "const":
        out.add(int(expr["value"]))
    elif kind == "unary":
        collect_expr_constants(expr["arg"], out)
    elif kind == "bin":
        collect_expr_constants(expr["left"], out)
        collect_expr_constants(expr["right"], out)


def collect_stmt_constants(stmt: dict[str, Any], out: set[int]) -> None:
    """Collect all integer constants appearing in a statement AST."""
    op = stmt["op"]
    if op == "assign":
        collect_expr_constants(stmt["expr"], out)
    elif op == "assert":
        collect_expr_constants(stmt["cond"], out)
    elif op == "seq":
        for sub in stmt["stmts"]:
            collect_stmt_constants(sub, out)
    elif op == "if":
        collect_expr_constants(stmt["cond"], out)
        collect_stmt_constants(stmt["then"], out)
        collect_stmt_constants(stmt["else"], out)
    elif op == "while":
        collect_expr_constants(stmt["cond"], out)
        if stmt["invariant"] is not None:
            collect_expr_constants(stmt["invariant"], out)
        if stmt["variant"] is not None:
            collect_expr_constants(stmt["variant"], out)
        collect_stmt_constants(stmt["body"], out)


def trim_symmetric(items: list[int], cap: int) -> list[int]:
    """Deterministically retain symmetric head and tail elements up to cap."""
    if len(items) <= cap:
        return list(items)
    half = cap // 2
    return items[:half] + items[len(items) - (cap - half) :]


def _candidate_points_for_interval(
    lo: int,
    hi: int,
    constants: list[int],
    domain: str,
) -> list[int]:
    if hi - lo <= 32:
        return list(range(lo, hi + 1))
    mid = (lo + hi) // 2
    anchors: list[int] = [
        lo, lo + 1, lo + 2,
        hi - 2, hi - 1, hi,
        mid - 1, mid, mid + 1,
        -2, -1, 0, 1, 2,
    ]
    _add_domain_anchors(anchors, constants, domain)
    pts = sorted({p for p in anchors if lo <= p <= hi})
    return trim_symmetric(pts, 48)


def _add_domain_anchors(anchors: list[int], constants: list[int], domain: str) -> None:
    if domain == "int64":
        anchors.extend([INT64_MIN, INT64_MIN + 1, INT64_MAX - 1, INT64_MAX])
        for c in constants:
            anchors.extend([c - 1, c, c + 1, -c - 1, -c, -c + 1])
            if c != 0:
                ca = abs(c)
                qmax = INT64_MAX // ca
                qmin = INT64_MIN // ca
                anchors.extend([
                    INT64_MAX - c,
                    INT64_MAX - c + 1,
                    INT64_MIN - c,
                    INT64_MIN - c - 1,
                    qmax,
                    qmax + 1,
                    qmin,
                    qmin - 1,
                ])
    elif domain == "uint64":
        anchors.extend([0, 1, UINT64_MAX - 1, UINT64_MAX])
        for c in constants:
            anchors.extend([c - 1, c, c + 1, -c - 1, -c, -c + 1])
            if c > 0:
                qmax = UINT64_MAX // c
                anchors.extend([UINT64_MAX - c, UINT64_MAX - c + 1, qmax, qmax + 1])
    else:
        for c in constants:
            anchors.extend([c - 1, c, c + 1, -c - 1, -c, -c + 1])


def build_boundary_envs(
    variables: dict[str, dict[str, int]],
    constants: set[int],
    domain: str,
) -> list[dict[str, int]]:
    """Construct deterministic boundary candidate environments matching Rust 1:1."""
    if not variables:
        return [{}]
    names = sorted(variables.keys())
    sorted_consts = sorted(constants)
    per_var = [
        _candidate_points_for_interval(
            variables[n]["min"], variables[n]["max"], sorted_consts, domain
        )
        for n in names
    ]
    cap = 48
    while _total_product(per_var) > MAX_ENV_BUDGET and cap > 4:
        cap = max(4, cap // 2)
        per_var = [trim_symmetric(pts, cap) for pts in per_var]

    out: list[dict[str, int]] = []
    _cartesian_fill(names, per_var, 0, {}, out)
    return out


def _total_product(lists: list[list[int]]) -> int:
    acc = 1
    for lst in lists:
        acc *= max(1, len(lst))
    return acc


def _cartesian_fill(
    names: list[str],
    lists: list[list[int]],
    idx: int,
    current: dict[str, int],
    out: list[dict[str, int]],
) -> None:
    if len(out) >= MAX_ENV_BUDGET:
        return
    if idx == len(names):
        out.append(dict(current))
        return
    vname = names[idx]
    for val in lists[idx]:
        current[vname] = val
        _cartesian_fill(names, lists, idx + 1, current, out)
        if len(out) >= MAX_ENV_BUDGET:
            break
