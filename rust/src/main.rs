#![forbid(unsafe_code)]

mod ast_eval;
mod bigint;
mod json_wire;
mod ladder_engine;
mod mayo_engine;
mod sha256;
mod wp_engine;

use std::collections::BTreeMap;
use std::io::{self, Read};

use json_wire::{JsonParser, JsonVal};
use ladder_engine::audit_ladder_json;
use mayo_engine::{prove_severity_json, synth_witness_json};
use sha256::has_bidi_or_nul;
use wp_engine::{check_certificate_json, prove_wp_json};

const MAX_STDIN_BYTES: usize = 4_194_304;

fn ok_response(result: JsonVal) -> String {
    let mut m = BTreeMap::new();
    m.insert("ok".to_string(), JsonVal::Bool(true));
    m.insert("result".to_string(), result);
    JsonVal::Obj(m).to_canonical_json()
}

fn err_response(msg: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert("error".to_string(), JsonVal::Str(msg.to_string()));
    m.insert("ok".to_string(), JsonVal::Bool(false));
    JsonVal::Obj(m).to_canonical_json()
}

fn run_arg_cmd(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    func: fn(&JsonVal) -> Result<JsonVal, String>,
) -> String {
    let Some(arg) = obj.get(key) else {
        return err_response(&format!("missing {key}"));
    };
    match func(arg) {
        Ok(res) => ok_response(res),
        Err(e) => err_response(&e),
    }
}

fn build_ping_response() -> String {
    let mut res = BTreeMap::new();
    res.insert("protocol".to_string(), JsonVal::Str("json-stdio-v1".to_string()));
    res.insert("version".to_string(), JsonVal::Str("0.1.0".to_string()));
    res.insert("worker".to_string(), JsonVal::Str("code-probatio-worker".to_string()));
    ok_response(JsonVal::Obj(res))
}

fn dispatch(input: &str) -> String {
    if has_bidi_or_nul(input) {
        return err_response("REJECTED_BIDI_OR_NUL");
    }
    let mut parser = JsonParser::new(input);
    let root = match parser.parse_root() {
        Ok(v) => v,
        Err(e) => return err_response(&e),
    };
    let Some(obj) = root.as_obj() else {
        return err_response("expected JSON object");
    };
    dispatch_command(obj.get("cmd").and_then(JsonVal::as_str).unwrap_or(""), obj)
}

fn dispatch_command(cmd: &str, obj: &BTreeMap<String, JsonVal>) -> String {
    match cmd {
        "ping" => build_ping_response(),
        "prove_wp" => run_arg_cmd(obj, "spec", prove_wp_json),
        "check_certificate" => run_arg_cmd(obj, "certificate", check_certificate_json),
        "prove_severity" => run_arg_cmd(obj, "spec", prove_severity_json),
        "synth_boundary_witness" => run_arg_cmd(obj, "spec", synth_witness_json),
        "audit_ladder" => run_arg_cmd(obj, "spec", audit_ladder_json),
        other => err_response(&format!("unknown cmd: {other}")),
    }
}

fn main() {
    let mut buf = Vec::new();
    let mut handle = io::stdin().take((MAX_STDIN_BYTES + 1) as u64);
    if handle.read_to_end(&mut buf).is_err() {
        println!("{}", err_response("STDIN_READ_ERROR"));
        return;
    }
    if buf.len() > MAX_STDIN_BYTES {
        println!("{}", err_response("PAYLOAD_TOO_LARGE"));
        return;
    }
    let Ok(input) = String::from_utf8(buf) else {
        println!("{}", err_response("INVALID_UTF8"));
        return;
    };
    println!("{}", dispatch(&input));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bigint::BigInt;
    use std::str::FromStr;

    #[test]
    fn test_bigint_floor_div_and_mod_matches_python() {
        let pairs = [
            (7, 3, 2, 1),
            (-7, 3, -3, 2),
            (7, -3, -3, -2),
            (-7, -3, 2, -1),
            (-6, 3, -2, 0),
        ];
        for (a, b, eq_q, eq_r) in pairs {
            let ba = BigInt::from_i64(a);
            let bb = BigInt::from_i64(b);
            let qr = ba.div_mod_floor(&bb);
            assert_eq!(qr, Some((BigInt::from_i64(eq_q), BigInt::from_i64(eq_r))));
        }
        let Ok(huge) = BigInt::from_str("1000000000000000000000000000000") else {
            panic!("valid decimal string");
        };
        let prod = huge.mul(&BigInt::from_i64(42));
        assert_eq!(prod.to_string(), "42000000000000000000000000000000");
    }

    #[test]
    fn test_bidi_rejection_and_ping() {
        let ping = dispatch("{\"cmd\":\"ping\"}");
        assert!(ping.contains("\"ok\":true"));
        assert!(ping.contains("code-probatio-worker"));
        let bidi = dispatch("{\"cmd\":\"ping\",\"note\":\"\u{202E}\"}");
        assert!(bidi.contains("REJECTED_BIDI_OR_NUL"));
    }

    #[test]
    fn test_wp_int64_overflow_counterexample() {
        let req = r#"{
            "cmd": "prove_wp",
            "spec": {
                "domain": "int64",
                "variables": {"x": {"min": 0, "max": 9223372036854775807}},
                "pre": {"kind": "bin", "op": ">=", "left": {"kind": "var", "name": "x"}, "right": {"kind": "const", "value": 0}},
                "program": {"op": "assign", "target": "y", "expr": {"kind": "bin", "op": "+", "left": {"kind": "var", "name": "x"}, "right": {"kind": "const", "value": 1}}},
                "post": {"kind": "bin", "op": ">", "left": {"kind": "var", "name": "y"}, "right": {"kind": "var", "name": "x"}}
            }
        }"#;
        let out = dispatch(req);
        assert!(out.contains("\"verdict\":\"BLACK\""));
        assert!(out.contains("ARITHMETIC_OVERFLOW"));
        assert!(out.contains("9223372036854775807"));
    }

    #[test]
    fn test_wp_missing_loop_variant_rejected() {
        let req = r#"{
            "cmd": "prove_wp",
            "spec": {
                "domain": "int64",
                "variables": {"x": {"min": 0, "max": 5}},
                "pre": {"kind": "bool", "value": true},
                "program": {
                    "op": "while",
                    "cond": {"kind": "bin", "op": "<", "left": {"kind": "var", "name": "x"}, "right": {"kind": "const", "value": 5}},
                    "invariant": {"kind": "bin", "op": "<=", "left": {"kind": "var", "name": "x"}, "right": {"kind": "const", "value": 5}},
                    "variant": null,
                    "body": {"op": "assign", "target": "x", "expr": {"kind": "bin", "op": "+", "left": {"kind": "var", "name": "x"}, "right": {"kind": "const", "value": 1}}}
                },
                "post": {"kind": "bool", "value": true}
            }
        }"#;
        let out = dispatch(req);
        assert!(out.contains("MISSING_LOOP_VARIANT"));
    }

    #[test]
    fn test_mayo_equivalent_mutant_pruned() {
        let req = r#"{
            "cmd": "prove_severity",
            "spec": {
                "domain": "int64",
                "variables": {"x": {"min": -3, "max": 3}},
                "pre": {"kind": "bool", "value": true},
                "program": {
                    "op": "if",
                    "cond": {"kind": "bin", "op": "<", "left": {"kind": "var", "name": "x"}, "right": {"kind": "const", "value": 0}},
                    "then": {"op": "assign", "target": "y", "expr": {"kind": "const", "value": 0}},
                    "else": {"op": "assign", "target": "y", "expr": {"kind": "var", "name": "x"}}
                },
                "output_vars": ["y"],
                "test_suite": [{"x": -1}, {"x": 1}],
                "min_severity_num": 1,
                "min_severity_den": 1,
                "step_cap": 200,
                "mutant_budget": 64,
                "include_off_by_one": true
            }
        }"#;
        let out = dispatch(req);
        assert!(out.contains("\"verdict\":\"WHITE\""));
        assert!(out.contains("\"equivalent_pruned\":2"));
        assert!(out.contains("\"severity_ratio\":\"1/1\""));
    }

    #[test]
    fn test_ladder_weakest_link_and_self_claim() {
        let sha = "a".repeat(64);
        let req = format!(
            r#"{{
                "cmd": "audit_ladder",
                "spec": {{
                    "nodes": [
                        {{
                            "id": "caller_fn",
                            "required_rung": "R3_SEVERE_CORROBORATION",
                            "evidence": {{"wp_verdict": "WHITE", "wp_receipt_sha256": "{sha}", "termination_verified": true}}
                        }},
                        {{
                            "id": "raw_callee",
                            "evidence": {{"has_assertions": false}}
                        }}
                    ],
                    "edges": [{{"caller": "caller_fn", "callee": "raw_callee", "guarded": false}}]
                }}
            }}"#
        );
        let out = dispatch(&req);
        assert!(out.contains("\"verdict\":\"BLACK\""));
        assert!(out.contains("caller_fn [R4_DEDUCTIVE_PROOF] -> raw_callee [R0_HEARSAY]"));
    }
}
