"""Command-line interface for code-probatio."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from code_probatio.contracts import MAX_STDIN_BYTES, guard_payload_bytes
from code_probatio.epistemic_ladder import audit_ladder
from code_probatio.mayo_mut import prove_severity
from code_probatio.pipeline import certify_pipeline
from code_probatio.report import render_ascii_report, render_report
from code_probatio.rust_bridge import call_rust_worker, find_worker_binary
from code_probatio.wp_probatio import check_certificate, prove_wp


def _read_bounded_json(path_str: str) -> dict[str, Any]:
    if path_str == "-":
        raw_bytes = sys.stdin.buffer.read(MAX_STDIN_BYTES + 1)
        text = guard_payload_bytes(raw_bytes, label="stdin")
    else:
        path = Path(path_str)
        if path.stat().st_size > MAX_STDIN_BYTES:
            raise ValueError(f"PAYLOAD_TOO_LARGE: {path} exceeds {MAX_STDIN_BYTES} bytes")
        text = guard_payload_bytes(path.read_bytes(), label=str(path))
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("EXPECTED_JSON_OBJECT")
    return data


def _add_common_flags(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument("--json", action="store_true", dest="as_json")
    subparser.add_argument("--no-rust", action="store_true")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="code-probatio",
        description="Weakest-precondition, Deborah Mayo severity, and 5-rung epistemic prover.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_wp = sub.add_parser("prove-wp", help="Verify Pre => wp(S, Post) over bounded ASTs.")
    p_wp.add_argument("spec", help="Path to WP JSON spec or '-' for stdin.")
    _add_common_flags(p_wp)

    p_cert = sub.add_parser("check-certificate", help="Verify a Curry-Howard proof certificate.")
    p_cert.add_argument("certificate", help="Path to certificate JSON or '-' for stdin.")
    _add_common_flags(p_cert)

    p_sev = sub.add_parser("prove-severity", help="Compute Deborah Mayo mutation severity ratio.")
    p_sev.add_argument("spec", help="Path to Mayo JSON spec or '-' for stdin.")
    _add_common_flags(p_sev)

    p_lad = sub.add_parser("audit-ladder", help="Audit 5-rung epistemic call-graph escalation.")
    p_lad.add_argument("spec", help="Path to ladder JSON spec or '-' for stdin.")
    _add_common_flags(p_lad)

    p_pipe = sub.add_parser("certify-pipeline", help="Run unified WP + Mayo + Ladder pipeline.")
    p_pipe.add_argument("bundle", help="Path to pipeline bundle JSON or '-' for stdin.")
    _add_common_flags(p_pipe)

    p_rep = sub.add_parser("render-report", help="Render monochrome ASCII, SVG, or HTML report.")
    p_rep.add_argument("input", help="Path to verification result JSON or '-' for stdin.")
    p_rep.add_argument("--format", choices=("ascii", "svg", "html"), default="ascii", dest="fmt")
    _add_common_flags(p_rep)

    p_doc = sub.add_parser("doctor", help="Report Python and Pure Safe Rust worker health.")
    _add_common_flags(p_doc)
    return parser


def run_doctor(*, use_rust: bool = True) -> dict[str, Any]:
    """Return runtime and Pure Safe Rust worker health telemetry."""
    worker = find_worker_binary()
    ping = call_rust_worker({"cmd": "ping"}) if (use_rust and worker is not None) else None
    ver = sys.version_info
    return {
        "backend_active": "rust" if ping is not None else "python",
        "ok": True,
        "python_version": f"{ver.major}.{ver.minor}.{ver.micro}",
        "rust_worker_available": worker is not None,
        "rust_worker_healthy": ping is not None,
        "rust_worker_path": str(worker) if worker is not None else None,
        "version": "0.1.0",
    }


def _emit_output(result: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(render_ascii_report(result))


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for code-probatio."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    use_rust = not bool(args.no_rust)
    try:
        if args.command == "doctor":
            doc = run_doctor(use_rust=use_rust)
            if args.as_json:
                print(json.dumps(doc, indent=2, sort_keys=True))
            else:
                print(
                    f"code-probatio v0.1.0 | backend={doc['backend_active']} "
                    f"| rust_healthy={doc['rust_worker_healthy']}"
                )
            return 0
        if args.command == "render-report":
            data = _read_bounded_json(args.input)
            rendered = render_report(data, fmt=args.fmt)
            if args.as_json:
                print(json.dumps({"format": args.fmt, "rendered": rendered}, sort_keys=True))
            else:
                print(rendered)
            return 0

        res = _dispatch_verify_command(args.command, args, use_rust=use_rust)
        _emit_output(res, as_json=bool(args.as_json))
        return 0 if res.get("verdict") == "WHITE" else 1
    except (ValueError, KeyError, OSError, json.JSONDecodeError) as exc:
        if getattr(args, "as_json", False):
            print(json.dumps({"error": str(exc), "ok": False}, sort_keys=True))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2


def _dispatch_verify_command(
    command: str,
    args: argparse.Namespace,
    *,
    use_rust: bool,
) -> dict[str, Any]:
    if command == "prove-wp":
        return prove_wp(_read_bounded_json(args.spec), use_rust=use_rust)
    if command == "check-certificate":
        return check_certificate(_read_bounded_json(args.certificate), use_rust=use_rust)
    if command == "prove-severity":
        return prove_severity(_read_bounded_json(args.spec), use_rust=use_rust)
    if command == "audit-ladder":
        return audit_ladder(_read_bounded_json(args.spec), use_rust=use_rust)
    return certify_pipeline(_read_bounded_json(args.bundle), use_rust=use_rust)


if __name__ == "__main__":
    raise SystemExit(main())
