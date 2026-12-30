"""Zero-dependency software-verification epistemology prover."""

from __future__ import annotations

from code_probatio.contracts import (
    MAX_STDIN_BYTES,
    MAX_WIRE_CHARS,
    canonical_json,
    invariant_contract,
    rule_contract,
    seal_receipt,
    sha256_text,
)
from code_probatio.epistemic_ladder import RUNG_ORDER, audit_ladder
from code_probatio.mayo_mut import prove_severity, synth_boundary_witness
from code_probatio.pipeline import certify_pipeline
from code_probatio.report import (
    render_ascii_report,
    render_html_report,
    render_report,
    render_svg_report,
)
from code_probatio.wp_probatio import check_certificate, prove_wp

__version__ = "0.1.0"

__all__ = [
    "MAX_STDIN_BYTES",
    "MAX_WIRE_CHARS",
    "RUNG_ORDER",
    "__version__",
    "audit_ladder",
    "canonical_json",
    "certify_pipeline",
    "check_certificate",
    "invariant_contract",
    "prove_severity",
    "prove_wp",
    "render_ascii_report",
    "render_html_report",
    "render_report",
    "render_svg_report",
    "rule_contract",
    "seal_receipt",
    "sha256_text",
    "synth_boundary_witness",
]
