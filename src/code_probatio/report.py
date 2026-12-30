"""Stark monochrome (#000000 / #FFFFFF) deterministic ASCII, SVG, and HTML report renderer."""

from __future__ import annotations

import html
from typing import Any


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _extract_summary_rows(result: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = [("Verdict", str(result.get("verdict", "BLACK")))]
    if "achieved_rung" in result:
        rows.extend([
            ("Focal Node", str(result.get("focal_node_id", "-"))),
            ("Achieved Rung", str(result.get("achieved_rung", "-"))),
            ("Required Rung", str(result.get("required_rung", "-"))),
        ])
    _append_wp_rows(result, rows)
    _append_mayo_rows(result, rows)
    _append_ladder_rows(result, rows)
    rows.append(("Receipt SHA-256", str(result.get("receipt_sha256", "-"))))
    return rows


def _append_wp_rows(result: dict[str, Any], rows: list[tuple[str, str]]) -> None:
    if isinstance(result.get("wp_probatio"), dict):
        wp = result["wp_probatio"]
        rows.append(("WP Verdict", str(wp.get("verdict", "-"))))
        if wp.get("failure_code"):
            rows.append(("WP Failure", str(wp["failure_code"])))
    elif "wp_formula" in result:
        rows.append(("Domain", str(result.get("domain", "int64"))))
        rows.append(("Obligations", f"{result.get('obligations_total', 0)}"))
        if result.get("failure_code"):
            rows.append(("Failure Code", str(result["failure_code"])))
        if result.get("counterexample") is not None:
            rows.append(("Counterexample x*", str(result["counterexample"])))


def _append_mayo_rows(result: dict[str, Any], rows: list[tuple[str, str]]) -> None:
    src = result["mayo_severity"] if isinstance(result.get("mayo_severity"), dict) else result
    if "severity_ratio" in src:
        rows.append(("Mayo Severity SEV", str(src.get("severity_ratio", "-"))))
        rows.append(("Equivalent Pruned", str(src.get("equivalent_pruned", 0))))


def _append_ladder_rows(result: dict[str, Any], rows: list[tuple[str, str]]) -> None:
    src = result["epistemic_ladder"] if isinstance(result.get("epistemic_ladder"), dict) else result
    if "min_effective_rung" in result:
        rows.append(("Min Effective Rung", str(result["min_effective_rung"])))
    if src.get("weakest_link_chain"):
        rows.append(("Weakest-Link Chain", str(src["weakest_link_chain"])))


def render_ascii_report(result: dict[str, Any]) -> str:
    """Render a deterministic monochrome ASCII verification certificate."""
    rows = _extract_summary_rows(result)
    border = "+" + ("-" * 76) + "+"
    lines = [
        border,
        "| CODE-PROBATIO VERIFICATION CERTIFICATE" + (" " * 37) + "|",
        border,
    ]
    for key, val in rows:
        entry = f"| {key:<22}: {val}"
        if len(entry) > 77:
            entry = entry[:74] + "..."
        lines.append(f"{entry:<77}|")
    lines.append(border)
    return "\n".join(lines)


def render_svg_report(result: dict[str, Any]) -> str:
    """Render a standalone monochrome (#000000 / #FFFFFF) SVG audit certificate."""
    rows = _extract_summary_rows(result)
    verdict = str(result.get("verdict", "BLACK"))
    height = 110 + len(rows) * 28
    badge_bg = "#FFFFFF" if verdict == "WHITE" else "#000000"
    badge_fg = "#000000" if verdict == "WHITE" else "#FFFFFF"

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="760" height="{height}" '
        f'viewBox="0 0 760 {height}">',
        f'  <rect x="1" y="1" width="758" height="{height - 2}" '
        'fill="#FFFFFF" stroke="#000000" stroke-width="2"/>',
        '  <rect x="1" y="1" width="758" height="54" fill="#000000"/>',
        '  <text x="20" y="34" fill="#FFFFFF" font-family="monospace" '
        'font-size="16" font-weight="bold">CODE-PROBATIO AUDIT CERTIFICATE</text>',
        f'  <rect x="620" y="13" width="120" height="30" '
        f'fill="{badge_bg}" stroke="#FFFFFF" stroke-width="1.5"/>',
        f'  <text x="680" y="33" fill="{badge_fg}" font-family="monospace" '
        f'font-size="14" font-weight="bold" text-anchor="middle">{_esc(verdict)}</text>',
    ]
    y_pos = 84
    for key, val in rows:
        clipped = val if len(val) <= 64 else (val[:61] + "...")
        parts.append(
            f'  <text x="20" y="{y_pos}" fill="#000000" font-family="monospace" '
            f'font-size="13">{_esc(key)}: {_esc(clipped)}</text>'
        )
        y_pos += 28
    parts.append("</svg>")
    return "\n".join(parts)


def render_html_report(result: dict[str, Any]) -> str:
    """Render a standalone monochrome (#000000 / #FFFFFF) HTML audit certificate."""
    rows = _extract_summary_rows(result)
    svg = render_svg_report(result)
    tr_lines = [
        f"        <tr><th>{_esc(k)}</th><td><code>{_esc(v)}</code></td></tr>"
        for k, v in rows
    ]
    table_body = "\n".join(tr_lines)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        "  <title>code-probatio Verification Certificate</title>\n"
        "  <style>\n"
        "    body { background: #FFFFFF; color: #000000; font-family: monospace; margin: 24px; }\n"
        "    .frame { border: 2px solid #000000; padding: 16px; max-width: 800px; }\n"
        "    table { border-collapse: collapse; width: 100%; margin-top: 16px; }\n"
        "    th, td { border: 1px solid #000000; padding: 8px; text-align: left; }\n"
        "    th { background: #000000; color: #FFFFFF; width: 220px; }\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        '  <div class="frame">\n'
        f"{svg}\n"
        "    <table>\n"
        f"{table_body}\n"
        "    </table>\n"
        "  </div>\n"
        "</body>\n"
        "</html>"
    )


def render_report(result: dict[str, Any], *, fmt: str = "ascii") -> str:
    """Render verification output as deterministic ASCII, SVG, or HTML."""
    mode = fmt.strip().lower()
    if mode == "ascii":
        return render_ascii_report(result)
    if mode == "svg":
        return render_svg_report(result)
    if mode == "html":
        return render_html_report(result)
    raise ValueError(f"UNSUPPORTED_REPORT_FORMAT: {fmt}")
