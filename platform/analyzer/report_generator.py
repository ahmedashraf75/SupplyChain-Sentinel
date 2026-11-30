"""Generates prioritized JSON, HTML summary reports, and full analysis pipeline runs."""

from __future__ import annotations

import html
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_PLATFORM_DIR = str(Path(__file__).resolve().parents[1])
if _PLATFORM_DIR not in sys.path:
    sys.path.insert(0, _PLATFORM_DIR)

from analyzer.enrichment import enrich_findings, save_enriched_report
from analyzer.reachability import STATIC_ANALYSIS_LIMITATION, analyze_reachability
from analyzer.risk_engine import prioritize_all
from analyzer.sbom_parser import generate_sbom, parse_sbom
from analyzer.vex_generator import generate_vex_document, save_vex_report
from analyzer.vulnerability_scanner import scan_and_correlate


def build_summary_table(prioritized_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build the standardized prioritized table rows."""
    rows: list[dict[str, Any]] = []
    for item in prioritized_findings:
        comp = f"{item.get('component_name', 'unknown')}@{item.get('component_version', 'unknown')}"
        cvss_val = item.get("cvss_score")
        cvss_str = (
            f"{cvss_val} ({item.get('cvss_severity', 'UNKNOWN')})"
            if cvss_val is not None
            else item.get("cvss_severity", "UNKNOWN")
        )
        epss_val = item.get("epss_score")
        epss_str = (
            f"{epss_val:.4f}"
            if isinstance(epss_val, (int, float))
            else str(item.get("epss_status", "Unavailable"))
        )
        rows.append(
            {
                "CVE": item.get("cve_id", ""),
                "Component": comp,
                "CVSS": cvss_str,
                "EPSS": epss_str,
                "KEV": item.get("kev_status", "Unavailable"),
                "Reachability": item.get("reachability_status", "Unknown"),
                "Decision": item.get("decision", ""),
                "Reason": item.get("decision_summary", ""),
            }
        )
    return rows


def save_prioritized_report(
    prioritized_result: dict[str, Any],
    sbom_data: dict[str, Any],
    scan_meta: dict[str, Any],
    output_path: str | Path,
) -> Path:
    """Write prioritized-report.json with metadata, summary table, and full findings."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    findings = prioritized_result.get("findings") or []

    payload = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "data_source": scan_meta.get("source", "unknown"),
        "is_simulated": bool(scan_meta.get("is_simulated", False)),
        "fallback_reason": scan_meta.get("fallback_reason", ""),
        "policy_name": prioritized_result.get("policy_name"),
        "policy_disclaimer": prioritized_result.get("policy_disclaimer"),
        "application_context": prioritized_result.get("application_context"),
        "thresholds": prioritized_result.get("thresholds"),
        "sbom_summary": {
            "bom_format": sbom_data.get("bom_format"),
            "spec_version": sbom_data.get("spec_version"),
            "total_components": sbom_data.get("total_components", 0),
            "direct_dependencies_count": len(sbom_data.get("direct_dependencies") or []),
        },
        "decision_counts": prioritized_result.get("decision_counts", {}),
        "summary_table": build_summary_table(findings),
        "findings": findings,
    }
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out


def _decision_badge_class(decision: str) -> str:
    return {
        "FIX IMMEDIATELY": "badge-critical",
        "SCHEDULE REMEDIATION": "badge-high",
        "MONITOR": "badge-medium",
        "NOT AFFECTED": "badge-safe",
    }.get(decision, "badge-neutral")


def generate_html_report(
    prioritized_report: dict[str, Any],
    vex_doc: dict[str, Any],
    output_path: str | Path,
) -> Path:
    """Render a standalone, printable HTML summary report."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    counts = prioritized_report.get("decision_counts") or {}
    sbom_summary = prioritized_report.get("sbom_summary") or {}
    rows = prioritized_report.get("summary_table") or []
    is_sim = prioritized_report.get("is_simulated", False)

    banner_text = (
        "DEMONSTRATION MODE — Contains sample scanner/demonstration fixtures (not live OWASP Dependency-Check results)."
        if is_sim
        else "LIVE SCANNER MODE — Generated from OWASP Dependency-Check and live intelligence."
    )
    banner_class = "banner-sim" if is_sim else "banner-live"

    table_rows_html = []
    for row in rows:
        badge_cls = _decision_badge_class(row["Decision"])
        table_rows_html.append(
            "<tr>"
            f"<td><code>{html.escape(str(row['CVE']))}</code></td>"
            f"<td>{html.escape(str(row['Component']))}</td>"
            f"<td>{html.escape(str(row['CVSS']))}</td>"
            f"<td>{html.escape(str(row['EPSS']))}</td>"
            f"<td>{html.escape(str(row['KEV']))}</td>"
            f"<td>{html.escape(str(row['Reachability']))}</td>"
            f"<td><span class='badge {badge_cls}'>{html.escape(str(row['Decision']))}</span></td>"
            f"<td>{html.escape(str(row['Reason']))}</td>"
            "</tr>"
        )

    vex_vulns = vex_doc.get("vulnerabilities") or []
    vex_items_html = "".join(
        f"<li><code>{html.escape(v['id'])}</code> &rarr; "
        f"<strong>{html.escape(v['analysis']['state'])}</strong> "
        f"({html.escape(v['analysis']['justification'])}): "
        f"{html.escape(v['analysis']['detail'])}</li>"
        for v in vex_vulns
    ) or "<li>No vulnerabilities met strict evidence requirements for VEX Not Affected.</li>"

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SupplyChain Sentinel — Vulnerability Risk Report</title>
  <style>
    body {{ font-family: Segoe UI, Arial, sans-serif; background: #0d1117; color: #e6edf3; margin: 0; padding: 28px; }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    h1, h2 {{ color: #58a6ff; margin-bottom: 8px; }}
    .meta {{ color: #8b949e; font-size: 0.9rem; margin-bottom: 18px; }}
    .banner {{ padding: 12px 16px; border-radius: 8px; margin-bottom: 20px; font-weight: 600; }}
    .banner-sim {{ background: rgba(210, 153, 34, 0.15); border: 1px solid #d29922; color: #f2cc60; }}
    .banner-live {{ background: rgba(46, 160, 67, 0.15); border: 1px solid #2ea043; color: #56d364; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 24px; }}
    .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 14px; }}
    .card-label {{ color: #8b949e; font-size: 0.8rem; text-transform: uppercase; }}
    .card-value {{ font-size: 1.7rem; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #21262d; font-size: 0.88rem; vertical-align: top; }}
    th {{ background: #1f2630; color: #79c0ff; }}
    .badge {{ display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; white-space: nowrap; }}
    .badge-critical {{ background: #da3633; color: #fff; }}
    .badge-high {{ background: #d29922; color: #0d1117; }}
    .badge-medium {{ background: #388bfd; color: #fff; }}
    .badge-safe {{ background: #2ea043; color: #fff; }}
    .badge-neutral {{ background: #6e7681; color: #fff; }}
    .note-box {{ background: #161b22; border-left: 4px solid #58a6ff; padding: 12px 16px; margin-top: 20px; color: #c9d1d9; font-size: 0.9rem; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>SupplyChain Sentinel — Vulnerability Risk Report</h1>
    <div class="meta">
      Generated: {html.escape(str(prioritized_report.get('generated_at', '')))} |
      SBOM: {html.escape(str(sbom_summary.get('bom_format', 'CycloneDX')))} v{html.escape(str(sbom_summary.get('spec_version', '')))}
      ({sbom_summary.get('total_components', 0)} components)
    </div>
    <div class="banner {banner_class}">{html.escape(banner_text)}</div>

    <div class="cards">
      <div class="card"><div class="card-label">Components</div><div class="card-value">{sbom_summary.get('total_components', 0)}</div></div>
      <div class="card"><div class="card-label">Vulnerabilities</div><div class="card-value">{len(rows)}</div></div>
      <div class="card"><div class="card-label">Fix Immediately</div><div class="card-value">{counts.get('FIX IMMEDIATELY', 0)}</div></div>
      <div class="card"><div class="card-label">Schedule</div><div class="card-value">{counts.get('SCHEDULE REMEDIATION', 0)}</div></div>
      <div class="card"><div class="card-label">Monitor</div><div class="card-value">{counts.get('MONITOR', 0)}</div></div>
      <div class="card"><div class="card-label">Not Affected (VEX)</div><div class="card-value">{counts.get('NOT AFFECTED', 0)}</div></div>
    </div>

    <h2>Prioritized Vulnerabilities</h2>
    <table>
      <thead>
        <tr>
          <th>CVE</th><th>Component</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Reachability</th><th>Decision</th><th>Reason</th>
        </tr>
      </thead>
      <tbody>
        {''.join(table_rows_html)}
      </tbody>
    </table>

    <h2>CycloneDX VEX Summary (Not Affected Statements)</h2>
    <ul>{vex_items_html}</ul>

    <div class="note-box">
      <strong>Methodology &amp; Limitations:</strong>
      {html.escape(str(prioritized_report.get('policy_disclaimer', '')))}
      <br />
      <strong>Static Reachability Note:</strong> {html.escape(STATIC_ANALYSIS_LIMITATION)}
    </div>
  </div>
</body>
</html>
"""
    out.write_text(html_content, encoding="utf-8")
    return out


def run_full_pipeline(
    project_path: str | Path,
    reports_dir: str | Path,
    mode: str = "auto",
    regenerate_sbom: bool = True,
) -> dict[str, Any]:
    """Run the end-to-end SupplyChain Sentinel pipeline and emit all 6 report files.

    mode:
      - 'auto': real cdxgen SBOM + real Dependency-Check if available else demo scanner fixture + live EPSS/KEV.
      - 'showcase': offline-safe 4-decision showcase (includes a KEV example) clearly marked simulated.
    """
    repo_root = Path(__file__).resolve().parents[2]
    reports_out = Path(reports_dir)
    reports_out.mkdir(parents=True, exist_ok=True)
    sbom_path = reports_out / "sbom.cdx.json"

    if regenerate_sbom or not sbom_path.exists():
        generate_sbom(project_path, sbom_path)
    sbom_data = parse_sbom(sbom_path)

    if mode == "showcase":
        showcase_path = repo_root / "sample-data" / "demo-showcase.json"
        showcase = json.loads(showcase_path.read_text(encoding="utf-8"))
        enriched = showcase["vulnerabilities"]
        scan_meta = {
            "source": "offline_demonstration_showcase",
            "is_simulated": True,
            "fallback_reason": "User selected offline 4-decision demonstration showcase.",
        }
        # Mirror showcase scanner snapshot to reports/dependency-check-report.json
        (reports_out / "dependency-check-report.json").write_text(
            json.dumps(
                {
                    "_sentinel_metadata": scan_meta,
                    "vulnerabilities": enriched,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    else:
        scan_res = scan_and_correlate(
            project_path=project_path,
            sbom_path=sbom_path,
            reports_dir=reports_out,
            use_demo_fallback=True,
        )
        scan_meta = {
            "source": scan_res["source"],
            "is_simulated": scan_res["is_simulated"],
            "fallback_reason": scan_res["fallback_reason"],
        }
        enriched = enrich_findings(scan_res["findings"])

    save_enriched_report(
        enriched,
        reports_out / "enriched-vulnerabilities.json",
        scan_metadata=scan_meta,
    )

    with_reachability = analyze_reachability(
        enriched, project_path=project_path, sbom_data=sbom_data
    )
    prioritized_result = prioritize_all(with_reachability)
    prioritized_path = save_prioritized_report(
        prioritized_result,
        sbom_data=sbom_data,
        scan_meta=scan_meta,
        output_path=reports_out / "prioritized-report.json",
    )
    prioritized_payload = json.loads(prioritized_path.read_text(encoding="utf-8"))

    vex_doc = generate_vex_document(prioritized_result["findings"], sbom_data=sbom_data)
    vex_path = save_vex_report(vex_doc, reports_out / "vex-report.json")
    html_path = generate_html_report(
        prioritized_payload, vex_doc, reports_out / "summary-report.html"
    )

    return {
        "sbom": sbom_data,
        "prioritized_report": prioritized_payload,
        "vex_report": vex_doc,
        "files": {
            "sbom": str(sbom_path),
            "dependency_check": str(reports_out / "dependency-check-report.json"),
            "enriched": str(reports_out / "enriched-vulnerabilities.json"),
            "prioritized": str(prioritized_path),
            "vex": str(vex_path),
            "html": str(html_path),
        },
    }


if __name__ == "__main__":
    repo_root = Path(__file__).resolve().parents[2]
    res = run_full_pipeline(
        project_path=repo_root / "demo-app",
        reports_dir=repo_root / "reports",
        mode="auto",
        regenerate_sbom=False,
    )
    print("Generated report files:")
    for name, path in res["files"].items():
        print(f"  - {name}: {path}")
    print("Decisions:", res["prioritized_report"]["decision_counts"])
    print("VEX Not Affected count:", len(res["vex_report"]["vulnerabilities"]))
