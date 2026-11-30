"""Enriches vulnerability findings with CVSS metadata, EPSS scores, and CISA KEV status."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_PLATFORM_DIR = str(Path(__file__).resolve().parents[1])
if _PLATFORM_DIR not in sys.path:
    sys.path.insert(0, _PLATFORM_DIR)

from analyzer.epss_client import EPSSClient
from analyzer.kev_client import KEVClient
from analyzer.vulnerability_scanner import scan_and_correlate

CVSS_EXPLANATION = (
    "CVSS measures the technical severity of a vulnerability (0.0 to 10.0), "
    "not its real-world exploitation probability."
)


def classify_cvss_severity(score: float | None, existing: str = "UNKNOWN") -> str:
    """Classify CVSS v3 score into standard severity bands."""
    if score is None:
        return (existing or "UNKNOWN").upper()
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def enrich_findings(
    findings: list[dict[str, Any]],
    epss_client: EPSSClient | None = None,
    kev_client: KEVClient | None = None,
) -> list[dict[str, Any]]:
    """Enrich normalized findings with CVSS explanation, EPSS, and CISA KEV data."""
    epss = epss_client or EPSSClient()
    kev = kev_client or KEVClient()

    cves = [str(f.get("cve_id") or "").upper() for f in findings if f.get("cve_id")]
    epss_map = epss.get_epss_batch(cves)
    kev_catalog = kev.load_catalog()

    enriched_list: list[dict[str, Any]] = []
    for item in findings:
        cve = str(item.get("cve_id") or "").upper()
        epss_info = epss_map.get(cve, {})
        kev_info = kev.check_cve(cve, catalog=kev_catalog)

        score = item.get("cvss_score")
        severity = classify_cvss_severity(score, item.get("cvss_severity", "UNKNOWN"))

        record = dict(item)
        record.update(
            {
                "cvss_score": score,
                "cvss_severity": severity,
                "cvss_explanation": CVSS_EXPLANATION,
                "epss_score": epss_info.get("epss_score"),
                "epss_percentile": epss_info.get("epss_percentile"),
                "epss_date": epss_info.get("epss_date"),
                "epss_status": epss_info.get("epss_status", "Unavailable"),
                "epss_source": epss_info.get("source", "unavailable"),
                "epss_explanation": epss_info.get("explanation", ""),
                "in_kev": kev_info.get("in_kev"),
                "kev_status": kev_info.get("kev_status", "Unavailable"),
                "kev_metadata": kev_info.get("kev_metadata", {}),
                "kev_source": kev_info.get("source", "unavailable"),
                "kev_explanation": kev_info.get("explanation", ""),
            }
        )
        enriched_list.append(record)

    return enriched_list


def save_enriched_report(
    enriched_findings: list[dict[str, Any]],
    output_path: str | Path,
    scan_metadata: dict[str, Any] | None = None,
) -> Path:
    """Save enriched vulnerability findings to JSON."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "metadata": scan_metadata or {},
        "total_vulnerabilities": len(enriched_findings),
        "vulnerabilities": enriched_findings,
    }
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    repo_root = Path(__file__).resolve().parents[2]
    scan_res = scan_and_correlate(
        project_path=repo_root / "demo-app",
        sbom_path=repo_root / "reports" / "sbom.cdx.json",
        reports_dir=repo_root / "reports",
        use_demo_fallback=True,
    )
    enriched = enrich_findings(scan_res["findings"])
    out_file = save_enriched_report(
        enriched,
        repo_root / "reports" / "enriched-vulnerabilities.json",
        scan_metadata={
            "source": scan_res["source"],
            "is_simulated": scan_res["is_simulated"],
        },
    )
    print(f"Saved enriched report to {out_file}")
    for v in enriched:
        epss_txt = (
            f"{v['epss_score']:.4f}" if isinstance(v["epss_score"], float) else v["epss_status"]
        )
        print(
            f"  - {v['cve_id']} ({v['component_name']}@{v['component_version']}): "
            f"CVSS={v['cvss_score']} {v['cvss_severity']} | "
            f"EPSS={epss_txt} ({v['epss_source']}) | "
            f"KEV={v['kev_status']} ({v['kev_source']})"
        )
