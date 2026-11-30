"""Transparent SSVC-inspired risk prioritization engine."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_PLATFORM_DIR = str(Path(__file__).resolve().parents[1])
if _PLATFORM_DIR not in sys.path:
    sys.path.insert(0, _PLATFORM_DIR)

from analyzer.enrichment import enrich_findings
from analyzer.reachability import analyze_reachability
from analyzer.sbom_parser import parse_sbom
from analyzer.vulnerability_scanner import scan_and_correlate

DECISION_FIX_IMMEDIATELY = "FIX IMMEDIATELY"
DECISION_SCHEDULE = "SCHEDULE REMEDIATION"
DECISION_MONITOR = "MONITOR"
DECISION_NOT_AFFECTED = "NOT AFFECTED"

VALID_DECISIONS = {
    DECISION_FIX_IMMEDIATELY,
    DECISION_SCHEDULE,
    DECISION_MONITOR,
    DECISION_NOT_AFFECTED,
}

DEFAULT_POLICY_PATH = (
    Path(__file__).resolve().parents[2] / "config" / "risk-policy.json"
)


def load_risk_policy(policy_path: str | Path | None = None) -> dict[str, Any]:
    """Load configurable SSVC-inspired thresholds and application context."""
    path = Path(policy_path) if policy_path else DEFAULT_POLICY_PATH
    data = json.loads(path.read_text(encoding="utf-8"))
    return data


def _has_not_affected_technical_proof(finding: dict[str, Any]) -> tuple[bool, str, str]:
    """Check whether technical evidence justifies a VEX 'Not Affected' decision.

    Returns (is_justified, vex_justification_code, explanation).
    Never classifies Unknown reachability as Not Affected.
    """
    reachability = finding.get("reachability_status", "Unknown")
    if reachability == "Unknown" or reachability == "Reachable":
        return False, "", ""

    sym = finding.get("symbol_analysis")
    if isinstance(sym, dict) and sym.get("vulnerable_symbol_referenced") is False:
        observed = ", ".join(sym.get("observed_safe_calls") or []) or "none"
        vuln_syms = ", ".join(sym.get("vulnerable_symbols") or [])
        return (
            True,
            "vulnerable_code_not_in_execute_path",
            (
                f"Source inspection confirmed package is imported only for safe functions "
                f"({observed}); vulnerable symbol(s) [{vuln_syms}] are never referenced. "
                f"({sym.get('rule_applied', '')})"
            ).strip(),
        )

    return False, "", ""


def prioritize_vulnerability(
    finding: dict[str, Any],
    policy: dict[str, Any],
) -> dict[str, Any]:
    """Assign one of four SSVC-inspired decisions with explicit transparent reasons."""
    thresholds = policy.get("thresholds") or {}
    context = policy.get("application_context") or {}

    high_cvss_min = float(thresholds.get("high_cvss_min", 7.0))
    medium_cvss_min = float(thresholds.get("medium_cvss_min", 4.0))
    high_epss_min = float(thresholds.get("high_epss_min", 0.08))
    exposure = str(context.get("exposure", "internet-facing")).lower()
    is_exposed = exposure in {"internet-facing", "public", "external"}

    cvss = finding.get("cvss_score")
    epss = finding.get("epss_score")
    in_kev = finding.get("in_kev") is True
    reachability = finding.get("reachability_status", "Unknown")
    fixed_ver = str(finding.get("fixed_version") or "").strip()

    reasons: list[str] = []
    vex_justified, vex_code, vex_reason = _has_not_affected_technical_proof(finding)

    # 1. Sufficient technical proof -> NOT AFFECTED (never allowed if reachability is Unknown)
    if vex_justified:
        decision = DECISION_NOT_AFFECTED
        reasons.append(vex_reason)
        if in_kev:
            reasons.append(
                "Note: CVE is listed in CISA KEV, but verified symbol-level evidence shows vulnerable code is not executed."
            )
    # 2. CISA KEV -> FIX IMMEDIATELY (when not proven Not Affected)
    elif in_kev:
        decision = DECISION_FIX_IMMEDIATELY
        reasons.append("Confirmed active exploitation: listed in CISA KEV catalog.")
        if reachability == "Reachable":
            reasons.append("Vulnerable component is directly reachable in application source.")
        if is_exposed:
            reasons.append(f"Application exposure is '{exposure}'.")
    # 3. Reachable + Exposed + High/Critical CVSS + High EPSS -> FIX IMMEDIATELY
    elif (
        reachability == "Reachable"
        and is_exposed
        and isinstance(cvss, (int, float))
        and cvss >= high_cvss_min
        and isinstance(epss, (int, float))
        and epss >= high_epss_min
    ):
        decision = DECISION_FIX_IMMEDIATELY
        reasons.append(
            f"Directly reachable component in an {exposure} app with "
            f"CVSS {cvss} (>= {high_cvss_min}) and high EPSS {epss:.4f} (>= {high_epss_min})."
        )
    # 4. Significant severity (or Reachable with >= Medium) -> SCHEDULE REMEDIATION
    elif (isinstance(cvss, (int, float)) and cvss >= high_cvss_min) or (
        reachability == "Reachable"
        and isinstance(cvss, (int, float))
        and cvss >= medium_cvss_min
    ):
        decision = DECISION_SCHEDULE
        if reachability == "Reachable":
            reasons.append(
                f"Component is reachable with CVSS {cvss}, but lacks KEV or high-EPSS urgency indicators."
            )
        elif reachability == "Unknown":
            reasons.append(
                f"Significant severity (CVSS {cvss}) and reachability is Unknown; "
                "cannot assume Not Affected without proof."
            )
        else:
            reasons.append(
                f"High/Critical CVSS ({cvss}) without complete runtime proof of unreachability; "
                "scheduled remediation recommended."
            )
    # 5. Lower-priority findings -> MONITOR
    else:
        decision = DECISION_MONITOR
        reasons.append(
            f"Lower risk profile (CVSS={cvss}, EPSS={epss}, KEV={finding.get('kev_status', 'Unknown')}, "
            f"Reachability={reachability}); monitor for threat changes."
        )

    if fixed_ver:
        reasons.append(f"Fix available: upgrade to version {fixed_ver}.")
    else:
        reasons.append("No fixed version metadata reported by scanner.")

    result = dict(finding)
    result.update(
        {
            "decision": decision,
            "decision_reasons": reasons,
            "decision_summary": " ".join(reasons),
            "application_exposure": exposure,
            "policy_methodology": policy.get("disclaimer"),
            "vex_eligible": decision == DECISION_NOT_AFFECTED,
            "vex_state": "not_affected" if decision == DECISION_NOT_AFFECTED else None,
            "vex_justification": vex_code if decision == DECISION_NOT_AFFECTED else "",
        }
    )
    return result


def prioritize_all(
    findings: list[dict[str, Any]],
    policy_path: str | Path | None = None,
) -> dict[str, Any]:
    """Prioritize all findings and compute summary decision counts."""
    policy = load_risk_policy(policy_path)
    prioritized = [prioritize_vulnerability(f, policy) for f in findings]

    counts = {
        DECISION_FIX_IMMEDIATELY: 0,
        DECISION_SCHEDULE: 0,
        DECISION_MONITOR: 0,
        DECISION_NOT_AFFECTED: 0,
    }
    for item in prioritized:
        counts[item["decision"]] += 1

    return {
        "policy_name": policy.get("policy_name"),
        "policy_disclaimer": policy.get("disclaimer"),
        "application_context": policy.get("application_context"),
        "thresholds": policy.get("thresholds"),
        "decision_counts": counts,
        "findings": prioritized,
    }


if __name__ == "__main__":
    repo_root = Path(__file__).resolve().parents[2]
    sbom_path = repo_root / "reports" / "sbom.cdx.json"
    sbom_data = parse_sbom(sbom_path)

    scan_res = scan_and_correlate(
        project_path=repo_root / "demo-app",
        sbom_path=sbom_path,
        reports_dir=repo_root / "reports",
        use_demo_fallback=True,
    )
    enriched = enrich_findings(scan_res["findings"])
    with_reachability = analyze_reachability(
        enriched, project_path=repo_root / "demo-app", sbom_data=sbom_data
    )
    prioritized = prioritize_all(with_reachability)

    print("Decision summary:", prioritized["decision_counts"])
    for item in prioritized["findings"]:
        print(
            f"  - {item['cve_id']} ({item['component_name']}@{item['component_version']}) | "
            f"Reach={item['reachability_status']} | Decision={item['decision']}\n"
            f"    Reason: {item['decision_summary']}"
        )
