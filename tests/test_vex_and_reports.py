"""Unit tests for CycloneDX VEX generation, validation, and report generation."""

import json
from pathlib import Path

import pytest

from analyzer.report_generator import (
    build_summary_table,
    generate_html_report,
    save_prioritized_report,
)
from analyzer.vex_generator import (
    VEXError,
    generate_vex_document,
    save_vex_report,
    validate_vex_document,
)


def test_vex_only_includes_justified_not_affected() -> None:
    findings = [
        {
            "cve_id": "CVE-2021-3749",
            "component_name": "axios",
            "component_version": "0.21.1",
            "bom_ref": "pkg:npm/axios@0.21.1",
            "decision": "FIX IMMEDIATELY",
            "decision_summary": "Reachable high risk.",
            "vex_eligible": False,
            "vex_justification": "",
        },
        {
            "cve_id": "CVE-2021-23337",
            "component_name": "lodash",
            "component_version": "4.17.20",
            "bom_ref": "pkg:npm/lodash@4.17.20",
            "decision": "NOT AFFECTED",
            "decision_summary": "Only _.pick is used; _.template is unused.",
            "reachability_evidence": ["Direct import in src/utils.js:1"],
            "vex_eligible": True,
            "vex_justification": "code_not_reachable",
            "description": "Command injection via template.",
        },
        {
            # Missing justification -> must be excluded from VEX
            "cve_id": "CVE-2021-9999",
            "component_name": "fake",
            "component_version": "1.0.0",
            "decision": "NOT AFFECTED",
            "decision_summary": "Weak claim",
            "vex_eligible": True,
            "vex_justification": "",
        },
    ]

    vex = generate_vex_document(
        findings,
        sbom_data={"root_component": {"name": "demo-app", "version": "1.0.0", "bom_ref": "demo"}},
    )

    assert vex["bomFormat"] == "CycloneDX"
    assert len(vex["vulnerabilities"]) == 1
    entry = vex["vulnerabilities"][0]
    assert entry["id"] == "CVE-2021-23337"
    assert entry["analysis"]["state"] == "not_affected"
    assert entry["analysis"]["justification"] == "code_not_reachable"
    assert "Evidence:" in entry["analysis"]["detail"]


def test_vex_validation_rejects_missing_evidence() -> None:
    bad_vex = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
        "vulnerabilities": [
            {
                "id": "CVE-2021-23337",
                "affects": [{"ref": "pkg:npm/lodash@4.17.20"}],
                "analysis": {"state": "not_affected", "justification": "code_not_reachable", "detail": ""},
            }
        ],
    }
    with pytest.raises(VEXError, match="missing supporting evidence"):
        validate_vex_document(bad_vex)


def test_prioritized_json_and_html_reports(tmp_path: Path) -> None:
    findings = [
        {
            "cve_id": "CVE-2021-3749",
            "component_name": "axios",
            "component_version": "0.21.1",
            "bom_ref": "pkg:npm/axios@0.21.1",
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
            "epss_score": 0.0852,
            "kev_status": "Not Listed",
            "reachability_status": "Reachable",
            "decision": "FIX IMMEDIATELY",
            "decision_summary": "Reachable in internet-facing API.",
            "vex_eligible": False,
        },
        {
            "cve_id": "CVE-2021-23337",
            "component_name": "lodash",
            "component_version": "4.17.20",
            "bom_ref": "pkg:npm/lodash@4.17.20",
            "cvss_score": 7.2,
            "cvss_severity": "HIGH",
            "epss_score": 0.2061,
            "kev_status": "Not Listed",
            "reachability_status": "Not demonstrated as reachable",
            "decision": "NOT AFFECTED",
            "decision_summary": "_.template not called.",
            "vex_eligible": True,
            "vex_justification": "code_not_reachable",
        },
    ]
    rows = build_summary_table(findings)
    assert list(rows[0].keys()) == [
        "CVE",
        "Component",
        "CVSS",
        "EPSS",
        "KEV",
        "Reachability",
        "Decision",
        "Reason",
    ]

    prioritized_path = save_prioritized_report(
        {
            "policy_name": "Test Policy",
            "policy_disclaimer": "Custom SSVC-inspired rules.",
            "decision_counts": {"FIX IMMEDIATELY": 1, "SCHEDULE REMEDIATION": 0, "MONITOR": 0, "NOT AFFECTED": 1},
            "findings": findings,
        },
        sbom_data={"bom_format": "CycloneDX", "spec_version": "1.7", "total_components": 55},
        scan_meta={"source": "demonstration_fixture", "is_simulated": True},
        output_path=tmp_path / "prioritized-report.json",
    )
    report_data = json.loads(prioritized_path.read_text(encoding="utf-8"))
    assert report_data["is_simulated"] is True
    assert len(report_data["summary_table"]) == 2

    vex_doc = generate_vex_document(findings)
    save_vex_report(vex_doc, tmp_path / "vex-report.json")
    html_path = generate_html_report(report_data, vex_doc, tmp_path / "summary-report.html")
    html_text = html_path.read_text(encoding="utf-8")
    assert "CVE-2021-3749" in html_text
    assert "DEMONSTRATION MODE" in html_text
    assert "code_not_reachable" in html_text
