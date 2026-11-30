"""Deterministic unit tests for reachability analysis and SSVC-inspired risk prioritization."""

from pathlib import Path

from analyzer.reachability import analyze_reachability
from analyzer.risk_engine import (
    DECISION_FIX_IMMEDIATELY,
    DECISION_MONITOR,
    DECISION_NOT_AFFECTED,
    DECISION_SCHEDULE,
    load_risk_policy,
    prioritize_vulnerability,
)


def test_reachability_states_and_evidence(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.js").write_text(
        "const axios = require('axios');\n"
        "const _ = require('lodash');\n"
        "_.pick({a: 1}, ['a']);\n",
        encoding="utf-8",
    )

    sbom_data = {
        "root_component": {"bom_ref": "app"},
        "components": [
            {"name": "axios", "bom_ref": "pkg:npm/axios@0.21.1"},
            {"name": "lodash", "bom_ref": "pkg:npm/lodash@4.17.20"},
            {"name": "qs", "bom_ref": "pkg:npm/qs@6.7.0"},
            {"name": "minimist", "bom_ref": "pkg:npm/minimist@1.2.5"},
        ],
        "dependency_graph": {
            "app": ["pkg:npm/axios@0.21.1", "pkg:npm/lodash@4.17.20"],
            "pkg:npm/axios@0.21.1": ["pkg:npm/qs@6.7.0"],
        },
    }

    findings = [
        {"cve_id": "CVE-2021-3749", "component_name": "axios", "bom_ref": "pkg:npm/axios@0.21.1", "sbom_matched": True},
        {"cve_id": "CVE-2021-23337", "component_name": "lodash", "bom_ref": "pkg:npm/lodash@4.17.20", "sbom_matched": True},
        {"cve_id": "CVE-2022-24999", "component_name": "qs", "bom_ref": "pkg:npm/qs@6.7.0", "sbom_matched": True},
        {"cve_id": "CVE-2021-44906", "component_name": "minimist", "bom_ref": "pkg:npm/minimist@1.2.5", "sbom_matched": True},
    ]

    analyzed = analyze_reachability(findings, project_path=tmp_path, sbom_data=sbom_data)

    assert analyzed[0]["reachability_status"] == "Reachable"
    assert analyzed[0]["reachability_evidence_type"] == "direct_evidence"

    assert analyzed[1]["reachability_status"] == "Not demonstrated as reachable"
    assert analyzed[1]["symbol_analysis"]["vulnerable_symbol_referenced"] is False

    assert analyzed[2]["reachability_status"] == "Unknown"
    assert analyzed[2]["reachability_evidence_type"] == "heuristic"

    assert analyzed[3]["reachability_status"] == "Not demonstrated as reachable"
    assert analyzed[3]["reachability_evidence_type"] == "heuristic"


def test_risk_engine_all_four_decisions() -> None:
    policy = load_risk_policy()

    # 1a. FIX IMMEDIATELY via CISA KEV
    kev_hit = prioritize_vulnerability(
        {
            "cve_id": "CVE-2025-55182",
            "cvss_score": 8.0,
            "epss_score": 0.02,
            "in_kev": True,
            "kev_status": "Listed",
            "reachability_status": "Reachable",
        },
        policy,
    )
    assert kev_hit["decision"] == DECISION_FIX_IMMEDIATELY

    # 1b. FIX IMMEDIATELY via Reachable + High CVSS + High EPSS + internet-facing
    urgent_epss = prioritize_vulnerability(
        {
            "cve_id": "CVE-2021-3749",
            "cvss_score": 7.5,
            "epss_score": 0.12,
            "in_kev": False,
            "kev_status": "Not Listed",
            "reachability_status": "Reachable",
        },
        policy,
    )
    assert urgent_epss["decision"] == DECISION_FIX_IMMEDIATELY

    # 2. SCHEDULE REMEDIATION
    scheduled = prioritize_vulnerability(
        {
            "cve_id": "CVE-2022-24999",
            "cvss_score": 7.5,
            "epss_score": 0.03,
            "in_kev": False,
            "kev_status": "Not Listed",
            "reachability_status": "Unknown",
        },
        policy,
    )
    assert scheduled["decision"] == DECISION_SCHEDULE

    # 3. MONITOR
    monitored = prioritize_vulnerability(
        {
            "cve_id": "CVE-2017-20162",
            "cvss_score": 5.3,
            "epss_score": 0.01,
            "in_kev": False,
            "kev_status": "Not Listed",
            "reachability_status": "Unknown",
        },
        policy,
    )
    assert monitored["decision"] == DECISION_MONITOR

    # 4. NOT AFFECTED (with technical symbol proof)
    not_affected = prioritize_vulnerability(
        {
            "cve_id": "CVE-2021-23337",
            "cvss_score": 7.2,
            "epss_score": 0.20,
            "in_kev": False,
            "kev_status": "Not Listed",
            "reachability_status": "Not demonstrated as reachable",
            "symbol_analysis": {
                "rule_applied": "Vulnerability affects lodash.template() only.",
                "vulnerable_symbols": ["template"],
                "vulnerable_symbol_referenced": False,
                "observed_safe_calls": ["pick", "capitalize"],
            },
        },
        policy,
    )
    assert not_affected["decision"] == DECISION_NOT_AFFECTED
    assert not_affected["vex_eligible"] is True
    assert not_affected["vex_justification"] == "vulnerable_code_not_in_execute_path"


def test_unknown_reachability_never_marked_not_affected() -> None:
    policy = load_risk_policy()
    result = prioritize_vulnerability(
        {
            "cve_id": "CVE-2021-0000",
            "cvss_score": 3.1,
            "epss_score": 0.001,
            "in_kev": False,
            "reachability_status": "Unknown",
            "symbol_analysis": {"vulnerable_symbol_referenced": False},
        },
        policy,
    )
    assert result["decision"] != DECISION_NOT_AFFECTED
    assert result["decision"] == DECISION_MONITOR
