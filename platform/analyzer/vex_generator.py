"""CycloneDX VEX document generation and validation for justified Not Affected decisions."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CYCLONEDX_VEX_STATES = {
    "resolved",
    "resolved_with_pedigree",
    "exploitable",
    "in_triage",
    "false_positive",
    "not_affected",
}

CYCLONEDX_VEX_JUSTIFICATIONS = {
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
}

UUID_URN_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


class VEXError(Exception):
    """Raised when CycloneDX VEX validation fails."""


def generate_vex_document(
    prioritized_findings: list[dict[str, Any]],
    sbom_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a CycloneDX 1.5 VEX JSON document strictly for justified Not Affected findings."""
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    root_comp = (sbom_data or {}).get("root_component") or {}

    vulnerabilities: list[dict[str, Any]] = []
    for item in prioritized_findings:
        if item.get("decision") != "NOT AFFECTED":
            continue
        if not item.get("vex_eligible"):
            continue

        justification = str(item.get("vex_justification") or "").strip()
        detail = str(item.get("decision_summary") or "").strip()
        evidence = item.get("reachability_evidence") or []
        if justification not in CYCLONEDX_VEX_JUSTIFICATIONS or not detail:
            # Never emit a Not Affected statement without valid justification and evidence.
            continue

        affect_ref = (
            item.get("bom_ref")
            or item.get("purl")
            or f"{item.get('component_name', 'unknown')}@{item.get('component_version', 'unknown')}"
        )

        full_detail = detail
        if evidence:
            full_detail = f"{detail} Evidence: {'; '.join(str(e) for e in evidence)}"

        vulnerabilities.append(
            {
                "id": str(item.get("cve_id") or "").upper(),
                "source": {"name": "NVD"},
                "description": str(item.get("description") or ""),
                "analysis": {
                    "state": "not_affected",
                    "justification": justification,
                    "detail": full_detail,
                },
                "affects": [{"ref": str(affect_ref)}],
            }
        )

    vex_doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "tools": [
                {
                    "vendor": "SupplyChain Sentinel",
                    "name": "SupplyChain Sentinel VEX Generator",
                    "version": "1.0.0",
                }
            ],
            "component": {
                "type": "application",
                "name": root_comp.get("name", "demo-app"),
                "version": root_comp.get("version", "1.0.0"),
                "bom-ref": root_comp.get("bom_ref", "demo-app"),
            },
        },
        "vulnerabilities": vulnerabilities,
    }

    validate_vex_document(vex_doc)
    return vex_doc


def validate_vex_document(vex_doc: dict[str, Any]) -> None:
    """Validate CycloneDX VEX document fields and Not Affected justification evidence."""
    if not isinstance(vex_doc, dict):
        raise VEXError("VEX document must be a JSON object.")
    if vex_doc.get("bomFormat") != "CycloneDX":
        raise VEXError("VEX bomFormat must be 'CycloneDX'.")
    if vex_doc.get("specVersion") not in {"1.4", "1.5", "1.6"}:
        raise VEXError(f"Unsupported CycloneDX specVersion: {vex_doc.get('specVersion')!r}")

    serial = str(vex_doc.get("serialNumber") or "")
    if not UUID_URN_RE.match(serial):
        raise VEXError(f"Invalid CycloneDX serialNumber URN: {serial!r}")

    vulns = vex_doc.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise VEXError("CycloneDX VEX 'vulnerabilities' must be a list.")

    for idx, vuln in enumerate(vulns):
        if not isinstance(vuln, dict) or not vuln.get("id"):
            raise VEXError(f"VEX vulnerability at index {idx} is missing 'id'.")
        affects = vuln.get("affects")
        if not isinstance(affects, list) or not affects or not affects[0].get("ref"):
            raise VEXError(f"VEX entry {vuln.get('id')} must include non-empty 'affects[0].ref'.")

        analysis = vuln.get("analysis") or {}
        state = analysis.get("state")
        if state not in CYCLONEDX_VEX_STATES:
            raise VEXError(f"VEX entry {vuln.get('id')} has invalid state: {state!r}")

        if state == "not_affected":
            justification = analysis.get("justification")
            detail = str(analysis.get("detail") or "").strip()
            if justification not in CYCLONEDX_VEX_JUSTIFICATIONS:
                raise VEXError(
                    f"VEX entry {vuln.get('id')} has invalid justification: {justification!r}"
                )
            if not detail:
                raise VEXError(
                    f"VEX entry {vuln.get('id')} is missing supporting evidence in 'analysis.detail'."
                )


def save_vex_report(vex_doc: dict[str, Any], output_path: str | Path) -> Path:
    """Validate and save CycloneDX VEX JSON to disk."""
    validate_vex_document(vex_doc)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(vex_doc, indent=2), encoding="utf-8")
    return out
