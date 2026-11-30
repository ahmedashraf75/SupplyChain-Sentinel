"""CycloneDX SBOM generation, validation, and parsing using cdxgen."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any


class SBOMError(Exception):
    """Raised when SBOM generation, validation, or parsing fails."""


def _find_cdxgen() -> str:
    """Locate the cdxgen executable (handles Windows .cmd wrappers)."""
    for candidate in ("cdxgen", "cdxgen.cmd", "cdxgen.exe"):
        found = shutil.which(candidate)
        if found:
            return found
    raise SBOMError(
        "cdxgen is not installed or not on PATH. "
        "Install it with: npm install -g @cyclonedx/cdxgen"
    )


def generate_sbom(
    project_path: str | Path,
    output_path: str | Path,
    timeout: int = 120,
) -> Path:
    """Generate a CycloneDX JSON SBOM for the target project using cdxgen."""
    target = Path(project_path).resolve()
    if not target.exists() or not target.is_dir():
        raise SBOMError(f"Target project directory does not exist: {target}")

    out_file = Path(output_path).resolve()
    out_file.parent.mkdir(parents=True, exist_ok=True)

    cdxgen_bin = _find_cdxgen()
    cmd = [cdxgen_bin, "-t", "js", "-o", str(out_file), str(target)]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SBOMError(f"cdxgen timed out after {timeout}s") from exc
    except OSError as exc:
        raise SBOMError(f"Failed to execute cdxgen: {exc}") from exc

    if result.returncode != 0:
        details = (result.stderr or result.stdout or "").strip()
        raise SBOMError(
            f"cdxgen exited with code {result.returncode}: {details}"
        )

    if not out_file.exists():
        raise SBOMError(f"cdxgen finished but output file was not created: {out_file}")

    # Validate right away so callers never consume malformed output.
    load_and_validate_sbom(out_file)
    return out_file


def load_and_validate_sbom(sbom_path: str | Path) -> dict[str, Any]:
    """Load a CycloneDX JSON file and validate its basic required structure."""
    path = Path(sbom_path)
    if not path.exists() or not path.is_file():
        raise SBOMError(f"SBOM file not found: {path}")

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError) as exc:
        raise SBOMError(f"Unable to read SBOM file {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise SBOMError(f"Invalid JSON in SBOM file {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise SBOMError("SBOM JSON root must be an object.")

    if data.get("bomFormat") != "CycloneDX":
        raise SBOMError(
            f"Unsupported SBOM format: {data.get('bomFormat')!r} (expected 'CycloneDX')."
        )

    if not data.get("specVersion"):
        raise SBOMError("CycloneDX SBOM is missing 'specVersion'.")

    components = data.get("components", [])
    if not isinstance(components, list):
        raise SBOMError("CycloneDX 'components' field must be a list.")

    return data


def _extract_licenses(component: dict[str, Any]) -> list[str]:
    """Extract readable license IDs or names from a CycloneDX component."""
    licenses: list[str] = []
    for entry in component.get("licenses") or []:
        if not isinstance(entry, dict):
            continue
        lic = entry.get("license")
        if isinstance(lic, dict):
            label = lic.get("id") or lic.get("name")
            if label:
                licenses.append(str(label))
        elif entry.get("expression"):
            licenses.append(str(entry["expression"]))
    return licenses


def parse_sbom(sbom_path: str | Path) -> dict[str, Any]:
    """Parse a CycloneDX JSON SBOM into normalized components and dependency links."""
    data = load_and_validate_sbom(sbom_path)

    metadata_comp = (data.get("metadata") or {}).get("component") or {}
    root_ref = metadata_comp.get("bom-ref")

    dep_graph: dict[str, list[str]] = {}
    for dep in data.get("dependencies") or []:
        if isinstance(dep, dict) and dep.get("ref"):
            dep_graph[str(dep["ref"])] = [
                str(child) for child in (dep.get("dependsOn") or [])
            ]

    direct_refs = set(dep_graph.get(root_ref, [])) if root_ref else set()

    components: list[dict[str, Any]] = []
    for comp in data.get("components") or []:
        if not isinstance(comp, dict):
            continue
        bom_ref = comp.get("bom-ref") or comp.get("purl") or comp.get("name")
        components.append(
            {
                "name": comp.get("name", "unknown"),
                "version": comp.get("version", "unknown"),
                "purl": comp.get("purl", ""),
                "bom_ref": bom_ref or "",
                "type": comp.get("type", "library"),
                "scope": comp.get("scope", "required"),
                "group": comp.get("group", ""),
                "cpe": comp.get("cpe", ""),
                "licenses": _extract_licenses(comp),
                "is_direct": bom_ref in direct_refs if direct_refs else None,
            }
        )

    return {
        "bom_format": data.get("bomFormat"),
        "spec_version": data.get("specVersion"),
        "serial_number": data.get("serialNumber", ""),
        "root_component": {
            "name": metadata_comp.get("name", "unknown"),
            "version": metadata_comp.get("version", ""),
            "bom_ref": root_ref or "",
        },
        "total_components": len(components),
        "direct_dependencies": sorted(direct_refs),
        "dependency_graph": dep_graph,
        "components": components,
    }


if __name__ == "__main__":
    repo_root = Path(__file__).resolve().parents[2]
    demo_dir = repo_root / "demo-app"
    sbom_out = repo_root / "reports" / "sbom.cdx.json"

    print(f"Generating CycloneDX SBOM for: {demo_dir}")
    generated = generate_sbom(demo_dir, sbom_out)
    parsed = parse_sbom(generated)
    print(
        f"SBOM ready ({parsed['bom_format']} v{parsed['spec_version']}) - "
        f"{parsed['total_components']} components found:"
    )
    for item in parsed["components"]:
        tag = "direct" if item["is_direct"] else "transitive"
        print(f"  - {item['name']}@{item['version']} [{tag}] ({item['purl']})")
