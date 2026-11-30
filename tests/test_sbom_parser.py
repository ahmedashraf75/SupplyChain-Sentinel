"""Unit tests for CycloneDX SBOM validation and parsing."""

import json
from pathlib import Path

import pytest

from analyzer.sbom_parser import SBOMError, load_and_validate_sbom, parse_sbom


def test_parse_valid_cyclonedx_sbom(tmp_path: Path) -> None:
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:11111111-1111-1111-1111-111111111111",
        "metadata": {
            "component": {
                "name": "demo-app",
                "version": "1.0.0",
                "bom-ref": "pkg:npm/demo-app@1.0.0",
            }
        },
        "components": [
            {
                "type": "library",
                "name": "lodash",
                "version": "4.17.20",
                "purl": "pkg:npm/lodash@4.17.20",
                "bom-ref": "pkg:npm/lodash@4.17.20",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "type": "library",
                "name": "ms",
                "version": "2.1.2",
                "purl": "pkg:npm/ms@2.1.2",
                "bom-ref": "pkg:npm/ms@2.1.2",
            },
        ],
        "dependencies": [
            {
                "ref": "pkg:npm/demo-app@1.0.0",
                "dependsOn": ["pkg:npm/lodash@4.17.20"],
            },
            {
                "ref": "pkg:npm/lodash@4.17.20",
                "dependsOn": [],
            },
        ],
    }
    sbom_file = tmp_path / "sbom.cdx.json"
    sbom_file.write_text(json.dumps(sbom_data), encoding="utf-8")

    parsed = parse_sbom(sbom_file)

    assert parsed["bom_format"] == "CycloneDX"
    assert parsed["spec_version"] == "1.5"
    assert parsed["total_components"] == 2
    assert parsed["components"][0]["name"] == "lodash"
    assert parsed["components"][0]["version"] == "4.17.20"
    assert parsed["components"][0]["licenses"] == ["MIT"]
    assert parsed["components"][0]["is_direct"] is True
    assert parsed["components"][1]["is_direct"] is False


def test_missing_sbom_file_raises_error(tmp_path: Path) -> None:
    with pytest.raises(SBOMError, match="not found"):
        load_and_validate_sbom(tmp_path / "missing.json")


def test_invalid_json_raises_error(tmp_path: Path) -> None:
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(SBOMError, match="Invalid JSON"):
        load_and_validate_sbom(bad_file)


def test_non_cyclonedx_sbom_raises_error(tmp_path: Path) -> None:
    spdx_file = tmp_path / "spdx.json"
    spdx_file.write_text(json.dumps({"spdxVersion": "SPDX-2.3"}), encoding="utf-8")
    with pytest.raises(SBOMError, match="Unsupported SBOM format"):
        load_and_validate_sbom(spdx_file)
