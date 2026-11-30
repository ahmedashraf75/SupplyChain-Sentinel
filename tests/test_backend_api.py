"""Integration tests for the Flask backend API (no external network required)."""

import json
from pathlib import Path

from backend.app import create_app


def test_backend_dashboard_scan_and_export(tmp_path: Path) -> None:
    # Seed a minimal SBOM in an isolated temp reports directory
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    sbom_data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"name": "demo-app", "version": "1.0.0", "bom-ref": "app"}},
        "components": [
            {"name": "axios", "version": "0.21.1", "purl": "pkg:npm/axios@0.21.1", "bom-ref": "pkg:npm/axios@0.21.1"},
            {"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20", "bom-ref": "pkg:npm/lodash@4.17.20"},
            {"name": "qs", "version": "6.7.0", "purl": "pkg:npm/qs@6.7.0", "bom-ref": "pkg:npm/qs@6.7.0"},
            {"name": "ms", "version": "2.0.0", "purl": "pkg:npm/ms@2.0.0", "bom-ref": "pkg:npm/ms@2.0.0"},
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["pkg:npm/axios@0.21.1", "pkg:npm/lodash@4.17.20"]}],
    }
    (reports_dir / "sbom.cdx.json").write_text(json.dumps(sbom_data), encoding="utf-8")

    repo_root = Path(__file__).resolve().parents[1]
    app = create_app(reports_dir=reports_dir, demo_app_dir=repo_root / "demo-app")
    client = app.test_client()

    # 1. Index & Health
    assert client.get("/").status_code == 200
    health_res = client.get("/api/health")
    assert health_res.status_code == 200
    assert health_res.get_json()["ok"] is True

    # 2. Trigger offline 4-decision showcase scan (without regenerating SBOM so test stays fast/offline)
    scan_res = client.post(
        "/api/scan",
        json={"mode": "showcase", "regenerate_sbom": False},
    )
    assert scan_res.status_code == 200
    payload = scan_res.get_json()
    assert payload["has_results"] is True
    assert payload["prioritized_report"]["is_simulated"] is True
    assert payload["stats"]["total_dependencies"] == 4
    assert payload["stats"]["fix_immediately"] == 1
    assert payload["stats"]["schedule_remediation"] == 1
    assert payload["stats"]["monitor"] == 1
    assert payload["stats"]["not_affected"] == 1

    # 3. Export valid & invalid reports
    assert client.get("/api/export/vex-report.json").status_code == 200
    assert client.get("/api/export/summary-report.html").status_code == 200
    assert client.get("/api/export/secret.txt").status_code == 404
