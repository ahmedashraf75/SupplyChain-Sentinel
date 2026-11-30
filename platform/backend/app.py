"""Flask backend server for the SupplyChain Sentinel dashboard and pipeline API."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request, send_file, send_from_directory

_PLATFORM_DIR = str(Path(__file__).resolve().parents[1])
if _PLATFORM_DIR not in sys.path:
    sys.path.insert(0, _PLATFORM_DIR)

from analyzer.report_generator import run_full_pipeline
from analyzer.risk_engine import load_risk_policy
from analyzer.sbom_parser import SBOMError, parse_sbom
from analyzer.vulnerability_scanner import check_scanner_environment

REPO_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = Path(__file__).resolve().parents[1] / "frontend"

EXPORTABLE_REPORTS = {
    "sbom.cdx.json",
    "dependency-check-report.json",
    "enriched-vulnerabilities.json",
    "prioritized-report.json",
    "vex-report.json",
    "summary-report.html",
}


def _compute_dashboard_stats(
    sbom_data: dict[str, Any] | None,
    prioritized_report: dict[str, Any] | None,
) -> dict[str, int]:
    """Compute the 9 headline KPI counts for the dashboard."""
    findings = (prioritized_report or {}).get("findings") or []
    decisions = (prioritized_report or {}).get("decision_counts") or {}

    critical = sum(
        1 for f in findings if str(f.get("cvss_severity", "")).upper() == "CRITICAL"
    )
    high = sum(
        1 for f in findings if str(f.get("cvss_severity", "")).upper() == "HIGH"
    )
    kev_count = sum(1 for f in findings if f.get("in_kev") is True)

    return {
        "total_dependencies": (sbom_data or {}).get("total_components", 0),
        "total_vulnerabilities": len(findings),
        "critical_vulnerabilities": critical,
        "high_vulnerabilities": high,
        "actively_exploited": kev_count,
        "fix_immediately": decisions.get("FIX IMMEDIATELY", 0),
        "schedule_remediation": decisions.get("SCHEDULE REMEDIATION", 0),
        "monitor": decisions.get("MONITOR", 0),
        "not_affected": decisions.get("NOT AFFECTED", 0),
    }


def _read_json_if_exists(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def create_app(
    reports_dir: Path | None = None,
    demo_app_dir: Path | None = None,
) -> Flask:
    """Application factory so tests can inject isolated directories."""
    app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")
    app.config["REPORTS_DIR"] = Path(reports_dir) if reports_dir else (REPO_ROOT / "reports")
    app.config["DEMO_APP_DIR"] = Path(demo_app_dir) if demo_app_dir else (REPO_ROOT / "demo-app")

    def build_payload() -> dict[str, Any]:
        rep_dir: Path = app.config["REPORTS_DIR"]
        sbom_path = rep_dir / "sbom.cdx.json"
        sbom_data = None
        if sbom_path.exists():
            try:
                sbom_data = parse_sbom(sbom_path)
            except SBOMError:
                sbom_data = None

        prioritized = _read_json_if_exists(rep_dir / "prioritized-report.json")
        vex_doc = _read_json_if_exists(rep_dir / "vex-report.json")
        policy = load_risk_policy()
        scanner_env = check_scanner_environment()

        available_exports = [
            name for name in sorted(EXPORTABLE_REPORTS) if (rep_dir / name).exists()
        ]

        return {
            "has_results": bool(prioritized),
            "scanner_environment": scanner_env,
            "stats": _compute_dashboard_stats(sbom_data, prioritized),
            "sbom": sbom_data or {"components": [], "total_components": 0},
            "prioritized_report": prioritized or {
                "is_simulated": False,
                "data_source": "none",
                "findings": [],
                "summary_table": [],
                "decision_counts": {},
                "policy_disclaimer": policy.get("disclaimer", ""),
            },
            "vex_report": vex_doc or {"vulnerabilities": []},
            "policy": policy,
            "available_exports": available_exports,
        }

    @app.get("/")
    def index():
        return send_from_directory(FRONTEND_DIR, "index.html")

    @app.get("/api/health")
    def health():
        return jsonify(
            {
                "ok": True,
                "scanner_environment": check_scanner_environment(),
            }
        )

    @app.get("/api/dashboard")
    def get_dashboard():
        return jsonify(build_payload())

    @app.post("/api/scan")
    def trigger_scan():
        body = request.get_json(silent=True) or {}
        mode = str(body.get("mode") or "auto").lower()
        if mode not in {"auto", "showcase"}:
            return jsonify({"error": "Invalid mode. Use 'auto' or 'showcase'."}), 400

        regenerate_sbom = bool(body.get("regenerate_sbom", True))
        try:
            run_full_pipeline(
                project_path=app.config["DEMO_APP_DIR"],
                reports_dir=app.config["REPORTS_DIR"],
                mode=mode,
                regenerate_sbom=regenerate_sbom,
            )
        except Exception as exc:  # pragma: no cover - surfaced cleanly to UI
            return jsonify({"error": str(exc)}), 500

        return jsonify(build_payload())

    @app.get("/api/export/<filename>")
    def export_report(filename: str):
        if filename not in EXPORTABLE_REPORTS:
            return jsonify({"error": "Report not found."}), 404
        target = app.config["REPORTS_DIR"] / filename
        if not target.exists():
            return jsonify({"error": f"{filename} has not been generated yet."}), 404
        return send_file(target, as_attachment=True, download_name=filename)

    return app


app = create_app()

if os.environ.get("AUTO_SEED_ON_START") == "1":
    reports_target = Path(app.config["REPORTS_DIR"])
    if not (reports_target / "prioritized-report.json").exists():
        try:
            run_full_pipeline(
                project_path=app.config["DEMO_APP_DIR"],
                reports_dir=reports_target,
                mode="auto",
                regenerate_sbom=True,
            )
        except Exception:
            run_full_pipeline(
                project_path=app.config["DEMO_APP_DIR"],
                reports_dir=reports_target,
                mode="showcase",
                regenerate_sbom=False,
            )

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "0.0.0.0" if "PORT" in os.environ else "127.0.0.1")
    print(f"Starting SupplyChain Sentinel Dashboard on http://{host}:{port}")
    app.run(host=host, port=port, debug=False)
