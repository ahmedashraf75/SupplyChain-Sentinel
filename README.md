# SupplyChain Sentinel

**SBOM-Driven Vulnerability Management for the Software Supply Chain**

* **Live Demo (Render Free Tier):** https://supplychain-sentinel.onrender.com *(free instance sleeps after 15 minutes of inactivity; first request may take ~30–50 seconds to wake up)*
* **Repository:** https://github.com/ahmedashraf75/SupplyChain-Sentinel

> An educational cybersecurity risk assessment platform built to demonstrate CycloneDX SBOM generation, vulnerability scanning & correlation, threat intelligence enrichment (CVSS, EPSS, CISA KEV), static reachability analysis, transparent SSVC-inspired risk prioritization, and CycloneDX VEX reporting.

---

## 1. Project Introduction

**SupplyChain Sentinel** is a university cybersecurity seminar and risk assessment project. It separates a target application (`demo-app/`) from a dedicated security analysis platform (`platform/`) to show how modern software teams move from raw dependency lists and overwhelming CVE alerts to **risk-based, evidence-backed remediation decisions**.

---

## 2. Problem Statement

Traditional vulnerability scanners often report dozens of CVEs sorted only by **CVSS severity**. This creates two major problems:
1. **Alert fatigue:** Teams waste time rushing to patch "Critical" vulnerabilities that are never exploited in the wild or sit in unused code paths.
2. **Missing context:** CVSS measures technical severity in isolation — it does not know whether an exploit exists in the wild (CISA KEV), how likely exploitation is in the next 30 days (EPSS), whether the app is internet-facing, or whether the vulnerable function is actually reachable.

---

## 3. Project Objectives

1. Generate a machine-readable **CycloneDX JSON SBOM** using `cdxgen`.
2. Scan the target project with **OWASP Dependency-Check** (with a clearly labeled demonstration fallback when Java/CLI is unavailable) and correlate findings with SBOM components.
3. Enrich every CVE with **CVSS**, live **FIRST EPSS** probabilities, and **CISA KEV** active-exploitation status (with caching and `"Unavailable"` fallback — never fabricating scores).
4. Inspect application source code and SBOM dependency links for **basic static reachability** and document its limitations.
5. Prioritize vulnerabilities into four clear decisions (**FIX IMMEDIATELY**, **SCHEDULE REMEDIATION**, **MONITOR**, **NOT AFFECTED**) using transparent, configurable **custom SSVC-inspired** rules.
6. Generate **CycloneDX 1.5 VEX** documents strictly for justified `NOT AFFECTED` findings.
7. Present everything in a dark cybersecurity dashboard with Chart.js visualizations and downloadable JSON/HTML/VEX reports.

---

## 4. Architecture Diagram

```mermaid
flowchart LR
    A["Target App (demo-app/)<br/>Node.js + Express + package-lock.json"] --> B["cdxgen<br/>sbom_parser.py"]
    B --> C["CycloneDX SBOM<br/>reports/sbom.cdx.json"]
    A --> D["OWASP Dependency-Check<br/>(or Demo Fixture Fallback)<br/>vulnerability_scanner.py"]
    C --> D
    D --> E["Threat Intelligence Enrichment<br/>epss_client.py + kev_client.py"]
    E --> F["Static Reachability<br/>reachability.py"]
    C --> F
    A --> F
    F --> G["SSVC-Inspired Risk Engine<br/>risk_engine.py + risk-policy.json"]
    G --> H["CycloneDX VEX<br/>vex_generator.py"]
    G --> I["JSON & HTML Reports<br/>report_generator.py"]
    H --> J["Flask Backend & Dashboard<br/>app.py + Chart.js UI"]
    I --> J
```

---

## 5. Module Explanations

| File | Responsibility |
| :--- | :--- |
| [demo-app/src/server.js](demo-app/src/server.js) | Target Express API (`express`, `helmet`, `lodash`, `axios`, plus unused `minimist`). |
| [platform/analyzer/sbom_parser.py](platform/analyzer/sbom_parser.py) | Runs `cdxgen`, validates CycloneDX JSON, and parses components & dependency links. |
| [platform/analyzer/vulnerability_scanner.py](platform/analyzer/vulnerability_scanner.py) | Checks Java/Dependency-Check availability, runs scanner or clearly labeled demo fixture, and correlates CVEs to SBOM via `purl`, `name@version`, and `CPE`. |
| [platform/analyzer/epss_client.py](platform/analyzer/epss_client.py) | Queries `api.first.org/data/v1/epss` in batches with 24h JSON caching and `"Unavailable"` fallback. |
| [platform/analyzer/kev_client.py](platform/analyzer/kev_client.py) | Downloads & caches the CISA KEV JSON catalog and checks each CVE for active exploitation. |
| [platform/analyzer/enrichment.py](platform/analyzer/enrichment.py) | Combines CVSS, EPSS, and KEV metadata into `reports/enriched-vulnerabilities.json`. |
| [platform/analyzer/reachability.py](platform/analyzer/reachability.py) | Scans JS `require`/`import` statements, SBOM reverse dependents, and targeted vulnerable symbols (`lodash.template`). |
| [platform/analyzer/risk_engine.py](platform/analyzer/risk_engine.py) | Evaluates findings against [config/risk-policy.json](config/risk-policy.json) and outputs one of 4 decisions with explicit reasons. |
| [platform/analyzer/vex_generator.py](platform/analyzer/vex_generator.py) | Builds and validates CycloneDX 1.5 VEX JSON strictly for justified `NOT AFFECTED` findings. |
| [platform/analyzer/report_generator.py](platform/analyzer/report_generator.py) | Runs the end-to-end pipeline and outputs JSON + standalone HTML reports. |
| [platform/backend/app.py](platform/backend/app.py) | Flask REST API serving dashboard metrics, scan triggers, and report downloads. |
| [platform/frontend/](platform/frontend/index.html) | Dark cybersecurity dashboard using HTML, CSS, JavaScript, and Chart.js. |

---

## 6. Technology Stack

* **Target Application:** Node.js, Express (`demo-app`)
* **Analysis & Backend:** Python 3.12, Flask, Requests, Pytest
* **Frontend:** HTML5, CSS3, Vanilla JavaScript, Chart.js
* **SBOM Standard & Tool:** CycloneDX JSON via `@cyclonedx/cdxgen`
* **Vulnerability Scanner:** OWASP Dependency-Check CLI (with transparent Demo Fallback)
* **Threat Intelligence:** FIRST EPSS API, CISA KEV JSON Catalog
* **VEX & Reports:** CycloneDX 1.5 VEX JSON, JSON, HTML

---

## 7. Installation Instructions (Windows PowerShell)

### Prerequisites
* **Python 3.10+**
* **Node.js 18+** and **npm**
* *(Optional for live Dependency-Check)* **Java 11+** and **OWASP Dependency-Check CLI** on `PATH` (or set `DEPENDENCY_CHECK_PATH`)

### Setup Steps
```powershell
# 1. Clone the repository
git clone https://github.com/ahmedashraf75/SupplyChain-Sentinel.git
cd SupplyChain-Sentinel

# 2. Install demo-app dependencies (generates package-lock.json)
Push-Location demo-app
npm install
Pop-Location

# 3. Install cdxgen globally for CycloneDX SBOM generation
npm install -g @cyclonedx/cdxgen

# 4. Create Python virtual environment and install Python dependencies
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
```

---

## 8. How to Run the Application

Start the Flask dashboard server:
```powershell
.\.venv\Scripts\python platform/backend/app.py
```
Then open **http://127.0.0.1:5000** in your browser.

* Click **Run Scan (Auto)** to generate a live CycloneDX SBOM, run Dependency-Check (or clearly flagged demo scanner fallback if Java/CLI is absent), fetch live EPSS/KEV data, analyze reachability, and compute decisions.
* Click **Offline Showcase** to demonstrate all 4 SSVC decisions (including a CISA KEV example) completely offline.

To run the automated test suite:
```powershell
.\.venv\Scripts\pytest -v
```

---

## 9. How SBOM Scanning Works

1. `sbom_parser.py` invokes `cdxgen -t js -o reports/sbom.cdx.json demo-app`.
2. `cdxgen` reads `demo-app/package.json` and `demo-app/package-lock.json` to capture all **55 resolved packages** (5 direct + 50 transitive) with Package URLs (`purl`) and dependency relationships.
3. The parser validates `bomFormat == "CycloneDX"`, `specVersion`, and `components` before passing the structured inventory downstream.

---

## 10. How Vulnerability Enrichment Works

* **CVSS:** Extracted from Dependency-Check (`cvssv3` / `cvssv2`) to measure technical severity (`0.0 - 10.0`).
* **EPSS:** Queried from `https://api.first.org/data/v1/epss?cve=...` to estimate the probability of exploitation in the wild over the next 30 days. Results are cached for 24 hours in `reports/cache/epss-cache.json`.
* **CISA KEV:** Downloaded from CISA's official JSON feed and cached in `reports/cache/cisa-kev-cache.json` to check for confirmed active exploitation.
* **Integrity rule:** If external APIs fail and no cache exists, fields are marked `"Unavailable"` — scores are never fabricated.

---

## 11. How Prioritization Works

> **Disclaimer:** SupplyChain Sentinel uses **custom SSVC-inspired decision rules** defined in [config/risk-policy.json](config/risk-policy.json). It is an educational model, not a certified or complete implementation of the official CISA/SEI SSVC specification.

Decision rules:
1. **NOT AFFECTED:** Only when concrete technical evidence proves the vulnerable code is not executed (e.g., `lodash` is imported, but only `_.pick` and `_.capitalize` are called while `CVE-2021-23337` affects `_.template` only). Never assigned when reachability is `Unknown`.
2. **FIX IMMEDIATELY:** Listed in **CISA KEV**, *or* `Reachable` + `internet-facing` exposure + `CVSS >= 7.0` + `EPSS >= 0.08`.
3. **SCHEDULE REMEDIATION:** Significant severity (`CVSS >= 7.0`, or `Reachable` with `CVSS >= 4.0`) without urgent KEV/high-EPSS triggers.
4. **MONITOR:** Lower-priority findings with limited exploitation indicators.

---

## 12. How VEX Is Generated

`vex_generator.py` emits `reports/vex-report.json` following the **CycloneDX 1.5 VEX** format.
* Only findings with `decision == "NOT AFFECTED"`, a valid CycloneDX justification (e.g., `code_not_reachable`), and non-empty supporting evidence (`analysis.detail`) are included.
* Every generated VEX file is validated before saving.

---

## 13. Example Results (`demo-app`)

Using the real CycloneDX SBOM (55 components), demonstration scanner fixture, and live FIRST EPSS / CISA KEV data:

| CVE | Component | CVSS | EPSS | KEV | Reachability | Decision |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CVE-2021-3749` | `axios@0.21.1` | 7.5 (HIGH) | 0.0852 | Not Listed | Reachable | **FIX IMMEDIATELY** |
| `CVE-2021-23337` | `lodash@4.17.20` | 7.2 (HIGH) | 0.2061 | Not Listed | Not demonstrated as reachable | **NOT AFFECTED** (VEX) |
| `CVE-2021-44906` | `minimist@1.2.5` | 9.8 (CRITICAL) | 0.0458 | Not Listed | Not demonstrated as reachable | **SCHEDULE REMEDIATION** |
| `CVE-2022-24999` | `qs@6.7.0` | 7.5 (HIGH) | 0.0661 | Not Listed | Unknown | **SCHEDULE REMEDIATION** |
| `CVE-2017-20162` | `ms@2.0.0` | 5.3 (MEDIUM) | 0.0106 | Not Listed | Not demonstrated as reachable | **MONITOR** |

Notice how **CVSS 9.8 (`minimist`)** is *not* blindly placed at #1 above an actively reachable internet-facing dependency (`axios`) — and **CVSS 7.2 / EPSS 0.2061 (`lodash`)** is justified as **NOT AFFECTED** with VEX evidence because `_.template` is never used!

---

## 14. Known Limitations

* **Static reachability only:** Inspects JS `require`/`import` statements, SBOM dependency links, and targeted symbol patterns. It cannot construct a full inter-procedural call graph or rule out dynamic `require(variable)` / `eval()` at runtime.
* **Scanner availability:** Running live OWASP Dependency-Check requires Java + Dependency-Check CLI + NVD database download; otherwise the platform transparently switches to its labeled demonstration fixture.
* **Educational scope:** SSVC-inspired thresholds in `config/risk-policy.json` are simplified for seminar demonstration.

---

## 15. Free Cloud Hosting (Render / Docker)

**Live Deployment:** https://supplychain-sentinel.onrender.com (hosted on Render's Free Docker tier using [Dockerfile](Dockerfile) and [render.yaml](render.yaml) with `AUTO_SEED_ON_START=1`).

> **Note:** Render's free tier spins down after 15 minutes of inactivity, so the first visit after idle may take ~30–50 seconds to wake up. Because Java / OWASP Dependency-Check is not bundled in the lightweight container, the hosted instance automatically runs real `cdxgen` SBOM generation + live EPSS/KEV enrichment alongside the clearly labeled demonstration scanner fixture (or the **Offline Showcase** mode).

To deploy your own copy for free on **Render** (no credit card required):
1. Fork or push this repository to GitHub.
2. Sign in to [render.com](https://render.com) with GitHub.
3. Click **New + → Blueprint**, select the repository, confirm the **Free** plan, and deploy.

---

## 16. References

* [CycloneDX Specification & VEX Guide](https://cyclonedx.org/capabilities/vex/)
* [cdxgen Documentation](https://cyclonedx.github.io/cdxgen/)
* [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/)
* [FIRST EPSS API & Model](https://www.first.org/epss/api)
* [CISA Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
* [SEI / CISA Stakeholder-Specific Vulnerability Categorization (SSVC)](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc)
