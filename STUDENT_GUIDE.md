# SupplyChain Sentinel — Student Seminar & Viva Guide

This guide is written in simple English so you can confidently explain every part of **SupplyChain Sentinel** to your professors during your Master's Risk Assessment presentation.

---

## 1. The Big Picture (30-Second Pitch)

> *"Most scanners only look at **CVSS** (how bad a bug looks on paper). SupplyChain Sentinel combines **who is inside our app** (CycloneDX SBOM), **how likely attackers are to exploit it** (EPSS + CISA KEV), and **whether our code actually uses the vulnerable function** (Reachability) to give 4 clear actions — plus a **CycloneDX VEX** proof for safe exceptions."*

Think of the project as two separate boxes:
1. **`demo-app/` (The Patient):** A normal Node.js Express web API with 55 installed packages.
2. **`platform/` (The Doctor):** Our Python security analyzer + dark dashboard that examines `demo-app` without mixing dependencies.

---

## 2. What Every Important File Does

| File | Simple Explanation |
| :--- | :--- |
| `demo-app/package.json` & `package-lock.json` | Lists the app's 5 direct packages and locks all 55 exact versions (including transitive packages). |
| `demo-app/src/utils.js` | Imports `lodash` and calls ONLY `_.pick()` and `_.capitalize()`. It never calls `_.template()`. |
| `demo-app/src/externalClient.js` | Imports and actively uses `axios` to make HTTP calls. |
| `platform/analyzer/sbom_parser.py` | Runs `cdxgen` to build `reports/sbom.cdx.json` and extracts every component + `purl` + direct/transitive status. |
| `platform/analyzer/vulnerability_scanner.py` | Runs OWASP Dependency-Check if Java/CLI is installed, or clearly switches to `sample-data/demo-dependency-check-report.json` (`simulated=True`), and matches CVEs to SBOM components. |
| `platform/analyzer/epss_client.py` | Calls FIRST's public EPSS API, caches results for 24h, and never invents fake scores if offline. |
| `platform/analyzer/kev_client.py` | Downloads CISA's Known Exploited Vulnerabilities JSON feed and checks if any CVE is actively exploited in the wild. |
| `platform/analyzer/reachability.py` | Reads `demo-app/src/*.js`, strips comments, checks `require()`/`import`, checks SBOM parent links, and checks vulnerable symbols (`lodash.template`). |
| `platform/analyzer/risk_engine.py` | Reads `config/risk-policy.json` and applies transparent SSVC-inspired rules to assign 1 of 4 decisions. |
| `platform/analyzer/vex_generator.py` | Generates `reports/vex-report.json` (CycloneDX 1.5 VEX) ONLY for `NOT AFFECTED` items with real evidence. |
| `platform/analyzer/report_generator.py` | Runs the entire pipeline end-to-end and builds `prioritized-report.json` + `summary-report.html`. |
| `platform/backend/app.py` | Flask web server connecting the Python pipeline to the HTML/JS dashboard and file downloads. |
| `platform/frontend/` | Dark UI + 9 KPI cards + 3 Chart.js charts + interactive CVE inspection modal. |

---

## 3. Why Each Technology Was Chosen

* **Node.js + Express (`demo-app`):** Very common real-world web stack with a clear `package-lock.json` lockfile so `cdxgen` can map direct vs. transitive packages.
* **CycloneDX (`cdxgen`):** Industry-standard SBOM format that natively supports both **SBOM** and **VEX** in JSON.
* **OWASP Dependency-Check:** Standard open-source SCA (Software Composition Analysis) scanner. Because it needs Java + a large NVD database download, we built a clean, honest demonstration fallback when Java is absent.
* **FIRST EPSS & CISA KEV:** Moves risk assessment from *theoretical severity* (CVSS) to *real-world threat probability & proof*.
* **Python + Flask + Chart.js:** Clean, readable code with minimal boilerplate — easy to test with `pytest` and easy to host anywhere.

---

## 4. How Data Flows Between Modules

1. **Inventory:** `demo-app/` $\rightarrow$ `sbom_parser.py` (`cdxgen`) $\rightarrow$ `reports/sbom.cdx.json` (55 components).
2. **Detection + Correlation:** `vulnerability_scanner.py` reads scanner findings and matches each CVE to a component in `sbom.cdx.json` using `purl` (e.g., `pkg:npm/axios@0.21.1`).
3. **Threat Intelligence:** `enrichment.py` adds **EPSS** (30-day exploitation probability) and **CISA KEV** (confirmed active exploitation).
4. **Context & Reachability:** `reachability.py` scans `demo-app/src/` to label each CVE `Reachable`, `Not demonstrated as reachable`, or `Unknown`.
5. **Decision & Output:** `risk_engine.py` assigns the decision (`FIX IMMEDIATELY`, `SCHEDULE REMEDIATION`, `MONITOR`, `NOT AFFECTED`), `vex_generator.py` builds VEX for proven `NOT AFFECTED` items, and `report_generator.py` saves JSON & HTML reports.

---

## 5. What Happens When You Click Each Dashboard Button

* **Run Scan (Auto):** Sends `POST /api/scan` with `{"mode": "auto"}`. Flask regenerates the real CycloneDX SBOM via `cdxgen`, runs Dependency-Check (or the clearly labeled demo fixture if Java/CLI is missing), queries live EPSS + CISA KEV (or cache), runs reachability & risk rules, refreshes all 6 files in `reports/`, and updates every chart and table.
* **Offline Showcase:** Sends `POST /api/scan` with `{"mode": "showcase"}`. Uses `sample-data/demo-showcase.json` so you can demonstrate all 4 decisions — including a CISA KEV `Listed` hit — even with zero internet access.
* **Inspect (on a CVE row):** Opens a modal showing the exact CVSS/EPSS/KEV explanations, reachability evidence lines, static-analysis limitations, decision reasons, and VEX details.
* **Sidebar Tabs (`Overview`, `SBOM Components`, `Policy & VEX`, `Reports & Export`):** Switches views without reloading the page; `Reports & Export` links to `GET /api/export/<filename>` to download any of the 6 artifacts.

---

## 6. How to Present Each Stage in Your Seminar (5-Minute Walkthrough)

1. **Start on the Overview screen:** Point out the **55 dependencies** vs **5 vulnerabilities**, and show the **Mode Badge** (be transparent that Dependency-Check is in Demo Fixture mode because Java/NVD isn't installed, while the SBOM and EPSS/KEV data are live!).
2. **Explain why CVSS alone fails:** Point to `minimist` (`CVSS 9.8 Critical`, `EPSS 4.58%`, not imported) vs `axios` (`CVSS 7.5 High`, `EPSS 8.52%`, directly imported in `externalClient.js`).
3. **Show the CVSS vs. EPSS scatter chart:** Explain that top-right = high severity + high likelihood.
4. **Click `Inspect` on `lodash` (`CVE-2021-23337`):** Show that although `lodash` is imported in `src/utils.js`, only `_.pick` and `_.capitalize` are used — `_.template` is never called, justifying `NOT AFFECTED`.
5. **Open the `Policy & VEX` tab:** Show `vex-report.json` (`state: "not_affected"`, `justification: "code_not_reachable"`) and explain why auditors love machine-readable VEX.

---

## 7. Questions Professors Commonly Ask (With Model Answers)

**Q1: Why isn't `minimist` (CVSS 9.8, not imported in `src/`) marked `NOT AFFECTED` automatically?**
> *Answer:* Absence of a direct `require('minimist')` in `src/` is only weak heuristic evidence. Basic static analysis cannot prove `minimist` isn't called dynamically or by a script at runtime. Per our policy, `NOT AFFECTED` requires concrete technical proof (like symbol-level inspection confirming the vulnerable function isn't called), so `minimist` stays `SCHEDULE REMEDIATION` rather than risking a false negative.

**Q2: What is the difference between CVSS, EPSS, and CISA KEV?**
> *Answer:* **CVSS** measures technical severity (0–10). **EPSS** estimates the probability of exploitation in the wild in the next 30 days. **CISA KEV** is a factual list of CVEs with confirmed real-world exploitation.

**Q3: Is this an official SEI/CISA SSVC implementation?**
> *Answer:* No — it is a transparent, **SSVC-inspired** decision model defined in `config/risk-policy.json` for educational prioritization, not a certified SSVC implementation.

**Q4: Why didn't you put `__init__.py` in the `platform/` folder?**
> *Answer:* Python has a built-in standard library module named `platform`. Putting `__init__.py` inside our `platform/` folder would shadow Python's stdlib `platform` module and break libraries like `requests` and `pytest`. Setting `pythonpath = platform` in `pytest.ini` avoids this cleanly.

**Q5: What are the main limitations of your reachability module?**
> *Answer:* It uses static regex/import inspection and targeted symbol matching rather than a full inter-procedural call graph or dynamic runtime tracing. We explicitly display this limitation in both the dashboard modal and HTML report.
