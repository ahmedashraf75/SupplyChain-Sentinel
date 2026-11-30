"""Basic, transparent static reachability analysis for Node.js/JavaScript projects.

Note on design & limitations:
- Performs static import/require inspection, SBOM reverse-dependency tracing,
  and targeted symbol checks (extensible for future AST/call-graph analyzers).
- Basic static inspection CANNOT prove complete runtime exploitability or absence
  of dynamic loading (e.g., eval, computed require(), or CLI scripts).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}

REQUIRE_RE = re.compile(r"""require\s*\(\s*['"]([^'"]+)['"]\s*\)""")
IMPORT_FROM_RE = re.compile(r"""import\s+(?:.+?\s+from\s+)?['"]([^'"]+)['"]""")
DYNAMIC_REQUIRE_RE = re.compile(r"""require\s*\(\s*[^'"\s)]""")

STATIC_ANALYSIS_LIMITATION = (
    "Basic static inspection checks source imports, SBOM dependency links, and "
    "known symbol usage; it cannot prove complete runtime reachability or rule out "
    "dynamic require() calls."
)

# Extensible CVE-to-vulnerable-symbol rules for proof-backed VEX justification.
# Future call-graph analyzers can extend or replace this lookup table.
VULNERABLE_SYMBOL_RULES: dict[str, dict[str, Any]] = {
    "CVE-2021-23337": {
        "package": "lodash",
        "vulnerable_symbols": ["template"],
        "description": "Vulnerability affects lodash.template() only.",
    },
}


def _normalize_package_specifier(specifier: str) -> str:
    """Extract the npm package name from an import/require specifier."""
    if specifier.startswith(".") or specifier.startswith("/"):
        return ""
    if specifier.startswith("@"):
        parts = specifier.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else specifier
    return specifier.split("/", 1)[0]


def scan_source_imports(project_path: str | Path) -> dict[str, Any]:
    """Inspect source files (excluding node_modules) for static require/import statements."""
    root = Path(project_path)
    src_root = root / "src" if (root / "src").is_dir() else root

    imports_by_pkg: dict[str, list[dict[str, Any]]] = {}
    file_contents: dict[Path, str] = {}
    dynamic_requires: list[dict[str, Any]] = []

    for path in sorted(src_root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in JS_EXTENSIONS:
            continue
        if "node_modules" in path.parts:
            continue

        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue

        file_contents[path] = text
        rel_path = str(path.relative_to(root)).replace("\\", "/")

        for line_no, line in enumerate(text.splitlines(), start=1):
            for match in REQUIRE_RE.finditer(line):
                pkg = _normalize_package_specifier(match.group(1))
                if pkg:
                    imports_by_pkg.setdefault(pkg.lower(), []).append(
                        {
                            "file": rel_path,
                            "line": line_no,
                            "statement": line.strip(),
                            "kind": "require",
                        }
                    )
            for match in IMPORT_FROM_RE.finditer(line):
                pkg = _normalize_package_specifier(match.group(1))
                if pkg:
                    imports_by_pkg.setdefault(pkg.lower(), []).append(
                        {
                            "file": rel_path,
                            "line": line_no,
                            "statement": line.strip(),
                            "kind": "import",
                        }
                    )
            if DYNAMIC_REQUIRE_RE.search(line):
                dynamic_requires.append(
                    {"file": rel_path, "line": line_no, "statement": line.strip()}
                )

    return {
        "imports_by_pkg": imports_by_pkg,
        "file_contents": file_contents,
        "dynamic_requires": dynamic_requires,
        "scanned_files_count": len(file_contents),
    }


def _build_reverse_sbom_graph(sbom_data: dict[str, Any]) -> tuple[dict[str, set[str]], dict[str, str]]:
    """Return (reverse_dependents_map, ref_to_name_map) from parsed SBOM."""
    ref_to_name: dict[str, str] = {}
    for comp in sbom_data.get("components") or []:
        ref = comp.get("bom_ref") or comp.get("purl") or ""
        if ref:
            ref_to_name[ref] = str(comp.get("name") or "").lower()

    reverse_map: dict[str, set[str]] = {}
    for parent_ref, children in (sbom_data.get("dependency_graph") or {}).items():
        for child_ref in children or []:
            reverse_map.setdefault(child_ref, set()).add(parent_ref)
    return reverse_map, ref_to_name


def _strip_js_comments(text: str) -> str:
    """Remove JS line and block comments so comment text does not trigger false symbol hits."""
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", text)
    return re.sub(r"//.*", "", no_block)


def _check_vulnerable_symbols(
    cve_id: str,
    pkg_name: str,
    import_hits: list[dict[str, Any]],
    file_contents: dict[Path, str],
    project_root: Path,
) -> dict[str, Any] | None:
    """Check whether specific CVE-affected symbols are referenced in files importing the package."""
    rule = VULNERABLE_SYMBOL_RULES.get(cve_id.upper())
    if not rule or rule["package"] != pkg_name.lower():
        return None

    vulnerable_syms = rule["vulnerable_symbols"]
    matched_calls: list[str] = []
    observed_calls: set[str] = set()

    for path, raw_text in file_contents.items():
        rel_path = str(path.relative_to(project_root)).replace("\\", "/")
        if not any(hit["file"] == rel_path for hit in import_hits):
            continue

        text = _strip_js_comments(raw_text)

        # Capture member calls like _.pick(...), _.capitalize(...), lodash.template(...)
        for sym_match in re.finditer(r"\b[A-Za-z_$][\w$]*\.([A-Za-z_$][\w$]*)\s*\(", text):
            observed_calls.add(sym_match.group(1))
        for sym in vulnerable_syms:
            if re.search(rf"\b{re.escape(sym)}\b", text):
                matched_calls.append(f"{rel_path}:{sym}")

    return {
        "rule_applied": rule["description"],
        "vulnerable_symbols": vulnerable_syms,
        "vulnerable_symbol_referenced": bool(matched_calls),
        "matched_references": matched_calls,
        "observed_safe_calls": sorted(observed_calls),
    }


def analyze_reachability(
    findings: list[dict[str, Any]],
    project_path: str | Path,
    sbom_data: dict[str, Any],
) -> list[dict[str, Any]]:
    """Evaluate reachability for each vulnerability finding using static + SBOM evidence."""
    project_root = Path(project_path)
    source_scan = scan_source_imports(project_root)
    imports_by_pkg = source_scan["imports_by_pkg"]
    file_contents = source_scan["file_contents"]
    dynamic_reqs = source_scan["dynamic_requires"]

    reverse_map, ref_to_name = _build_reverse_sbom_graph(sbom_data)
    root_ref = (sbom_data.get("root_component") or {}).get("bom_ref", "")

    analyzed: list[dict[str, Any]] = []
    for item in findings:
        pkg = str(item.get("component_name") or item.get("package_name") or "").lower()
        bom_ref = str(item.get("bom_ref") or item.get("purl") or "")
        cve_id = str(item.get("cve_id") or "").upper()
        sbom_matched = bool(item.get("sbom_matched", True))

        import_hits = imports_by_pkg.get(pkg, [])
        parents = reverse_map.get(bom_ref, set()) if bom_ref else set()
        non_root_parents = [
            ref_to_name.get(p, p) for p in parents if p != root_ref
        ]
        imported_parents = [p for p in non_root_parents if p in imports_by_pkg]

        symbol_check = None
        if import_hits:
            symbol_check = _check_vulnerable_symbols(
                cve_id, pkg, import_hits, file_contents, project_root
            )

        evidence: list[str] = []
        if not sbom_matched:
            status = "Unknown"
            evidence_type = "unknown"
            evidence.append("Component was not matched to the project SBOM.")
        elif import_hits:
            for hit in import_hits:
                evidence.append(
                    f"Direct import in {hit['file']}:{hit['line']} ({hit['statement']})"
                )
            if symbol_check and not symbol_check["vulnerable_symbol_referenced"] and not dynamic_reqs:
                status = "Not demonstrated as reachable"
                evidence_type = "direct_evidence"
                evidence.append(
                    f"Symbol inspection: {symbol_check['rule_applied']} "
                    f"Observed calls: {', '.join(symbol_check['observed_safe_calls']) or 'none'}; "
                    f"vulnerable symbol(s) {symbol_check['vulnerable_symbols']} not referenced."
                )
            else:
                status = "Reachable"
                evidence_type = "direct_evidence"
        elif imported_parents:
            status = "Unknown"
            evidence_type = "heuristic"
            evidence.append(
                f"Not directly imported in source files, but transitive dependency of "
                f"imported package(s): {', '.join(sorted(set(imported_parents)))}."
            )
        elif dynamic_reqs:
            status = "Unknown"
            evidence_type = "unknown"
            evidence.append(
                "No static import found, but dynamic require() exists in source files."
            )
        else:
            status = "Not demonstrated as reachable"
            evidence_type = "heuristic"
            evidence.append(
                f"No static require/import of '{pkg}' found across "
                f"{source_scan['scanned_files_count']} source files and no active transitive callers found in SBOM."
            )

        record = dict(item)
        record.update(
            {
                "reachability_status": status,
                "reachability_evidence_type": evidence_type,
                "reachability_evidence": evidence,
                "symbol_analysis": symbol_check,
                "reachability_limitation": STATIC_ANALYSIS_LIMITATION,
            }
        )
        analyzed.append(record)

    return analyzed
