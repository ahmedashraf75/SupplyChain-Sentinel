"""CISA Known Exploited Vulnerabilities (KEV) catalog client with local caching."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
KEV_EXPLANATION = (
    "CISA KEV tracks vulnerabilities with confirmed active exploitation in the wild."
)


class KEVClient:
    """Downloads, caches, and queries the official CISA KEV JSON catalog."""

    def __init__(
        self,
        cache_path: str | Path | None = None,
        cache_ttl_seconds: int = 86400,
        timeout: int = 15,
    ) -> None:
        default_cache = (
            Path(__file__).resolve().parents[2]
            / "reports"
            / "cache"
            / "cisa-kev-cache.json"
        )
        self.cache_path = Path(cache_path) if cache_path else default_cache
        self.cache_ttl_seconds = cache_ttl_seconds
        self.timeout = timeout

    def _load_cache_payload(self) -> dict[str, Any] | None:
        if not self.cache_path.exists():
            return None
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and "vulnerabilities" in data:
                return data
        except (OSError, json.JSONDecodeError):
            return None
        return None

    def _is_cache_fresh(self, payload: dict[str, Any]) -> bool:
        cached_epoch = payload.get("_cached_epoch")
        if not isinstance(cached_epoch, (int, float)):
            return False
        return (time.time() - cached_epoch) < self.cache_ttl_seconds

    def load_catalog(self) -> dict[str, Any]:
        """Load KEV catalog from fresh cache or live CISA feed, never inventing entries."""
        cached = self._load_cache_payload()
        if cached and self._is_cache_fresh(cached):
            return {
                "available": True,
                "source": "cache",
                "catalog_version": cached.get("catalogVersion", ""),
                "date_released": cached.get("dateReleased", ""),
                "retrieved_at": cached.get("_retrieved_at", ""),
                "index": self._build_index(cached.get("vulnerabilities") or []),
            }

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            response = requests.get(CISA_KEV_URL, timeout=self.timeout)
            response.raise_for_status()
            data = response.json()
            vulns = data.get("vulnerabilities")
            if not isinstance(vulns, list):
                raise ValueError("CISA KEV JSON missing 'vulnerabilities' list.")

            data["_cached_epoch"] = time.time()
            data["_retrieved_at"] = now_iso
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(data), encoding="utf-8")

            return {
                "available": True,
                "source": "cisa_kev_feed",
                "catalog_version": data.get("catalogVersion", ""),
                "date_released": data.get("dateReleased", ""),
                "retrieved_at": now_iso,
                "index": self._build_index(vulns),
            }
        except (requests.RequestException, ValueError) as exc:
            if cached:
                return {
                    "available": True,
                    "source": "stale_cache",
                    "warning": f"Live CISA KEV unavailable ({exc}); using cached catalog.",
                    "catalog_version": cached.get("catalogVersion", ""),
                    "date_released": cached.get("dateReleased", ""),
                    "retrieved_at": cached.get("_retrieved_at", ""),
                    "index": self._build_index(cached.get("vulnerabilities") or []),
                }
            return {
                "available": False,
                "source": "unavailable",
                "error": str(exc),
                "retrieved_at": now_iso,
                "index": {},
            }

    @staticmethod
    def _build_index(vulns: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        index: dict[str, dict[str, Any]] = {}
        for item in vulns:
            if not isinstance(item, dict):
                continue
            cve = str(item.get("cveID") or "").strip().upper()
            if cve:
                index[cve] = item
        return index

    def check_cve(self, cve_id: str, catalog: dict[str, Any] | None = None) -> dict[str, Any]:
        """Check whether a CVE is present in the CISA KEV catalog."""
        cat = catalog if catalog is not None else self.load_catalog()
        cve = cve_id.strip().upper()

        if not cat.get("available"):
            return {
                "cve_id": cve,
                "in_kev": None,
                "kev_status": "Unavailable",
                "kev_metadata": {},
                "source": "unavailable",
                "retrieved_at": cat.get("retrieved_at"),
                "error": cat.get("error", "CISA KEV catalog unavailable"),
                "explanation": KEV_EXPLANATION,
            }

        hit = cat["index"].get(cve)
        if hit:
            return {
                "cve_id": cve,
                "in_kev": True,
                "kev_status": "Listed",
                "kev_metadata": {
                    "vendorProject": hit.get("vendorProject", ""),
                    "product": hit.get("product", ""),
                    "vulnerabilityName": hit.get("vulnerabilityName", ""),
                    "dateAdded": hit.get("dateAdded", ""),
                    "dueDate": hit.get("dueDate", ""),
                    "requiredAction": hit.get("requiredAction", ""),
                    "knownRansomwareCampaignUse": hit.get(
                        "knownRansomwareCampaignUse", "Unknown"
                    ),
                },
                "source": cat.get("source"),
                "retrieved_at": cat.get("retrieved_at"),
                "explanation": KEV_EXPLANATION,
            }

        return {
            "cve_id": cve,
            "in_kev": False,
            "kev_status": "Not Listed",
            "kev_metadata": {},
            "source": cat.get("source"),
            "retrieved_at": cat.get("retrieved_at"),
            "explanation": KEV_EXPLANATION,
        }
