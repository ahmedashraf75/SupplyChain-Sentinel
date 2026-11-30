"""FIRST EPSS API client with local caching and safe 'Unavailable' fallback."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_EXPLANATION = (
    "EPSS estimates the probability (0.0 to 1.0) that a vulnerability "
    "will be exploited in the wild within the next 30 days."
)


class EPSSClient:
    """Queries FIRST EPSS API with timeout, JSON caching, and no fabricated scores."""

    def __init__(
        self,
        cache_path: str | Path | None = None,
        cache_ttl_seconds: int = 86400,
        timeout: int = 10,
    ) -> None:
        default_cache = (
            Path(__file__).resolve().parents[2]
            / "reports"
            / "cache"
            / "epss-cache.json"
        )
        self.cache_path = Path(cache_path) if cache_path else default_cache
        self.cache_ttl_seconds = cache_ttl_seconds
        self.timeout = timeout
        self._cache: dict[str, dict[str, Any]] = self._load_cache()

    def _load_cache(self) -> dict[str, dict[str, Any]]:
        if not self.cache_path.exists():
            return {}
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_cache(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(json.dumps(self._cache, indent=2), encoding="utf-8")

    def _is_fresh(self, entry: dict[str, Any]) -> bool:
        cached_ts = entry.get("cached_epoch")
        if not isinstance(cached_ts, (int, float)):
            return False
        return (time.time() - cached_ts) < self.cache_ttl_seconds

    def get_epss(self, cve_id: str) -> dict[str, Any]:
        """Return EPSS info for one CVE, using fresh cache or live FIRST API."""
        cve = cve_id.strip().upper()
        result = self.get_epss_batch([cve])
        return result[cve]

    def get_epss_batch(self, cve_ids: list[str]) -> dict[str, dict[str, Any]]:
        """Fetch EPSS scores for multiple CVEs in one API request when possible."""
        normalized = [c.strip().upper() for c in cve_ids if c and c.strip()]
        results: dict[str, dict[str, Any]] = {}
        to_fetch: list[str] = []

        for cve in dict.fromkeys(normalized):
            cached = self._cache.get(cve)
            if cached and self._is_fresh(cached):
                entry = dict(cached)
                entry["source"] = "cache"
                results[cve] = entry
            else:
                to_fetch.append(cve)

        if not to_fetch:
            return results

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        now_epoch = time.time()

        try:
            response = requests.get(
                EPSS_API_URL,
                params={"cve": ",".join(to_fetch)},
                timeout=self.timeout,
            )
            response.raise_for_status()
            payload = response.json()
            rows = payload.get("data") or []
            by_cve = {
                str(row.get("cve", "")).upper(): row
                for row in rows
                if isinstance(row, dict)
            }

            for cve in to_fetch:
                row = by_cve.get(cve)
                if row and row.get("epss") is not None:
                    entry = {
                        "cve_id": cve,
                        "epss_score": float(row["epss"]),
                        "epss_percentile": (
                            float(row["percentile"])
                            if row.get("percentile") is not None
                            else None
                        ),
                        "epss_date": str(row.get("date") or now_iso[:10]),
                        "retrieved_at": now_iso,
                        "epss_status": "Available",
                        "source": "first_epss_api",
                        "cached_epoch": now_epoch,
                        "explanation": EPSS_EXPLANATION,
                    }
                    self._cache[cve] = entry
                else:
                    entry = {
                        "cve_id": cve,
                        "epss_score": None,
                        "epss_percentile": None,
                        "epss_date": now_iso[:10],
                        "retrieved_at": now_iso,
                        "epss_status": "Not Found",
                        "source": "first_epss_api",
                        "cached_epoch": now_epoch,
                        "explanation": EPSS_EXPLANATION,
                    }
                results[cve] = entry

            self._save_cache()
        except (requests.RequestException, ValueError, KeyError) as exc:
            # Never invent scores when API fails; use stale cache if present, else Unavailable.
            for cve in to_fetch:
                stale = self._cache.get(cve)
                if stale:
                    entry = dict(stale)
                    entry["source"] = "stale_cache"
                    entry["warning"] = f"Live EPSS API unavailable ({exc}); using cached value."
                    results[cve] = entry
                else:
                    results[cve] = {
                        "cve_id": cve,
                        "epss_score": None,
                        "epss_percentile": None,
                        "epss_date": None,
                        "retrieved_at": now_iso,
                        "epss_status": "Unavailable",
                        "source": "unavailable",
                        "error": str(exc),
                        "explanation": EPSS_EXPLANATION,
                    }

        return results
