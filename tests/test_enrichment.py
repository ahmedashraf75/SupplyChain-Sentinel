"""Deterministic unit tests for EPSS and CISA KEV enrichment (no internet required)."""

import json
from pathlib import Path

import requests

from analyzer.enrichment import enrich_findings
from analyzer.epss_client import EPSSClient
from analyzer.kev_client import KEVClient


class _FakeResponse:
    def __init__(self, payload: dict, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self) -> dict:
        return self._payload


def test_epss_client_success_and_cache(tmp_path: Path, monkeypatch) -> None:
    calls = {"count": 0}

    def fake_get(url, params=None, timeout=10):
        calls["count"] += 1
        return _FakeResponse(
            {
                "data": [
                    {
                        "cve": "CVE-2021-44906",
                        "epss": "0.12345",
                        "percentile": "0.89",
                        "date": "2026-11-30",
                    }
                ]
            }
        )

    monkeypatch.setattr("analyzer.epss_client.requests.get", fake_get)
    cache_file = tmp_path / "epss-cache.json"
    client = EPSSClient(cache_path=cache_file)

    first = client.get_epss("CVE-2021-44906")
    assert first["epss_status"] == "Available"
    assert first["epss_score"] == 0.12345
    assert first["source"] == "first_epss_api"
    assert calls["count"] == 1

    # Second call should hit fresh cache without calling network again
    client2 = EPSSClient(cache_path=cache_file)
    second = client2.get_epss("CVE-2021-44906")
    assert second["source"] == "cache"
    assert second["epss_score"] == 0.12345
    assert calls["count"] == 1


def test_epss_client_unavailable_never_invents_score(tmp_path: Path, monkeypatch) -> None:
    def failing_get(url, params=None, timeout=10):
        raise requests.Timeout("Connection timed out")

    monkeypatch.setattr("analyzer.epss_client.requests.get", failing_get)
    client = EPSSClient(cache_path=tmp_path / "epss-cache.json")

    res = client.get_epss("CVE-2021-3749")
    assert res["epss_score"] is None
    assert res["epss_status"] == "Unavailable"


def test_kev_client_matching_and_unavailable(tmp_path: Path, monkeypatch) -> None:
    def fake_get(url, timeout=15):
        return _FakeResponse(
            {
                "catalogVersion": "2026.11.30",
                "dateReleased": "2026-11-30",
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2021-44228",
                        "vendorProject": "Apache",
                        "product": "Log4j2",
                        "vulnerabilityName": "Log4Shell",
                        "dateAdded": "2021-12-10",
                        "dueDate": "2021-12-24",
                        "requiredAction": "Apply updates",
                        "knownRansomwareCampaignUse": "Known",
                    }
                ],
            }
        )

    monkeypatch.setattr("analyzer.kev_client.requests.get", fake_get)
    client = KEVClient(cache_path=tmp_path / "kev-cache.json")
    catalog = client.load_catalog()

    hit = client.check_cve("CVE-2021-44228", catalog=catalog)
    miss = client.check_cve("CVE-2021-3749", catalog=catalog)

    assert hit["in_kev"] is True
    assert hit["kev_status"] == "Listed"
    assert hit["kev_metadata"]["product"] == "Log4j2"

    assert miss["in_kev"] is False
    assert miss["kev_status"] == "Not Listed"

    # Offline test with empty cache
    def failing_get(url, timeout=15):
        raise requests.ConnectionError("Offline")

    monkeypatch.setattr("analyzer.kev_client.requests.get", failing_get)
    offline_client = KEVClient(cache_path=tmp_path / "missing-kev.json")
    offline_res = offline_client.check_cve("CVE-2021-44228")
    assert offline_res["in_kev"] is None
    assert offline_res["kev_status"] == "Unavailable"


def test_enrich_findings_combines_cvss_epss_kev(tmp_path: Path, monkeypatch) -> None:
    def fake_get(url, params=None, timeout=10):
        if "first.org" in url:
            return _FakeResponse(
                {
                    "data": [
                        {
                            "cve": "CVE-2021-3749",
                            "epss": "0.42",
                            "percentile": "0.95",
                            "date": "2026-11-30",
                        }
                    ]
                }
            )
        return _FakeResponse({"vulnerabilities": []})

    monkeypatch.setattr("requests.get", fake_get)

    epss_client = EPSSClient(cache_path=tmp_path / "e.json")
    kev_client = KEVClient(cache_path=tmp_path / "k.json")
    enriched = enrich_findings(
        [{"cve_id": "CVE-2021-3749", "component_name": "axios", "cvss_score": 7.5}],
        epss_client=epss_client,
        kev_client=kev_client,
    )

    assert len(enriched) == 1
    assert enriched[0]["cvss_severity"] == "HIGH"
    assert enriched[0]["epss_score"] == 0.42
    assert enriched[0]["in_kev"] is False
