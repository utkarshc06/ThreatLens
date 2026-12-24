import csv
import io
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from threatlens import providers
from threatlens.engine import investigate, score
from threatlens.reports import batch, export


@pytest.mark.parametrize("points, label", [
    (0, "Low"), (29, "Low"), (30, "Medium"), (59, "Medium"),
    (60, "High"), (84, "High"), (85, "Critical"), (100, "Critical"),
])
def test_thresholds(points, label):
    assert score({"AbuseIPDB": {"confidence": points}})["severity"] == label


def test_score_cap():
    result = score({"VirusTotal": dict(malicious=20, suspicious=2),
                    "AbuseIPDB": dict(confidence=99), "OTX": dict(pulses=25)})
    assert result["score"] == 100 and result["bonus"] == 20
    assert result["signals"] == {"VirusTotal": 80, "AbuseIPDB": 99, "OTX": 30}


def test_demo_exports(monkeypatch):
    get = Mock(side_effect=AssertionError("Unexpected network request"))
    monkeypatch.setattr(providers.requests, "get", get)
    reports = [investigate(v) for v in batch(Path("samples/indicators.csv").read_bytes())]
    data, table = export(reports)
    for rows in (json.loads(data), list(csv.DictReader(io.StringIO(table)))):
        assert len(rows) == 8 and all(row["mode"] == "Simulated" for row in rows)
        assert {r["kind"] for r in rows} == {
            "IPv4", "IPv6", "domain", "URL", "MD5", "SHA-1", "SHA-256"}
        assert rows[-1]["severity"] == "Unknown"
    with pytest.raises(ValueError):
        batch(Path("samples/invalid.csv").read_bytes())
    get.assert_not_called()


def test_cache_and_cooldown_expiry(monkeypatch):
    clock = Mock(return_value=0)
    monkeypatch.setattr(providers, "time", Mock(monotonic=clock))
    monkeypatch.setattr(providers, "_cache", {})
    monkeypatch.setattr(providers, "_until", {})
    monkeypatch.setenv("OTX_API_KEY", "fixture-only")
    success = Mock(status_code=200)
    success.json.return_value = {"pulse_info": {"count": 1}}
    limited = Mock(status_code=429, headers={"Retry-After": "120"})
    get = Mock(side_effect=[success, limited, success])
    monkeypatch.setattr(providers.requests, "get", get)
    args = ("OTX", "domain", "example.org")
    assert providers.lookup(*args)["pulses"] == 1
    clock.return_value = 899
    assert providers.lookup(*args)["cached"]
    clock.return_value = 900
    assert providers.lookup(*args)["status"] == "Rate limited"
    clock.return_value = 1019
    assert providers.lookup(*args)["status"] == "Rate limited"
    assert get.call_count == 2
    clock.return_value = 1020
    assert providers.lookup(*args)["status"] == "OK"
    assert get.call_count == 3
