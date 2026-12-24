from pathlib import Path
from unittest.mock import Mock

import pytest
from threatlens.cases import snapshot, build_case
from threatlens.document import dossier, pdf
from threatlens.engine import investigate
from threatlens.exposure import events, correlate, FIELDS, canonical
from threatlens.providers import lookup
from threatlens.reports import batch


def test_offline_case(monkeypatch):
    forbidden = Mock(side_effect=AssertionError("no outbound requests"))
    monkeypatch.setattr("requests.sessions.Session.request", forbidden)
    values = batch(Path("samples/scenario.csv").read_bytes())
    reports = [investigate(v) for v in values]
    logs = events(Path("samples/security.json").read_bytes())
    analysis = correlate(logs, values, {k:k for k in FIELDS})
    analysis["reviewed"] = list(map(canonical, values))
    items = snapshot(reports, analysis)
    case = build_case("Synthetic review", items, "Escalated", "Review proxy actions", "")
    package = dossier(items, case)
    assert package["case"]["hosts"] == ["LAB-08", "LAB-09"]
    assert all(i["exposure"]["matched"] == 1 for i in items)
    assert b"%PDF" in pdf(package)
    forbidden.assert_not_called()


@pytest.mark.parametrize("name, payload", [
    ("AbuseIPDB", {"data": {"abuseConfidenceScore": 20, "hostnames": 10}}),
    ("VirusTotal", {"data":{"attributes":{"redirection_chain": "invalid"}}}),
    ("VirusTotal", {"data":{"attributes":{"last_analysis_results":{"x":{"result":"private-marker"}}}}}),
])
def test_bad_fields(name, payload, monkeypatch):
    from threatlens import providers
    monkeypatch.setenv(providers.KEYS[name], "private-marker")
    monkeypatch.setattr(providers, "_until", {})
    response = Mock(status_code=200, json=Mock(return_value=payload))
    monkeypatch.setattr(providers.requests, "get", Mock(return_value=response))
    assert lookup(name, "IPv4", "192.0.2.11", cache={}) == {"status":"Invalid response"}


def test_field_mapping():
    data = [{"remote":"192.0.2.42", "device":"LAB", "ts":"2026-01-01T03:00:00+03:00"}]
    result = correlate(data, ["192.0.2.42"], {"source_ip":"remote","hostname":"device","timestamp":"ts"})
    assert result["first"].startswith("2026-01-01T00:00") and result["hosts"] == ["LAB"]
