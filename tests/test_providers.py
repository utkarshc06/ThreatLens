from unittest.mock import Mock
import pytest
from threatlens import providers as p


@pytest.fixture(autouse=True)
def reset(monkeypatch):
    for env in p.KEYS.values():
        monkeypatch.setenv(env, "test-secret")
    p._cache.clear()
    p._until.clear()
    yield
    p._cache.clear()
    p._until.clear()


def test_passive(monkeypatch):
    response = Mock(status_code=200)
    response.json.return_value = {"data": {"attributes": {"last_analysis_stats": {"malicious": 2}}}}
    get = Mock(return_value=response)
    monkeypatch.setattr(p.requests, "get", get)
    args = ("VirusTotal", "URL", "https://example.org/path")
    assert p.lookup(*args)["malicious"] == 2
    assert p.lookup(*args)["cached"]
    get.assert_called_once()
    assert get.call_args.args[0].startswith("https://www.virustotal.com/api/v3/urls/")
    assert "example.org" not in get.call_args.args[0]
    assert not get.call_args.kwargs["allow_redirects"]
    assert get.call_args.kwargs["timeout"]


def test_other_sources():
    assert p.parse("AbuseIPDB", {"data": {"abuseConfidenceScore": 31}})["confidence"] == 31
    assert p.parse("OTX", {"pulse_info": {"count": 3}})["pulses"] == 3


def test_backoff(monkeypatch):
    get = Mock(return_value=Mock(status_code=429, headers={"Retry-After": "120"}))
    monkeypatch.setattr(p.requests, "get", get)
    for _ in range(2):
        assert p.lookup("OTX", "domain", "example.org") == {"status": "Rate limited"}
    get.assert_called_once()
