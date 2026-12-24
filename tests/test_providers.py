from datetime import datetime, timezone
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
        result = p.lookup("OTX", "domain", "example.org")
        assert result["status"] == "Rate limited"
        assert 0 < result["retry_after_seconds"] <= 120
    get.assert_called_once()


@pytest.mark.parametrize("header, expected", [
    (" 125 ", 125), ("0", 60), (None, 60), ("invalid", 60), ("-1", 60),
    ("Thu, 24 Dec 2026 12:02:01 GMT", 121),
    ("Thu, 24 Dec 2026 11:59:00 GMT", 60),
])
def test_retry_seconds(header, expected):
    now = datetime(2026, 12, 24, 12, tzinfo=timezone.utc)
    assert p.retry_seconds(header, now) == expected


@pytest.mark.parametrize("status", [429, 503])
def test_concurrent_cooldown(monkeypatch, status):
    monkeypatch.setattr(p, "time", Mock(monotonic=Mock(return_value=10)))

    def respond(*args, **kwargs):
        # Another response set a longer deadline while this request was in flight.
        p._until["OTX"] = 310
        return Mock(status_code=status, headers={"Retry-After": "90"})

    get = Mock(side_effect=respond)
    monkeypatch.setattr(p.requests, "get", get)
    assert p.lookup("OTX", "domain", "example.org")["retry_after_seconds"] == 300
    assert p.lookup("OTX", "domain", "example.net")["retry_after_seconds"] == 300
    get.assert_called_once()


def test_displayed_delay_ignores_float_noise():
    assert p.limited(120.00000000001)["retry_after_seconds"] == 120
    assert p.limited(120.2)["retry_after_seconds"] == 121
    assert p.limited(0.00000001)["retry_after_seconds"] == 1
