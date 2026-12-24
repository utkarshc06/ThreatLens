import json
from unittest.mock import Mock

import pytest
from streamlit.testing.v1 import AppTest

from threatlens.engine import investigate
from threatlens import providers as p
from threatlens.reports import export


def test_offline(monkeypatch):
    get = Mock(side_effect=AssertionError("Network prohibited"))
    monkeypatch.setattr(p.requests, "get", get)
    monkeypatch.setenv("VT_API_KEY", "private-test-marker")
    monkeypatch.setenv("THREATLENS_LIVE", "1")
    r = investigate("unknown.test")
    assert r["mode"] == "Simulated" and r["severity"] == "Unknown"
    assert all("Simulated" in item for item in export([r]))
    app = AppTest.from_file("../app.py", default_timeout=15).run()
    assert app.toggle[0].value is False
    app.radio[0].set_value("Bulk analysis").run()
    assert not app.exception
    app.radio[0].set_value("Settings").run()
    assert "private-test-marker" not in str(app.text)
    get.assert_not_called()


@pytest.mark.parametrize("response", [
    Mock(status_code=403), Mock(status_code=302), Mock(status_code=404),
    Mock(status_code=200, json=lambda: {"data": {"attributes": {"country": "private-test-marker"}}}),
    Mock(status_code=200, json=lambda: {"data": None}),
    p.requests.Timeout("private-test-marker")])
def test_fail_closed(monkeypatch, response):
    monkeypatch.setattr(p, "_cache", {})
    monkeypatch.setattr(p, "_until", {})
    monkeypatch.setenv("VT_API_KEY", "private-test-marker")
    monkeypatch.setattr(p.requests, "get", Mock(side_effect=[response]))
    result = p.lookup("VirusTotal", "domain", "example.org")
    assert result["status"] != "OK"
    assert "private-test-marker" not in json.dumps(result)


def test_missing(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    assert p.lookup("VirusTotal", "domain", "example.org") == {"status": "No key"}
