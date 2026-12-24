from unittest.mock import Mock

from streamlit.testing.v1 import AppTest

from threatlens import history, providers


def test_private_flow(tmp_path, monkeypatch):
    db = tmp_path / "live.db"
    original = history.history
    monkeypatch.setattr(history, "history", lambda scope, records=(): original(scope, records, db))
    monkeypatch.setenv("THREATLENS_LIVE", "1")
    for env in providers.KEYS.values():
        monkeypatch.setenv(env, "fixture-only")
    monkeypatch.setattr(providers, "_cache", {})
    monkeypatch.setattr(providers, "_until", {})
    payloads = [
        {"data": {"attributes": {"last_analysis_stats": {"malicious": 2}}}},
        {"data": {"abuseConfidenceScore": 60}},
        {"pulse_info": {"count": 1}},
    ]
    get = Mock(side_effect=[Mock(status_code=200, json=Mock(return_value=p)) for p in payloads])
    monkeypatch.setattr(providers.requests, "get", get)
    app = AppTest.from_file("../app.py", default_timeout=15).run()
    app.toggle[0].set_value(True).run()
    app.text_input[0].set_value("192.0.2.42")
    app.button[0].click().run()
    assert not app.exception and get.call_count == 3
    assert original("Live", path=db)[0]["score"] == 80
    app.toggle[0].set_value(False).run()
    app.radio[0].set_value("History").run()
    assert not app.exception and not app.metric
