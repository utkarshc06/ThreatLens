from unittest.mock import Mock

from streamlit.testing.v1 import AppTest

from threatlens import providers


def test_private_flow(monkeypatch):
    monkeypatch.delenv("THREATLENS_THREATFOX", raising=False)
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
    app.radio[0].set_value("IOC Investigation").run()
    app.text_input[0].set_value("192.0.2.42")
    app.button[0].click().run()
    assert not app.exception and get.call_count == 3
    app.radio[0].set_value("Reports").run()
    assert app.metric[0].value == "80 / 100"
    other = AppTest.from_file("../app.py", default_timeout=15).run()
    other.toggle[0].set_value(True).run()
    other.radio[0].set_value("Reports").run()
    assert not other.exception and not other.metric
    assert not other.session_state["live_cache"]
    assert app.session_state["live_cache"]
    assert app.session_state["live_history"].recent()[0]["score"] == 80
    app.toggle[0].set_value(False).run()
    app.radio[0].set_value("Reports").run()
    assert not app.exception and not app.metric
