from streamlit.testing.v1 import AppTest


def test_search(monkeypatch):
    monkeypatch.delenv("THREATLENS_LIVE", raising=False)
    app = AppTest.from_file("../app.py", default_timeout=15).run()
    app.radio[0].set_value("IOC Investigation").run()
    app.text_input[0].set_value("192.0.2.42")
    app.button[0].click().run()
    assert not app.exception and app.metric[2].value == "IPv4"
    app.radio[0].set_value("Reports").run()
    assert app.metric and not app.exception
    app.radio[0].set_value("Settings").run()
    assert not app.exception
