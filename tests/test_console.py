from streamlit.testing.v1 import AppTest


def test_overview(monkeypatch):
    monkeypatch.delenv("THREATLENS_LIVE", raising=False)
    app = AppTest.from_file("../app.py", default_timeout=15).run()
    assert app.title[0].value == "Overview"
    app.radio[0].set_value("IOC Investigation").run()
    app.text_input[0].set_value("unknown.test")
    app.button[0].click().run()
    app.radio[0].set_value("Overview").run()
    assert not app.exception and app.metric[-1].value == "1"
