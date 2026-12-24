def test_dependencies():
    import pandas, plotly, pytest, requests, sqlite3, streamlit
    assert sqlite3.sqlite_version
