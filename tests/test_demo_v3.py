from threatlens.engine import investigate
from threatlens.demo import FIXTURES


def test_no_arbitrary_reputation():
    for value in (
        "8.8.8.8",
        "1.1.1.1",
        "google.com",
        "https://unknown.test/x",
        "9" * 64,
    ):
        assert investigate(value)["severity"] == "Unknown"
    for value in FIXTURES:
        assert investigate(value)["score"] is not None
