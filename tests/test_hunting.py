import json
from threatlens.engine import investigate
from threatlens.hunting import guidance, templates
from threatlens.reports import export


def test_untrusted_query():
    value = 'https://example.org/"|outputlookup?x=*'
    t = templates(value)
    assert "Sigma" not in t
    assert value not in str(t) and "|outputlookup" not in str(t)
    assert all("https://" not in item for item in export([investigate(value)]))


def test_sigma():
    rule = json.loads(templates("example.org")["Sigma"])
    assert rule["detection"]["selection"] == [{"QueryName":"example.org"}]
    assert "Sigma" not in templates("a"*64)


def test_response():
    record = investigate("unknown.test")
    assert "unassessed" in guidance(record)["summary"]
    assert "Preserve" in str(guidance(record, {"matched": 1}))
