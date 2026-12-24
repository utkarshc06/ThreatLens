from pathlib import Path
import pytest
from threatlens.exposure import FIELDS, canonical, correlate, events
from threatlens.reports import batch


@pytest.mark.parametrize("suffix,file", [("csv","indicators"), ("json","scenario")])
def test_matches(suffix, file):
    values = batch(Path("samples/"+file+".csv").read_bytes())
    rows = events(Path("samples/security."+suffix).read_bytes())
    result = correlate(rows, values, {k:k for k in FIELDS})
    assert result["matched"] == 3 and result["hosts"] == ["LAB-08", "LAB-09"]
    assert result["first"] < result["last"]


def test_exact():
    assert canonical("https://EXAMPLE.org:443/A") == canonical("https://example.org/A")
    assert canonical("https://example.org/a") != canonical("https://example.org/A")
    assert canonical("2001:0db8::1") == canonical("2001:db8::1")
    assert not correlate([{"d":"a.example.org"}], ["example.org"], {"domain":"d"})["matched"]


@pytest.mark.parametrize("raw", [b"a,a\n1,2", b"[]", b'[{"x":[]}]', b"x"*1048577,
                                  b'[{"x":1,"x":2}]', b"a\n"+5001*b"x\n"])
def test_invalid(raw):
    with pytest.raises(ValueError):
        events(raw)
