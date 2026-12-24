import json
from pathlib import Path
import pytest
from threatlens.reports import batch, export


def test_samples():
    assert len(batch(Path("samples/indicators.csv").read_bytes())) == 8
    assert batch(b"ioc\nA.test\na.test") == ["a.test"]


@pytest.mark.parametrize("raw", [b"ioc", b"bad\na.test", b"ioc\nbad", b"ioc\na.test,x",
    b"ioc\n"+b"a.test\n"*51, b"x"*65537, b"ioc\n\xff"])
def test_bounds(raw):
    with pytest.raises(ValueError):
        batch(raw)


def test_export():
    rows = [{"mode": "Simulated", "providers": {"test": {"isp": " =1+1"}}}]
    data, table = export(rows)
    assert json.loads(data) == rows
    assert "' =1+1" in table and "Simulated" in table
