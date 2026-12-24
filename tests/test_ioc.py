import pytest
from threatlens.ioc import detect


@pytest.mark.parametrize("value,kind", [
    ("192.0.2.1", "IPv4"), ("2001:db8::1", "IPv6"), ("Example.org", "domain"),
    ("https://[::1]:443/a", "URL"), ("a"*32, "MD5"), ("A"*40, "SHA-1"),
    ("f"*64, "SHA-256")])
def test_types(value, kind):
    assert detect(value)[0] == kind


@pytest.mark.parametrize("value", ["", "a\n", "a b.org", "999.0.0.1", "-a.co", "a..b",
    "https://x:y@example.org", "http://a.co:65536", "file:///etc", "x"*2049, "::1%eth0"])
def test_invalid(value):
    with pytest.raises(ValueError):
        detect(value)
