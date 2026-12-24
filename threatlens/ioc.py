import re
from ipaddress import ip_address
from urllib.parse import urlsplit


def host_type(value):
    try:
        return f"IPv{ip_address(value).version}"
    except ValueError:
        labels = value.split(".")
        if (len(value) <= 253 and len(labels) >= 2
                and re.fullmatch("[A-Za-z]{2,63}", labels[-1])
                and all(re.fullmatch("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", x)
                        for x in labels)):
            return "domain"
        raise ValueError("Invalid host") from None


def detect(raw):
    if not isinstance(raw, str) or len(raw) > 2048:
        raise ValueError
    value = raw.strip(" ")
    if not re.fullmatch(r"[!-~]+", value) or "\\" in value:
        raise ValueError
    hashes = {32: "MD5", 40: "SHA-1", 64: "SHA-256"}
    if len(value) in hashes and re.fullmatch("[a-fA-F0-9]+", value):
        return hashes[len(value)], value.lower()
    if "://" in value:
        parts = urlsplit(value)
        if (parts.scheme not in ("http", "https") or not parts.hostname
                or "@" in parts.netloc or "%" in parts.netloc or parts.port == 0
                or not re.fullmatch(r"(?:\[[\da-fA-F:.]+\]|[\w.-]+)(?::\d+)?", parts.netloc)
                or re.search(r"%(?![\da-fA-F]{2})", value)):
            raise ValueError
        host_type(parts.hostname)
        return "URL", value
    if "%" in value:
        raise ValueError
    kind = host_type(value)
    return kind, value.lower() if kind == "domain" else str(ip_address(value))
