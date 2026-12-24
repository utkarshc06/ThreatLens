import os
import time
from base64 import urlsafe_b64encode
from threading import Lock

import requests

KEYS = {"VirusTotal": "VT_API_KEY", "AbuseIPDB": "ABUSEIPDB_API_KEY", "OTX": "OTX_API_KEY"}
_cache = {}
_until = {}
_lock = Lock()


def endpoint(name, kind, value, key):
    if name == "VirusTotal":
        group = {"domain": "domains", "URL": "urls", "IPv4": "ip_addresses",
                 "IPv6": "ip_addresses"}.get(kind, "files")
        if kind == "URL":
            value = urlsafe_b64encode(value.encode()).decode().rstrip("=")
        return f"https://www.virustotal.com/api/v3/{group}/{value}", {"x-apikey": key}, {}
    if name == "AbuseIPDB":
        if not kind.startswith("IP"):
            return None
        return "https://api.abuseipdb.com/api/v2/check", {"Key": key}, {
            "ipAddress": value, "maxAgeInDays": 90}
    if kind == "URL":
        return None
    group = kind if kind in ("IPv4", "IPv6", "domain") else "file"
    return f"https://otx.alienvault.com/api/v1/indicators/{group}/{value}/general", {
        "X-OTX-API-KEY": key}, {}


def count(value):
    if type(value) is not int or value < 0:
        raise ValueError
    return value


def parse(name, body):
    if name == "VirusTotal":
        a = body["data"]["attributes"]
        stats = a.get("last_analysis_stats") or {}
        fields = {k: a.get(k) for k in ("country", "asn", "as_owner", "reputation")}
        votes = {k: count(stats.get(k, 0)) for k in
                 ("malicious", "suspicious", "harmless", "undetected")}
        return {**fields, **votes} if sum(votes.values()) else fields
    if name == "AbuseIPDB":
        a = body["data"]
        confidence = count(a["abuseConfidenceScore"])
        if confidence > 100:
            raise ValueError
        return dict(country=a.get("countryCode"), isp=a.get("isp"), confidence=confidence)
    return dict(pulses=count(body["pulse_info"]["count"]))


def lookup(name, kind, value):
    key = os.getenv(KEYS[name])
    spec = endpoint(name, kind, value, key)
    if not spec:
        return {"status": "Unsupported"}
    if not key:
        return {"status": "No key"}
    url, headers, params = spec
    token = name, kind, value
    with _lock:
        now = time.monotonic()
        expiry, data = _cache.get(token, (0, None))
        if expiry > now:
            return dict(data, cached=True)
        if _until.get(name, 0) > now:
            return {"status": "Rate limited"}
        _until[name] = now + (15 if name == "VirusTotal" else 1)
    try:
        response = requests.get(url, headers={**headers, "Accept": "application/json"},
                                params=params, timeout=(3, 8), allow_redirects=False)
        code = response.status_code
        if code == 429:
            delay = response.headers.get("Retry-After", "")
            seconds = int(delay) if delay.isdecimal() and len(delay) <= 8 else 60
            with _lock:
                _until[name] = time.monotonic() + max(60, seconds)
            return {"status": "Rate limited"}
        if code != 200:
            return {"status": {401: "Unauthorized", 403: "Forbidden",
                               404: "No record"}.get(code, f"HTTP {code}")}
        data = {"status": "OK", **parse(name, response.json())}
        if any(type(v) not in (int, str, type(None)) or key in str(v) for v in data.values()):
            raise ValueError
    except requests.RequestException:
        return {"status": "Request failed"}
    except (KeyError, TypeError, ValueError, AttributeError):
        return {"status": "Invalid response"}
    with _lock:
        if len(_cache) >= 512:
            _cache.pop(next(iter(_cache)))
        _cache[token] = time.monotonic() + 900, data
    return data
