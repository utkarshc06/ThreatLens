import os
import time
from base64 import urlsafe_b64encode
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from math import ceil
from threading import Lock

import requests

from . import threatfox
from .evidence import abuse_fields, bounded, otx_fields, vt_fields

KEYS = {"VirusTotal": "VT_API_KEY", "AbuseIPDB": "ABUSEIPDB_API_KEY", "OTX": "OTX_API_KEY",
        "ThreatFox": "THREATFOX_API_KEY"}
_cache = {}
_until = {}
_lock = Lock()


def endpoint(name, kind, value, key):
    if name == "ThreatFox":
        if kind not in ("MD5", "SHA-256"):
            return None
        return threatfox.URL, {"Auth-Key": key}, {"query": "search_hash", "hash": value}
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
            "ipAddress": value, "maxAgeInDays": 90, "verbose": "true"}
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
    if name == "ThreatFox":
        return threatfox.associations(body)
    if name == "VirusTotal":
        a = body["data"]["attributes"]
        stats = a.get("last_analysis_stats") or {}
        fields = vt_fields(a)
        votes = {k: count(stats.get(k, 0)) for k in
                 ("malicious", "suspicious", "harmless", "undetected")}
        return {**fields, **votes} if sum(votes.values()) else fields
    if name == "AbuseIPDB":
        a = body["data"]
        confidence = count(a["abuseConfidenceScore"])
        if confidence > 100:
            raise ValueError
        return dict(country=a.get("countryCode"), isp=a.get("isp"), confidence=confidence, **abuse_fields(a))
    info = body["pulse_info"]
    return dict(pulses=count(info["count"]), **otx_fields(info))


def retry_seconds(header, now=None):
    """Accept HTTP delay-seconds or HTTP dates with a conservative minimum."""
    value = (header or "").strip()
    if value.isascii() and value.isdecimal():
        return max(60, int(value)) if len(value) <= 12 else 60
    try:
        target = parsedate_to_datetime(value)
        if target.tzinfo is None:
            target = target.replace(tzinfo=timezone.utc)
        remaining = target - (now or datetime.now(timezone.utc))
        return max(60, ceil(remaining.total_seconds()))
    except (TypeError, ValueError, OverflowError, IndexError):
        return 60


def limited(seconds):
    # Ignore floating-point noise from subtracting monotonic timestamps.
    remaining = max(1, ceil(round(seconds, 6)))
    return {"status": "Rate limited", "retry_after_seconds": remaining}


def lookup(name, kind, value, *, cache=None):
    if cache is None:
        cache = _cache
    if name == "ThreatFox" and not threatfox.enabled():
        return {"status": "Disabled"}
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
        expiry, data = cache.get(token, (0, None))
        if expiry > now:
            return dict(data, cached=True)
        if _until.get(name, 0) > now:
            return limited(_until[name] - now)
        _until[name] = now + (15 if name == "VirusTotal" else 1)
    try:
        headers = {**headers, "Accept": "application/json"}
        if name == "ThreatFox":
            response = requests.post(url, json=params, headers=headers,
                                     timeout=(3, 8), allow_redirects=False)
        else:
            response = requests.get(url, params=params, headers=headers,
                                    timeout=(3, 8), allow_redirects=False)
        code = response.status_code
        if code == 429 or (code == 503 and response.headers.get("Retry-After")):
            seconds = retry_seconds(response.headers.get("Retry-After"))
            with _lock:
                now = time.monotonic()
                _until[name] = max(_until.get(name, 0), now + seconds)
                return limited(_until[name] - now)
        if code != 200:
            return {"status": {401: "Unauthorized", 403: "Access denied (check permissions or plan)",
                               404: "No record"}.get(code, f"HTTP {code}")}
        data = {"status": "OK", **parse(name, response.json())}
        if key in str(data):
            raise ValueError
        data = bounded(data)
    except requests.RequestException:
        return {"status": "Request failed"}
    except (KeyError, TypeError, ValueError, AttributeError, IndexError, RecursionError):
        return {"status": "Invalid response"}
    if data["status"] not in ("OK", "Context only"):
        return data
    with _lock:
        if len(cache) >= 512:
            cache.pop(next(iter(cache)))
        cache[token] = time.monotonic() + 900, data
    return data
