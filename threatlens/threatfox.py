"""Opt-in, read-only hash association lookup. No sample or IOC submission."""
import os

from .evidence import pick

URL = "https://threatfox-api.abuse.ch/api/v1/"


def enabled():
    return os.getenv("THREATLENS_THREATFOX") == "1"


def associations(body):
    status = body.get("query_status")
    if status in ("no_result", "no_results"):
        return {"status": "No record"}
    if status != "ok" or not isinstance(body.get("data"), list):
        raise ValueError
    entries = [pick(item, "id ioc ioc_type threat_type malware_printable confidence_level first_seen last_seen")
               for item in body["data"][:50]]
    return {"associations": entries, "status": "Context only" if entries else "No record"}
