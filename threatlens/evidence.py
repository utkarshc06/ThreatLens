"""Local observations and allowlisted fields from passive reports."""
from ipaddress import ip_address
from urllib.parse import unquote, urlsplit

from .ioc import host_type


def local_facts(kind, value):
    if kind.startswith("IP"):
        addr = ip_address(value)
        return {"scope": "Global" if addr.is_global else "Non-global",
                "classification": [label for label in ("private", "loopback", "reserved",
                    "multicast", "link_local", "unspecified") if getattr(addr, "is_" + label)],
                "version": addr.version}
    if kind == "URL":
        u = urlsplit(value)
        host = u.hostname
        flags = []
        if host_type(host) != "domain":
            flags.append("Literal IP host")
        if "xn--" in host:
            flags.append("Internationalized hostname")
        if host.count(".") >= 4:
            flags.append("Deep subdomain")
        if u.port and u.port not in (80, 443):
            flags.append("Unusual port")
        if any(term in unquote(value).lower() for term in ("verify", "login", "password", "signin", "wallet")):
            flags.append("Credential or verification language")
        if "%" in value:
            flags.append("Percent encoding")
        return dict(host=host, scheme=u.scheme, port=u.port, path=u.path,
                    query_present=bool(u.query), lexical_flags=flags)
    if kind == "domain":
        return dict(labels=len(value.split(".")), suffix=value.split(".")[-1],
                    internationalized="xn--" in value)
    return dict(algorithm=kind, bits=len(value)*4, sample_access="No sample accessed")


def pick(obj, keys):
    return {k: obj[k] for k in keys.split() if obj.get(k) is not None}


def vt_fields(a):
    fields = pick(a, "country asn as_owner reputation network continent regional_internet_registry "
                     "last_analysis_date last_modification_date creation_date registrar expiration_date "
                     "first_submission_date last_submission_date first_seen_itw_date times_submitted "
                     "last_dns_records_date last_https_certificate_date meaningful_name size type_description "
                     "md5 sha1 sha256 magic last_final_url title response_code")
    for name in ("redirection_chain", "names", "tags"):
        if a.get(name):
            if not isinstance(a[name], list) or not all(isinstance(x, str) for x in a[name]):
                raise ValueError
            fields[name] = a[name][:30]
    if a.get("last_dns_records"):
        fields["dns"] = [pick(x, "type value ttl priority") for x in a["last_dns_records"][:50]]
    if a.get("last_https_certificate"):
        c = a["last_https_certificate"]
        fields["certificate"] = pick(c, "issuer subject validity_period thumbprint_sha256")
    if a.get("popular_threat_classification"):
        fields["classification"] = pick(a["popular_threat_classification"],
                                        "suggested_threat_label popular_threat_name popular_threat_category")
    if a.get("sandbox_verdicts"):
        fields["sandbox"] = [dict(sandbox=k, **pick(v, "category confidence malware_names"))
                             for k, v in list(a["sandbox_verdicts"].items())[:30]]
    if a.get("last_analysis_results"):
        fields["vendors"] = [dict(vendor=k, **pick(v, "category result method engine_version"))
                             for k, v in list(a["last_analysis_results"].items())[:200]]
    return fields


def abuse_fields(a):
    fields = pick(a, "usageType domain hostnames totalReports numDistinctUsers lastReportedAt isTor isWhitelisted")
    if a.get("hostnames") is not None and not isinstance(a["hostnames"], list):
        raise ValueError
    if a.get("reports"):
        fields["reports"] = [pick(x, "reportedAt categories reporterCountryCode")
                             for x in a["reports"][:50]]
    return fields


def otx_fields(info):
    return {"reports": [pick(p, "id name created modified") for p in info.get("pulses", [])[:30]]}


def bounded(value, depth=0):
    if depth > 6:
        raise ValueError
    if isinstance(value, dict):
        if len(value) > 100:
            raise ValueError
        return {str(k)[:80]: bounded(v, depth+1) for k, v in value.items()}
    if isinstance(value, list):
        return [bounded(x, depth+1) for x in value[:200]]
    if isinstance(value, str):
        return "".join(c for c in value[:2048] if c.isprintable())
    if value is None or type(value) in (bool, int, float):
        return value
    raise ValueError
