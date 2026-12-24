"""Defensive search templates. Never execute a query from the dashboard."""
import json
from base64 import b64encode
from urllib.parse import quote

from .ioc import detect


def guidance(r, exposure=None):
    kind = r["kind"]
    if kind.startswith("IP"):
        impact = "Possible unwanted ingress or outbound communication."
        step = "Check firewall direction, action, port, NAT mapping and process owner."
        benign = "Shared hosting, VPN exits, scanners and address reassignment."
    elif kind in ("URL", "domain"):
        impact = "Possible navigation to untrusted content or credential capture."
        step = "Compare proxy outcome, DNS answers, mail delivery and subsequent sign-ins."
        benign = "Shared domains, link scanners, user redirects and blocked requests."
    else:
        impact = "Possible presence of a flagged file. Presence alone does not show execution."
        step = "Verify hash algorithm, signer, file path, parent process and execution telemetry."
        benign = "Approved administration tools, installers and vendor false positives."
    hits = exposure["matched"] if exposure else None
    summary = f"{r['mode']} | {kind} | {r['severity']} risk | {r['confidence']} confidence. "
    summary += f"{hits} matching events." if hits is not None else "Exposure unassessed."
    steps = [step]
    if hits:
        steps.append("Preserve matched records and scope affected hosts around the observed times.")
    else:
        steps.append("Check log coverage, mapping and retention before ruling out exposure.")
    if r["conflict"] or r["confidence"] in ("Unknown", "Low"):
        steps.append("Resolve missing or conflicting evidence with independent telemetry.")
    urgent = hits and r["severity"] in ("High", "Critical")
    return dict(summary=summary, reasons=r["reasons"], potential_impact=impact,
                investigate=steps, false_positives=benign,
                containment="Only after verified harmful activity and approval, isolate affected hosts or block the narrowest validated indicator.",
                escalation=("Prioritize matched events for incident lead review now." if urgent else
                            "Escalate confirmed execution, credential misuse or unexpected successful traffic."),
                limitations="Simulation is training only. An IOC match alone proves neither compromise nor a specific ATT&CK technique.")


def templates(raw):
    kind, value = detect(raw)
    if kind.startswith("IP"):
        fields = ["source_ip", "destination_ip"]
        category, names = "network_connection", ["SourceIp", "DestinationIp"]
    elif kind == "domain":
        fields, category, names = ["domain"], "dns_query", ["QueryName"]
    elif kind == "URL":
        fields, category, names = ["url"], "proxy", ["cs-uri"]
    else:
        fields, category, names = ["file_hash"], "process_creation", []
    encoded = quote(value, safe="")
    b64 = b64encode(value.encode()).decode("ascii")
    spl = 'index=security | eval tl_ioc=urldecode("' + encoded + '") | where '
    spl += " OR ".join(f'{k}==tl_ioc' for k in fields)
    kql = 'let tl_ioc = base64_decode_tostring("' + b64 + '");\nSecurityEvents_CL\n| where '
    kql += " or ".join(f'{k} == tl_ioc' for k in fields)
    result = {"Splunk SPL": spl, "Sentinel KQL": kql}
    if names and "*" not in value and "?" not in value:
        # JSON is a YAML 1.2 subset. Use fixed field names and literal values.
        rule = dict(title="Local indicator match", status="experimental",
                    logsource={"category": category},
                    detection={"selection": [{name: value} for name in names], "condition": "selection"},
                    falsepositives=["Authorized or shared infrastructure"], level="medium")
        result["Sigma"] = json.dumps(rule, indent=2)
    return result
