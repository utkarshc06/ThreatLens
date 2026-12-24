from .assessment import observed
from .ioc import detect


def relationships(r):
    root = r["ioc"]
    edges, timeline = [], []

    def link(target, label, source, date=None, entity=None):
        try:
            if entity is None:
                entity, target = detect(target)
        except ValueError:
            return
        if target == root:
            return
        dt = observed(date)
        edge = dict(origin=root, target=target, kind=entity, relationship=label,
                    source=source, time=dt.isoformat() if dt else None)
        if edge not in edges:
            edges.append(edge)

    def event(value, label, source):
        dt = observed(value)
        if dt:
            row = dict(time=dt.isoformat(), observation=label, source=source)
            if row not in timeline:
                timeline.append(row)

    if r["kind"] == "URL":
        link(r["local"]["host"], "URL host", "Local parsing")
    vt = r["providers"].get("VirusTotal", {})
    for field, label in {"creation_date": "Registration", "first_submission_date": "First submission",
                         "last_submission_date": "Latest submission", "last_analysis_date": "Analysis",
                         "last_dns_records_date": "DNS snapshot", "first_seen_itw_date": "First observed",
                         "last_https_certificate_date": "Certificate snapshot"}.items():
        event(vt.get(field), label, "VirusTotal")
    if vt.get("asn"):
        link("AS" + str(vt["asn"]), "Origin ASN", "VirusTotal", entity="ASN")
    for record in vt.get("dns", []):
        if record.get("type") in ("A", "AAAA", "CNAME", "NS", "MX"):
            link(str(record.get("value", "")).rstrip("."), "DNS " + record["type"],
                 "VirusTotal", vt.get("last_dns_records_date"))
    for target in vt.get("redirection_chain", []):
        link(target, "Redirect chain member", "VirusTotal")
    link(vt.get("last_final_url"), "Final URL", "VirusTotal")
    for alg in ("md5", "sha1", "sha256"):
        link(vt.get(alg), "Same file digest", "VirusTotal")
    abuse = r["providers"].get("AbuseIPDB", {})
    for host in abuse.get("hostnames") or []:
        link(host, "Reported hostname", "AbuseIPDB")
    event(abuse.get("lastReportedAt"), "Latest abuse report", "AbuseIPDB")
    for row in abuse.get("reports", []):
        event(row.get("reportedAt"), "Report categories " + str(row.get("categories", [])), "AbuseIPDB")
    for pulse in r["providers"].get("OTX", {}).get("reports", []):
        if pulse.get("id"):
            link("Pulse " + str(pulse["id"]), "Listed in pulse", "OTX", entity="Report")
            event(pulse.get("created"), "Pulse created: " + str(pulse["id"]), "OTX")
    for match in r["providers"].get("ThreatFox", {}).get("associations", []):
        target = match.get("ioc")
        if not isinstance(target, str):
            continue
        label = "Hash association"
        if match.get("ioc_type") == "ip:port":
            host, _, port = target.rpartition(":")
            if not port.isdigit():
                continue
            target, label = host.strip("[]"), label + " port " + port
        link(target, label, "ThreatFox")
        for field in ("first_seen", "last_seen"):
            value = str(match.get(field)).replace(" UTC", "+00:00")
            event(value, "Associated IOC " + field + " / " + target, "ThreatFox")
    return dict(edges=edges, timeline=sorted(timeline, key=lambda row: row["time"]))


def graph(r, result):
    import math
    import plotly.graph_objects as go
    import streamlit as st

    edges = result["edges"]
    if edges:
        targets = list(dict.fromkeys(e["target"] for e in edges))
        chosen = st.selectbox("Related entity (local inspection only)", targets)
        visible = [chosen] + [t for t in targets if t != chosen][:11]
        fig = go.Figure()
        for i, target in enumerate(visible):
            angle = math.tau*i/len(visible)
            x, y = math.cos(angle), math.sin(angle)
            edge = next(e for e in edges if e["target"] == target)
            color = "#39dce6" if target == chosen else "#8398b5"
            fig.add_scatter(x=[0,x], y=[0,y], mode="lines+markers+text",
                            text=["", edge["kind"]+" "+str(targets.index(target)+1)],
                            textposition="top center", line=dict(color=color), marker_size=13,
                            hovertext=[r["kind"], edge["relationship"]+" / "+edge["source"]],
                            hoverinfo="text")
        fig.add_scatter(x=[0], y=[0], mode="markers+text", marker_size=22,
                        marker_color="#f4ca63", text=[r["kind"]], textposition="bottom center")
        fig.update_layout(showlegend=False, height=360, margin=dict(l=0,r=0,t=0,b=0))
        fig.update_xaxes(visible=False, range=[-1.35,1.35])
        fig.update_yaxes(visible=False, range=[-1.35,1.35])
        st.plotly_chart(fig)
        st.caption("Up to 12 neighbors shown. Selected entity highlighted. No automatic lookups.")
        st.code(chosen, language=None)
        st.dataframe([dict(node=targets.index(e["target"])+1, **e) for e in edges], hide_index=True)
    else:
        st.info("No supported relationships in this report.")
    st.subheader("Provider timeline")
    if result["timeline"]:
        st.dataframe(result["timeline"], hide_index=True)
    else:
        st.caption("No dated provider observations. Lookup time is excluded.")
