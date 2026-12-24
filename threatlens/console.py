from collections import Counter

import plotly.graph_objects as go
import streamlit as st

COLORS = {"Critical": "#ff6479", "High": "#ff9966", "Medium": "#f4ca63",
          "Low": "#45d6b0", "Unknown": "#9eafc5"}


def overview(rows):
    st.title("Overview")
    st.caption("SESSION INTELLIGENCE   /   Latest assessment per indicator")
    unique = list({r["ioc"]: r for r in reversed(rows)}.values())[::-1]
    counts = Counter(r["severity"] for r in unique)
    cols = st.columns(4)
    for col, label, number in zip(cols, ["Investigations", "Unique IOCs", "High or critical", "Unknown"],
                                   [len(rows), len(unique), counts["Critical"] + counts["High"], counts["Unknown"]]):
        col.metric(label, number)
    if not rows:
        st.subheader("Start an investigation")
        st.write("Choose IOC Investigation for a single lookup or Bulk Analysis to review a CSV.")
        st.caption("Offline exercises   /   Use samples/indicators.csv to populate this session.")
        return
    left, right = st.columns(2)
    for col, field, title in [(left, "severity", "Risk distribution"), (right, "kind", "Indicator mix")]:
        with col.container(border=True):
            st.markdown("**" + title + "**")
            data = Counter(r[field] for r in unique)
            labels = [x for x in COLORS if x in data] if field == "severity" else list(data)
            fig = go.Figure(go.Bar(x=labels, y=[data[x] for x in labels], texttemplate="%{y}",
                                   marker_color=[COLORS.get(x, "#38cbd9") for x in labels]))
            fig.update_layout(height=215, margin=dict(t=10, b=5, l=5, r=5), yaxis_dtick=1 if len(unique)<12 else None)
            st.plotly_chart(fig, config={"displayModeBar": False})
    st.subheader("Triage queue")
    levels = st.multiselect("Filter by severity", list(COLORS))
    table = [{k: r.get(k) for k in ("severity", "score", "kind", "ioc", "timestamp")}
             for r in unique if not levels or r["severity"] in levels]
    st.dataframe(sorted(table, key=lambda r: list(COLORS).index(r["severity"])), hide_index=True)
    st.caption("Open Reports to inspect a record or download the evidence.")


def evidence(r):
    kind = r["kind"]
    title = {"URL": "URL structure and phishing cues", "domain": "Domain registration and DNS"}
    st.subheader(title.get(kind, "Network context" if kind.startswith("IP") else "File identity and detections"))
    st.table([{"Local observation": k.replace("_", " ").title(), "Value": str(v)}
              for k, v in r["local"].items() if v is not None])
    if kind == "URL":
        st.caption("Lexical flags alone do not establish phishing. No page was opened.")
    st.subheader("Provider evidence")
    st.caption("Only returned fields are shown. Missing fields are unavailable. Access denial does not prove a premium requirement.")
    st.dataframe([dict(Source=k, Status=v["status"], Cache="Hit" if v.get("cached") else "-")
                  for k, v in r["providers"].items()], hide_index=True)
    for source, data in r["providers"].items():
        with st.expander(source + " / " + data["status"], expanded=source == "VirusTotal"):
            flat, nested = [], {}
            for k, v in data.items():
                if isinstance(v, (list, dict)):
                    nested[k] = v
                elif v is not None and k != "status":
                    label = {"asn": "ASN", "isp": "ISP", "as_owner": "AS owner"}.get(k, k.replace("_", " ").capitalize())
                    flat.append({"Field": label, "Value": str(v)})
            if flat:
                st.dataframe(flat, hide_index=True)
            for k, v in nested.items():
                st.caption(k.replace("_", " ").upper())
                if isinstance(v, list) and v and all(isinstance(i, dict) for i in v):
                    st.dataframe([{a: str(b) for a,b in item.items()} for item in v], hide_index=True)
                else:
                    st.json(v, expanded=False)
            if not flat and not nested:
                st.caption("No additional evidence available.")
    st.caption("Historical reputation and full behavior reports are not queried. File network context requires optional ThreatFox access.")
