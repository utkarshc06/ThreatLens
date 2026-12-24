import os
import time

import plotly.graph_objects as go
import streamlit as st

from threatlens.console import overview, COLORS
from threatlens.engine import investigate
from threatlens.history import SessionHistory
from threatlens.providers import KEYS
from threatlens.reports import batch, export

st.set_page_config(page_title="ThreatLens | Intelligence", layout="wide")
st.markdown("""
<style>
.block-container {max-width:1160px;padding-top:3.5rem}
[data-testid="stMetric"] {background:#0d1828;border:1px solid #20334a;
padding:16px;border-radius:12px}
[data-testid="stMetricValue"] {color:#60edf5}
h1 {font-size:1.9rem!important} h2,h3 {font-size:1.15rem!important} h1,h2,h3 {letter-spacing:-.035em}
</style>""", unsafe_allow_html=True)
with st.sidebar:
    st.title("ThreatLens")
    st.caption("SOC   /   INVESTIGATION CONSOLE")
    page = st.radio("Workspace", ["Overview", "IOC Investigation", "Bulk Analysis", "IOC Relationships", "Threat Hunting", "Internal Exposure Analysis", "Investigation Cases", "Reports", "Settings"])
    st.divider()
    live = os.getenv("THREATLENS_LIVE") == "1" and st.toggle("Live intelligence")
    st.caption("v2.0   /   Threat intelligence")

mode = "Live" if live else "Simulated"
if live:
    if "live_history" not in st.session_state:
        st.session_state.live_history = SessionHistory()
        st.session_state.live_cache = {}
    st.warning("LIVE   /   Analyze sends indicators to configured providers. Exclude confidential values and tokenized URLs.")
else:
    st.info("OFFLINE DEMO   /   Simulated intelligence only. No provider requests.")


def run(values):
    reports = []
    for v in values:
        if reports and live:
            time.sleep(15 if os.getenv("VT_API_KEY") else 1)
        reports.append(investigate(v, live=live, cache=st.session_state.get("live_cache")))
    if live:
        st.session_state.live_history.save(reports)
    else:
        st.session_state.demo = (reports + st.session_state.get("demo", []))[:200]
    return reports


def details(r):
    st.caption(r["mode"].upper() + "   /   " + r["timestamp"])
    st.code(r["ioc"], language=None)
    cols = st.columns(4)
    cols[0].metric("Threat score", "N/A" if r["score"] is None else str(r["score"]) + " / 100")
    st.markdown(f"""<style>[data-testid="stHorizontalBlock"]:has([data-testid="stMetric"]) > div:nth-child(2) [data-testid="stMetricValue"] {{color:{COLORS[r["severity"]]}!important}}</style>""", unsafe_allow_html=True)
    cols[1].metric("Severity", r["severity"])
    cols[2].metric("Indicator", r["kind"])
    cols[3].metric("Scored sources", len(r["signals"]))
    st.caption(f"Confidence   {r['confidence']}   /   Coverage   {r['coverage']}   /   Heuristic score, not a probability")
    if r["conflict"]:
        st.warning("Conflicting direct evidence. Verify vendor and report timestamps.")
    if r["signals"]:
        st.subheader("Risk by source")
        fig = go.Figure(go.Bar(y=list(r["signals"]), x=list(r["signals"].values()),
                               orientation="h", marker_color="#34DFED", texttemplate="%{x}",
                               textposition="outside", textfont_color="#E6F1FA", cliponaxis=False))
        fig.update_layout(height=165, margin=dict(t=5, b=5, l=5, r=40), xaxis_range=[0, 100])
        st.plotly_chart(fig, config={"displayModeBar": False})
        st.caption(f"Strongest signal + {r['bonus']} corroboration points. Low risk does not establish safety.")
    else:
        st.warning("Insufficient intelligence to assess risk.")
    with st.expander("How scoring works"):
        for reason in r["reasons"]:
            st.text(reason)
        st.json(r["reliability"])
        st.caption("Age weights: 31-90 days 0.75, older 0.5. Unknown age cannot raise freshness confidence.")
        st.text("VirusTotal: 15 per malicious vote + 5 per suspicious vote (max 80).\n"
                "AbuseIPDB: confidence percentage. OTX: 5 per pulse (max 30).\n"
                "Highest + 10 per additional positive source (max 100).\n"
                "Low 0-29 | Medium 30-59 | High 60-84 | Critical 85-100.")
    from threatlens.console import evidence
    evidence(r)
    downloads([r], "report")
    from threatlens.document import controls
    from threatlens.cases import snapshot
    controls(snapshot([r], st.session_state.get("exposure"+mode)), "assessment"+mode)


def downloads(records, key):
    data, table = export(records)
    for ext, content, mime in [("json", data, "application/json"), ("csv", table, "text/csv")]:
        st.download_button(f"Download {key} {ext.upper()}", content,
                           f"threatlens-{mode.lower()}-{key}.{ext}", mime, key=key + ext)


def bulk():
    st.title("Bulk analysis")
    limit = 5 if live else 50
    st.caption(f"UTF-8 CSV / one column named ioc / up to {limit} rows / 64 KiB")
    if live:
        st.warning("Only indicator values are sent. Allow 15 seconds between VirusTotal queries.")
    upload = st.file_uploader("Choose a CSV", type="csv", key="file" + mode)
    if upload is None:
        return
    try:
        values = batch(upload.getvalue(), limit)
    except ValueError:
        st.error("Invalid CSV, indicator or size. No lookups were started.")
        return
    st.text(f"{len(values)} unique indicators")
    key = "batch" + mode
    if st.button("Analyze batch", type="primary"):
        with st.spinner("Collecting evidence..."):
            st.session_state[key] = run(values)
    rows = st.session_state.get(key, [])
    if rows and [r["ioc"] for r in rows] == values:
        st.dataframe([{k: r[k] for k in ("ioc", "kind", "score", "severity", "mode")} for r in rows],
                     hide_index=True)
        downloads(rows, "batch")
        details(rows[st.selectbox("Inspect result", range(len(rows)),
                                  format_func=lambda i: rows[i]["ioc"])])


rows = st.session_state.live_history.recent() if live else st.session_state.get("demo", [])
if page == "Overview":
    overview(rows)
elif page == "Bulk Analysis":
    bulk()
elif page == "Settings":
    st.title("Settings")
    st.caption("Provider access uses local environment variables. Restart after changing environment variables.")
    for name, env in KEYS.items():
        st.text(f"{name}   /   {env}   /   " + ("Configured" if os.getenv(env) else "Missing"))
    st.text("ThreatFox requires authorized use, THREATLENS_THREATFOX=1 and its key. Hash context only.")
    st.text("THREATLENS_LIVE=1 enables the live switch for local use.")
elif page == "IOC Relationships":
    from threatlens.workspace import select_record
    from threatlens.relations import graph, relationships
    st.title(page)
    selected = select_record(rows, page, mode)
    if selected:
        graph(selected, relationships(selected))
elif page == "Threat Hunting":
    from threatlens.workspace import hunt, select_record
    from threatlens.exposure import for_ioc
    st.title(page)
    selected = select_record(rows, page, mode)
    if selected:
        hunt(selected, for_ioc(st.session_state.get("exposure"+mode), selected["ioc"]))
elif page == "Internal Exposure Analysis":
    from threatlens.workspace import exposure
    exposure(rows, mode)
elif page == "Investigation Cases":
    from threatlens.cases import case_page
    if "case_store" not in st.session_state:
        st.session_state.case_store = SessionHistory()
    if "notice"+mode in st.session_state:
        st.success("Saved " + st.session_state.pop("notice"+mode))
    case_page(st.session_state.case_store, rows, mode, st.session_state.get("exposure"+mode))
elif page == "Reports":
    st.title("Reports")
    if "case_store" in st.session_state:
        from threatlens.document import controls
        cases = st.session_state.case_store.cases(mode)
        if cases:
            selected = cases[st.selectbox("Case package", range(len(cases)),
                                         format_func=lambda i: cases[i]["title"]+" / "+cases[i]["id"])]
            controls(selected["evidence"], selected["id"], selected)
            st.divider()
    st.caption("Current session only. Download reports before refreshing or closing this tab.")
    if rows:
        details(rows[st.selectbox("Record", range(len(rows)),
                format_func=lambda i: f"{rows[i]['timestamp']} | {rows[i]['ioc']}")])
    else:
        st.caption("No investigations in this mode.")
else:
    st.title("Investigate an indicator")
    st.caption("IP address   /   Domain   /   URL   /   File hash")
    with st.form("query" + mode):
        left, right = st.columns([5, 1], vertical_alignment="bottom")
        raw = left.text_input("Indicator", placeholder="Try 192.0.2.42 or unknown.test", max_chars=2048)
        if right.form_submit_button("Analyze", type="primary", use_container_width=True):
            st.session_state.pop(mode, None)
            try:
                with st.spinner("Reviewing indicator..."):
                    st.session_state[mode] = run([raw])[0]
            except ValueError:
                st.error("Invalid indicator. Check the host, hash length or HTTP(S) URL.")
    if mode in st.session_state:
        details(st.session_state[mode])
