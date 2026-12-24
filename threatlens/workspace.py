import streamlit as st

from .exposure import FIELDS, TYPES, canonical, correlate, events
from .reports import export


def show_hits(result):
    cols = st.columns(4)
    for col, label, value in zip(cols, ["Events", "Matching events", "Distinct IOCs", "Hosts"],
                                 [result["total"], result["matched"], result["unique"], len(result["hosts"])]):
        col.metric(label, value)
    st.text(f"First UTC   {result['first'] or 'Unavailable'}    Last UTC   {result['last'] or 'Unavailable'}")
    if result["matches"]:
        import pandas as pd
        df = pd.DataFrame(result["matches"])
        known = df.dropna(subset=["time"]).drop_duplicates("event")
        if len(known):
            st.bar_chart(known.groupby("time").size().rename("Events"))
        st.dataframe(df, hide_index=True)
    else:
        st.info("No exact matches in the mapped fields. This does not exclude exposure.")


def exposure(rows, mode):
    st.title("Internal Exposure Analysis")
    st.caption("LOCAL ONLY   /   Compare reviewed indicators with up to 5,000 events, 1 MiB, CSV or a JSON array. No provider calls.")
    key = "exposure" + mode
    upload = st.file_uploader("Security events", type=["csv", "json"], key="logs"+mode)
    if not rows:
        st.info("Review indicators first in IOC Investigation or Bulk Analysis.")
        return
    if upload:
        import hashlib
        digest = hashlib.sha256(upload.getvalue()).hexdigest()
        if st.session_state.get(key+"digest") != digest:
            st.session_state.pop(key, None)
            st.session_state[key+"digest"] = digest
        try:
            data = events(upload.getvalue())
        except ValueError:
            st.error("Invalid file. Use unique headers and flat UTF-8 records within the documented limits.")
            return
        names = sorted(set().union(*(r.keys() for r in data)))
        with st.form("map"+mode):
            cols = st.columns(3)
            mapping = {}
            for i, field in enumerate(FIELDS):
                mapping[field] = cols[i%3].selectbox(field, [None]+names,
                    index=names.index(field)+1 if field in names else 0, format_func=lambda v: v or "Skip")
            if st.form_submit_button("Match locally", type="primary"):
                if not any(mapping[k] for k in TYPES):
                    st.error("Map at least one indicator field.")
                    return
                values = [r["ioc"] for r in rows]
                result = correlate(data, values, mapping)
                result.update(reviewed=list({canonical(v) for v in values}), mode=mode)
                st.session_state[key] = result
    if key in st.session_state:
        if st.button("Clear matched findings"):
            st.session_state.pop(key)
            st.rerun()
        st.subheader("Last completed analysis")
        result = st.session_state[key]
        show_hits(result)
        js, _ = export([result])
        st.download_button("Download findings JSON", js, "exposure.json", "application/json")
        if result["matches"]:
            _, table = export([dict(mode=mode, **m) for m in result["matches"]])
            st.download_button("Download hits CSV", table, "hits.csv", "text/csv")


def select_record(rows, page, mode):
    if not rows:
        st.info("Review an indicator in this mode to begin.")
        return None
    return rows[st.selectbox("Investigation", range(len(rows)), key=page+mode,
                format_func=lambda i: f"{rows[i]['kind']} | {rows[i]['ioc']} | {rows[i]['timestamp']}")]


def hunt(r, hits):
    from .hunting import guidance, templates
    st.subheader("Analyst assessment")
    for k, v in guidance(r, hits).items():
        st.caption(k.upper().replace("_", " "))
        st.text("\\n".join(v) if isinstance(v, list) else v)
    st.subheader("Hunt templates")
    st.warning("Unvalidated templates. Verify field mappings and time range. Encoded values are reversible. Use only approved systems.")
    st.caption("Normalize source_ip, destination_ip, domain, url and file_hash in index=security or SecurityEvents_CL. Sigma uses its own field names.")
    tools = templates(r["ioc"])
    for name, body in tools.items():
        st.markdown("**" + name + "**")
        st.code(body, language=None)
    if "Sigma" in tools:
        st.download_button("Export experimental Sigma", tools["Sigma"], "indicator.yml", "text/yaml")
    else:
        st.caption("No Sigma export for ambiguous hash schemas or wildcard characters.")
