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
        st.subheader("Last completed analysis")
        result = st.session_state[key]
        show_hits(result)
        js, _ = export([result])
        st.download_button("Download findings JSON", js, "exposure.json", "application/json")
        if result["matches"]:
            _, table = export([dict(mode=mode, **m) for m in result["matches"]])
            st.download_button("Download hits CSV", table, "hits.csv", "text/csv")
