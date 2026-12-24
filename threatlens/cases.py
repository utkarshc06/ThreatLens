from datetime import datetime, timezone
from uuid import uuid4

from .exposure import for_ioc

STATES = ("Open", "Investigating", "Escalated", "Closed")


def snapshot(records, exposure):
    return [{"record": r, "exposure": for_ioc(exposure, r["ioc"])} for r in records]


def build_case(title, items, status, notes, disposition, previous=None):
    title = title.strip()
    if not title or not items or len(items) > 10 or status not in STATES:
        raise ValueError("Provide a title and one to ten records.")
    if any(len(v) > n or any(not c.isprintable() and c != "\n" for c in v)
           for v,n in [(title,120),(notes,4000),(disposition,400)]):
        raise ValueError("Check the note lengths and remove control characters.")
    if status == "Closed" and not disposition.strip():
        raise ValueError("Closing a case requires a disposition.")
    records = [item["record"] for item in items]
    main = max(records, key=lambda r: r["score"] if r["score"] is not None else -1)
    mode = main["mode"]
    if any(r["mode"] != mode for r in records) or (previous and previous["mode"] != mode):
        raise ValueError("Use records from one mode.")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    prior = previous or {}
    return dict(id=prior.get("id") or "TL-" + uuid4().hex, title=title, mode=mode,
                created=prior.get("created", now), updated=now, status=status, notes=notes,
                disposition=disposition, severity=main["severity"], confidence=main["confidence"],
                hosts=sorted({h for item in items for h in (item["exposure"] or {}).get("hosts", [])}),
                indicators=[r["ioc"] for r in records], evidence=items)


def case_page(store, rows, mode, exposure):
    import streamlit as st

    st.title("Investigation Cases")
    st.caption("Private session SQLite / Export before refreshing. Severity and confidence follow the highest scored record.")
    saved = store.cases(mode)
    if saved:
        st.dataframe([{k:c[k] for k in ("title","severity","confidence","status","updated")} for c in saved],
                     hide_index=True)
    index = st.selectbox("Case", [-1]+list(range(len(saved))),
                         format_func=lambda i: "New case" if i == -1 else saved[i]["id"] + " / " + saved[i]["title"],
                         key="case-choice"+mode)
    old = saved[index] if index >= 0 else {}
    if old:
        st.text("Evidence references")
        for item in old["evidence"]:
            r = item["record"]
            st.text(r["timestamp"]+" / "+r["ioc"])
        st.text("Affected hosts: " + (", ".join(old["hosts"]) or "None recorded"))
    with st.form("case-"+mode+old.get("id","new")):
        title = st.text_input("Case title", old.get("title",""), max_chars=120)
        chosen = st.multiselect("Attach reviewed evidence", range(len(rows)),
                                format_func=lambda i: rows[i]["ioc"]+" / "+rows[i]["timestamp"],
                                max_selections=10)
        state = st.selectbox("Status", STATES, index=STATES.index(old.get("status","Open")))
        notes = st.text_area("Analyst notes and evidence references", old.get("notes",""), max_chars=4000)
        disposition = st.text_input("Final disposition", old.get("disposition",""), max_chars=400)
        if st.form_submit_button("Save case", type="primary"):
            items = list(old.get("evidence", []))
            for new in snapshot([rows[i] for i in chosen], exposure):
                if new not in items:
                    items.append(new)
            try:
                case = build_case(title, items, state, notes, disposition, old)
                store.save_case(case)
            except ValueError as exc:
                st.error(str(exc))
            else:
                st.session_state["notice"+mode] = case["id"]
                st.rerun()
