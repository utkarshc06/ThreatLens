"""Render defanged snapshots without HTML, URL fetching or clickable annotations."""
import io
import json
import textwrap
from datetime import datetime, timezone

from .hunting import guidance
from .relations import relationships
from .reports import defang


def dossier(items, case=None):
    return defang(dict(mode=items[0]["record"]["mode"],
                       generated=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                       case={k:v for k,v in (case or {}).items() if k != "evidence"},
                       investigations=[dict(**item, **relationships(item["record"]),
                                            assessment=guidance(item["record"], item["exposure"]))
                                       for item in items]))


def pdf(data):
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.pagesizes import A4

    stream = io.BytesIO()
    doc = Canvas(stream, pagesize=A4, pageCompression=1)
    doc.setTitle("ThreatLens | Investigation report")
    y = 0

    def page():
        nonlocal y
        if y:
            doc.showPage()
        doc.setFillColorRGB(.035,.08,.15)
        doc.rect(0,778,596,64, fill=1, stroke=0)
        doc.setFillColorRGB(.3,.92,.95)
        doc.setFont("Helvetica-Bold", 14)
        doc.drawString(36,805,"ThreatLens    /    " + data["mode"].upper() + " INTELLIGENCE")
        doc.setFont("Helvetica", 9)
        doc.drawRightString(560,805, "SOC INVESTIGATION    /    " + str(doc.getPageNumber()))
        doc.setFillColorRGB(.2,.3,.4)
        doc.drawString(36,25, "PRIVATE    /    " + data["generated"] + "    /    Heuristic assessment")
        y = 751

    def write(value, heading=False):
        nonlocal y
        text = defang(str(value)).encode("ascii","backslashreplace").decode()
        for line in text.splitlines():
            for part in textwrap.wrap(line, 70 if heading else 99):
                if y < 60:
                    page()
                if heading:
                    y -= 6
                    doc.setFillColorRGB(.01,.37,.42)
                    doc.setFont("Helvetica-Bold", 12)
                else:
                    doc.setFillColorRGB(.08,.14,.23)
                    doc.setFont("Courier", 8.6)
                doc.drawString(36,y,part)
                y -= 17 if heading else 12

    def fields(values):
        for label, value in values.items():
            if isinstance(value, list):
                for part in value:
                    write(label + " / " + json.dumps(part, ensure_ascii=True))
            else:
                write(label + " / " + str(value))

    page()
    write("Executive summary", True)
    for item in data["investigations"]:
        write(item["assessment"]["summary"])
        write(item["record"]["ioc"])
    if data["case"]:
        write("Case record and analyst notes", True)
        fields(data["case"])
    for item in data["investigations"]:
        r = item["record"]
        write("Investigation / " + r["kind"], True)
        write(r["ioc"])
        fields({k:r[k] for k in ("timestamp","severity","score","confidence","coverage","freshness")})
        write("Assessment, response and limitations", True)
        fields(item["assessment"])
        write("Local observations", True)
        fields(r["local"])
        for name, evidence in r["providers"].items():
            write(name + " / " + r["mode"], True)
            fields(evidence)
        write("Related indicators and dated provider observations", True)
        fields({"Relationship": item["edges"], "Observation": item["timeline"]})
        if not item["edges"] and not item["timeline"]:
            write("No supported observations available.")
        write("Internal exposure / analyst-provided logs", True)
        if item["exposure"]:
            exposure = item["exposure"]
            fields({k:v for k,v in exposure.items() if k != "matches"})
            fields({"Match": exposure["matches"][:100]})
            if len(exposure["matches"]) > 100:
                write("First 100 hits shown. See JSON for complete evidence.")
        else:
            write("Unassessed")
    doc.save()
    return stream.getvalue()


def controls(items, key, case=None):
    import streamlit as st
    from .reports import export
    if st.checkbox("Prepare full investigation package", key="prepare"+key):
        data = dossier(items, case)
        name = "threatlens-" + data["mode"].lower() + "-" + key
        st.caption("Includes private matched events and case notes when available. URLs are defanged.")
        with st.spinner("Formatting evidence..."):
            document = pdf(data)
        cols = st.columns(3)
        cols[0].download_button("Investigation PDF", document, name+".pdf", "application/pdf", key=key+"pdf")
        cols[1].download_button("Evidence JSON", json.dumps(data, indent=2), name+".json",
                                "application/json", key=key+"json")
        _, table = export([dict(**item["record"], matched_events=(item["exposure"] or {}).get("matched"))
                           for item in items])
        cols[2].download_button("Indicator CSV", table, name+".csv", "text/csv", key=key+"csv")
