import json
from threatlens.cases import build_case, snapshot
from threatlens.document import dossier, pdf
from threatlens.engine import investigate


def test_package():
    items = snapshot([investigate("https://example.org/verify")], None)
    case = build_case("URL review", items, "Investigating", "https://a.test/notes", "")
    data = dossier(items, case)
    assert data["mode"] == "Simulated" and "https://" not in json.dumps(data)
    assert data["investigations"][0]["edges"]
    raw = pdf(data)
    assert raw.startswith(b"%PDF-") and b"/URI" not in raw and raw.strip().endswith(b"%%EOF")
