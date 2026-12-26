"""Uji SIEM (C9, C10, S5)."""
import importlib, sys
from concurrent.futures import ThreadPoolExecutor
import pytest
from fastapi.testclient import TestClient

@pytest.fixture
def c(tmp_path, monkeypatch):
    monkeypatch.setenv("SIEM_DB", str(tmp_path/"siem.db")); sys.modules.pop("siem",None)
    yield TestClient(importlib.import_module("siem").app, raise_server_exceptions=False)
    sys.modules.pop("siem",None)
def alert(src="host-a", name="dos", score=.9, feat="syn"):
    return {"@timestamp":"2026-12-26T00:00:00Z","event":{"count":1},"source":{"ip_pseudonym":src},"rule":{"name":name},
            "threat":{"technique_id":"T1","tactic":"x"},"ai":{"max_score":score,"top_features":[{"feature":feat,"value":1,"shap":.1}]}}

def test_korelasi_dan_skor_maksimum(c):
    for s in (.7,.95,.8): assert c.post("/alerts", json=alert(score=s)).status_code==200
    c.post("/alerts", json=alert(name="portscan")); d=c.get("/alerts").json()
    assert [(a["event"]["count"],a["ai"]["max_score"]) for a in d]==[(3,.95),(1,.9)]
def test_penulisan_paralel_tidak_kehilangan_hitungan(c):
    with ThreadPoolExecutor(20) as p: r=list(p.map(lambda _: c.post("/alerts", json=alert()).status_code, range(400)))
    assert set(r)=={200} and c.get("/alerts").json()[0]["event"]["count"]==400
def test_dasbor_menampilkan_semua_alert(c):
    for i in range(34): c.post("/alerts", json=alert(f"host-{i:03d}"))
    h=c.get("/dashboard").text; assert all(f"host-{i:03d}" in h for i in range(34))
def test_dasbor_meloloskan_html_sebagai_teks(c):
    x="<script>alert(1)</script>"; a=alert(x,x,feat=x); a["@timestamp"]=x; a["threat"]={"technique_id":x,"tactic":x}
    assert c.post("/alerts", json=a).status_code==200; h=c.get("/dashboard").text
    assert "<script" not in h and "&lt;script&gt;" in h
@pytest.mark.parametrize("bad", [{}, {**alert(),"ai":{"max_score":"x","top_features":[]}}, {**alert(),"event":{"count":"x"}}])
def test_alert_cacat_ditolak_dan_tidak_merusak_dasbor(c, bad):
    assert c.post("/alerts", json=bad).status_code==422 and c.get("/dashboard").status_code==200 and c.get("/alerts").json()==[]
