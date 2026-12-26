"""Uji HITL/whitelist/rollback. Jalankan di netns korban: ip netns exec victim python3 tests/test_hitl.py"""
import os, sys, subprocess
if os.path.exists("HISTORICAL_SHA256SUMS"): sys.exit("Ditolak: jalankan dari salinan di runs/ (lihat lab/new_run.sh).")
os.environ.update(SOAR_LOG="results/hitl_test.jsonl", SOAR_STATE="/tmp/hitl_state.json", SOAR_TOKEN="token-uji-hitl-lokal", PSEUDO_KEY="kunci-uji-hitl-lokal")
if os.path.exists("/tmp/hitl_state.json"): os.remove("/tmp/hitl_state.json")
sys.path.insert(0,"src")
from fastapi.testclient import TestClient
import soar
c=TestClient(soar.app, headers={"Authorization":"Bearer token-uji-hitl-lokal"}); rules=lambda: subprocess.run(["iptables","-S","INPUT"],capture_output=True,text=True).stdout
def ev(ip,s): return c.post("/event",json={"ip":ip,"score":s,"label":"portscan"}).json()["action"]
def check(n,ok): print(("LULUS " if ok else "GAGAL ")+n); assert ok
check("skor rendah hanya dicatat", ev("10.10.0.200",0.3)=="log")
check("skor menengah dieskalasi tanpa blokir", all(ev("10.10.0.200",0.7)=="escalate" for _ in range(5)) and "10.10.0.200" not in rules())
tid=c.get("/tickets").json()[0]["id"]
check("analis approve -> blokir", c.post(f"/tickets/{tid}/approve").json()["ok"] and "10.10.0.200" in rules())
check("analis reject -> rollback", c.post(f"/tickets/{tid}/reject").json()["ok"] and "10.10.0.200" not in rules())
a=[ev("10.10.0.5",0.99) for _ in range(5)]
check("whitelist tidak diblokir otomatis", "block" not in a and "10.10.0.5" not in rules())
tid=c.get("/tickets").json()[1]["id"]
check("whitelist tidak bisa di-approve", not c.post(f"/tickets/{tid}/approve").json()["ok"])
b=[ev("10.10.0.201",0.99) for _ in range(3)]; tid=c.get("/tickets").json()[-1]["id"]
check("analis menolak blokir otomatis -> tidak langsung diblokir lagi", b[-1]=="block" and c.post(f"/tickets/{tid}/reject").json()["ok"] and ev("10.10.0.201",0.99)=="escalate" and "10.10.0.201" not in rules())
