"""Uji HITL/whitelist/rollback. Jalankan di netns korban: ip netns exec victim python3 tests/test_hitl.py"""
import os, sys, subprocess
os.environ["SOAR_LOG"]="results/hitl_test.jsonl"; sys.path.insert(0,"src")
from fastapi.testclient import TestClient
import soar
c=TestClient(soar.app); rules=lambda: subprocess.run(["iptables","-S","INPUT"],capture_output=True,text=True).stdout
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
