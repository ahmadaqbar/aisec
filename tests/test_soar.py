"""Uji SOAR (C4, C5, S2, S3) dengan iptables tiruan; tidak butuh root."""
import importlib, json, os, stat, subprocess, sys, time, types
import pytest
from fastapi.testclient import TestClient
TOKEN = "token-uji-soar-1234"; H = {"Authorization":"Bearer "+TOKEN}

class FakeIpt:
    """Rantai INPUT di memori; `down` meniru iptables yang gagal."""
    def __init__(self): self.rules, self.down = [], False
    def run(self, a, **k):
        a = [x for x in a[1:] if x not in ("-w","5")]; ok = lambda out="", rc=0: subprocess.CompletedProcess(a, rc, out, "" if rc==0 else "Permission denied")
        if self.down: return ok(rc=4)
        op, spec = a[0], tuple(a[2:])
        if op=="-I": self.rules.insert(0, spec); return ok()
        if op in ("-D","-C"):
            if spec not in self.rules: return ok(rc=1)
            if op=="-D": self.rules.remove(spec)
            return ok()
        if op=="-S": return ok("-P INPUT ACCEPT\n"+"".join("-A INPUT "+" ".join(r).replace(r[1], r[1]+"/32", 1)+"\n" for r in self.rules))
        return ok("".join(f"7 280 DROP all -- * * {r[1]} 0.0.0.0/0 /* {r[5] if len(r)>6 else ''} */\n" for r in self.rules))
    def ips(self): return [r[1] for r in self.rules]

@pytest.fixture
def boot(tmp_path, monkeypatch):
    fw = FakeIpt()
    monkeypatch.setattr(subprocess, "run", fw.run)
    def start(ttl=60, **env):
        for k,v in {"SOAR_TOKEN":TOKEN,"PSEUDO_KEY":"kunci-uji-soar-1234","SOAR_LOG":str(tmp_path/"soar.jsonl"),"SOAR_STATE":str(tmp_path/"state.json"),"BLOCK_TTL":str(ttl),**env}.items(): monkeypatch.setenv(k,v)
        sys.modules.pop("soar",None); m = importlib.import_module("soar")
        s = types.SimpleNamespace(m=m, c=TestClient(m.app, headers=H), fw=fw, dir=tmp_path)
        s.ev = lambda ip, sc=.99: s.c.post("/event", json={"ip":ip,"score":sc,"label":"portscan"}).json()["action"]
        s.log = lambda: [json.loads(l)["action"] for l in open(tmp_path/"soar.jsonl")]
        return s
    yield start
    m = sys.modules.pop("soar",None)
    if m: m.blocked.clear()      # thread expire dari modul ini menjadi tidak berefek
def crash(s): s.m.lock.acquire()   # proses "mati": thread TTL-nya tidak boleh berjalan lagi

# --- S2 ---
@pytest.mark.parametrize("h", [{}, {"Authorization":"Bearer salah"}, {"Authorization":TOKEN}])
def test_tanpa_token_ditolak(boot, h):
    s = boot(); c = TestClient(s.m.app, headers=h)
    codes = {c.post("/event", json={"ip":"10.9.0.1","score":.99,"label":"x"}).status_code for _ in range(3)} | {c.get("/tickets").status_code, c.post("/tickets/1/approve").status_code}
    assert codes == {401} and s.fw.rules == [] and c.get("/openapi.json").status_code == 404
@pytest.mark.parametrize("k,v", [("SOAR_TOKEN",""),("SOAR_TOKEN","pendek"),("PSEUDO_KEY","")])
def test_rahasia_wajib(boot, k, v):
    with pytest.raises(SystemExit): boot(**{k:v})
# --- S3 ---
def test_tidak_ada_kunci_bawaan(monkeypatch):
    import common; monkeypatch.delenv("PSEUDO_KEY", raising=False)
    with pytest.raises(SystemExit): common.pseudo("10.10.0.1")
# --- kebijakan tidak berubah ---
def test_kebijakan_bertingkat(boot):
    s = boot(); assert s.ev("10.9.0.1",.3)=="log" and [s.ev("10.9.0.2",.7) for _ in range(5)]==["escalate"]*5
    assert [s.ev("10.9.0.3") for _ in range(4)]==["escalate","escalate","block","already_blocked"] and s.fw.ips()==["10.9.0.3"]
    assert "block" not in [s.ev("10.10.0.5") for _ in range(5)]
def test_ttl(boot):
    s = boot(ttl=1); [s.ev("10.9.0.1") for _ in range(3)]; time.sleep(3); assert s.fw.rules==[] and s.log()[-1]=="rollback"
# --- C5 ---
def test_blokir_gagal_dilaporkan_lalu_dicoba_lagi(boot):
    s = boot(); s.fw.down = True
    assert [s.ev("10.9.0.1") for _ in range(4)]==["escalate","escalate","block_failed","block_failed"] and s.m.blocked=={}
    assert s.log().count("block_failed")==1 and "block" not in s.log()
    s.fw.down = False; assert s.ev("10.9.0.1")=="block" and s.fw.ips()==["10.9.0.1"]
def test_rollback_gagal_dicoba_lagi(boot):
    s = boot(ttl=1); [s.ev("10.9.0.1") for _ in range(3)]; s.fw.down = True; time.sleep(3)
    assert "10.9.0.1" in s.m.blocked and s.log().count("rollback_failed")==1 and "rollback" not in s.log()
    s.fw.down = False; time.sleep(1.5); assert s.fw.rules==[] and s.log()[-1]=="rollback"
def test_approve_gagal_tidak_disetujui(boot):
    s = boot(); s.ev("10.9.0.1",.7); s.fw.down = True
    assert not s.c.post("/tickets/1/approve").json()["ok"] and s.c.get("/tickets").json()[0]["status"]=="pending"
# --- C4 ---
def test_restart_setelah_ttl_menghapus_aturan(boot):
    s = boot(ttl=1); [s.ev("10.9.0.1") for _ in range(3)]; crash(s); time.sleep(1.2); assert s.fw.ips()==["10.9.0.1"]
    boot(ttl=1); time.sleep(1.5); assert s.fw.rules==[]
def test_restart_sebelum_ttl_mempertahankan(boot):
    s = boot(); [s.ev("10.9.0.1") for _ in range(3)]; t = s.m.blocked["10.9.0.1"]; crash(s)
    n = boot(); assert n.m.blocked=={"10.9.0.1":t} and n.fw.ips()==["10.9.0.1"] and n.ev("10.9.0.1")=="already_blocked"
    assert n.c.get("/tickets").json()[0]["id"]==1 and n.c.post("/tickets/1/reject").json()["ok"] and n.fw.rules==[]
def test_aturan_yatim_diadopsi_aturan_lain_aman(boot):
    s = boot(); [s.ev("10.9.0.1") for _ in range(3)]; crash(s); os.remove(s.dir/"state.json"); s.fw.rules.insert(0, s.fw.rules[0]); s.fw.rules.append(("-s","192.0.2.9","-j","DROP"))
    n = boot(ttl=1); assert n.fw.ips()==["10.9.0.1","192.0.2.9"]; time.sleep(3); assert n.fw.ips()==["192.0.2.9"]
def test_state_rusak_tidak_menggagalkan_start(boot):
    s = boot(); crash(s); (s.dir/"state.json").write_text("{"); assert boot().ev("10.9.0.1",.7)=="escalate"
def test_state_hanya_dapat_dibaca_pemilik(boot):
    s = boot(); assert stat.S_IMODE(os.stat(s.dir/"state.json").st_mode)==0o600
# --- C6, C7, C8 ---
def ev(s, ip, sc, label): return s.c.post("/event", json={"ip":ip,"score":sc,"label":label}).json()["action"]
def tk(s): return [(t["id"],t["label"],t["status"]) for t in s.c.get("/tickets").json()]
def test_reject_tidak_langsung_diblokir_lagi(boot):
    s = boot(); [s.ev("10.9.0.1") for _ in range(3)]; assert s.c.post("/tickets/1/reject").json()["ok"] and s.fw.rules==[]
    assert [s.ev("10.9.0.1") for _ in range(3)]==["escalate","escalate","block"]     # butuh tiga event baru, sesuai kebijakan
def test_tiket_per_jenis_serangan(boot):
    s = boot(); [ev(s,"10.9.0.1",.7,l) for l in ("portscan","portscan","sqli","portscan")]
    assert tk(s)==[(1,"portscan","pending"),(2,"sqli","pending")]
def test_tiket_baru_setelah_ditolak(boot):
    s = boot(); s.ev("10.9.0.1",.7); s.c.post("/tickets/1/reject"); [s.ev("10.9.0.1",.7) for _ in range(5)]
    assert tk(s)==[(1,"portscan","rejected"),(2,"portscan","pending")]
def test_status_tiket_mengikuti_blokir(boot):
    s = boot(ttl=1); [s.ev("10.9.0.1") for _ in range(3)]; assert tk(s)==[(1,"portscan","auto_blocked")]
    time.sleep(3); assert tk(s)==[(1,"portscan","released")]
def test_status_setelah_restart_melewati_ttl(boot):
    s = boot(ttl=1); [s.ev("10.9.0.1") for _ in range(3)]; crash(s); time.sleep(1.2); n = boot(ttl=1); time.sleep(1.5)
    assert tk(n)==[(1,"portscan","released")]
def test_approve_lalu_ttl_tetap_approved(boot):
    s = boot(ttl=1); s.ev("10.9.0.1",.7); s.c.post("/tickets/1/approve"); assert s.fw.ips()==["10.9.0.1"]; time.sleep(3)
    assert tk(s)==[(1,"portscan","approved")] and s.fw.rules==[]
def test_state_format_lama_terbaca(boot):
    s = boot(); crash(s); (s.dir/"state.json").write_text(json.dumps({"blocked":{},"tickets":{"10.9.0.1":{"id":1,"label":"dos","score":.7,"status":"pending","whitelisted":False}}}))
    n = boot(); assert tk(n)==[(1,"dos","pending")] and n.c.post("/tickets/1/approve").json()["ok"] and n.fw.ips()==["10.9.0.1"]
def test_daftar_tiket_tidak_memuat_ip(boot):
    s = boot(); s.ev("10.9.0.1",.7); assert "10.9.0.1" not in s.c.get("/tickets").text
