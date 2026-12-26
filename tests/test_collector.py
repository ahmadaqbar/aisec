"""Uji ketahanan collector (C1-C3). Collector dijalankan sebagai proses nyata terhadap layanan HTTP tiruan.
COLLECTOR_SRC=<dir src> dapat menunjuk versi lain untuk perbandingan sebelum/sesudah."""
import json, os, signal, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.environ.get("COLLECTOR_SRC", os.path.join(ROOT, "src"))
TOKEN = "token-uji-collector"
PORTS = {"INFER_URL":9000, "SIEM_URL":9001, "SOAR_URL":9002}   # port tetap: collector versi lama tidak dapat dikonfigurasi

class Stub:
    """Satu layanan tiruan yang mencatat semua permintaan."""
    def __init__(self, port, reply):
        self.got, self.port, self.reply, self.fail, self.auth, self.srv = [], port, reply, 0, [], None
    def start(self):
        me = self
        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                b = json.loads(self.rfile.read(int(self.headers["Content-Length"]))); me.got.append(b)
                me.auth.append(self.headers.get("Authorization"))
                code = getattr(me,"code",500) if me.fail else 200; me.fail = max(0, me.fail-1)
                out = json.dumps(me.reply(b)).encode()
                self.send_response(code); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
            def log_message(self, *a): pass
        ThreadingHTTPServer.allow_reuse_address = True
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), H); threading.Thread(target=self.srv.serve_forever, daemon=True).start()
    def stop(self):
        if self.srv: self.srv.shutdown(); self.srv.server_close(); self.srv = None

def flow(i, ip="10.10.0.99", **kw):
    f = {"pkts_toserver":1,"pkts_toclient":1,"bytes_toserver":58,"bytes_toclient":54,
         "start":f"2026-12-22T15:00:{i%60:02d}.000000+0700","end":f"2026-12-22T15:00:{i%60:02d}.100000+0700"}
    return {"timestamp":f["end"],"event_type":"flow","src_ip":ip,"dest_ip":"10.10.0.10","dest_port":1000+i,"proto":"TCP","flow":f,"tcp":{"syn":True},**kw}

class Env:
    def __init__(self, d):
        self.d, self.eve, self.p = d, d/"eve.json", None
        self.out = d/"results"/"live"; self.out.mkdir(parents=True); self.eve.write_text("")
        self.inf = Stub(9000, lambda b: {"score":.95,"label":"portscan","xai":[]})
        self.siem, self.soar = Stub(9001, lambda b: {}), Stub(9002, lambda b: {"action":"escalate"})
        for s in (self.inf, self.siem, self.soar): s.start()
    def add(self, *ev):
        with open(self.eve, "a") as f:
            for e in ev: f.write(e if isinstance(e, str) else json.dumps(e)+"\n")
    def start(self):
        env = {**os.environ, "PYTHONPATH":SRC, "SOAR_TOKEN":TOKEN, "PSEUDO_KEY":"kunci-uji-collector", **{k:f"http://127.0.0.1:{v}" for k,v in PORTS.items()}}
        self.p = subprocess.Popen([sys.executable, SRC+"/collector.py", str(self.eve)], cwd=self.d, env=env, stderr=subprocess.DEVNULL)
    def kill(self, sig=signal.SIGKILL):
        self.p.send_signal(sig); self.p.wait(10)
    def events(self):
        p = self.out/"events.jsonl"; return [json.loads(l) for l in open(p)] if p.exists() else []
    def errors(self): return [json.loads(l) for l in open(self.out/"collector_errors.jsonl")]
    def wait(self, n, t=12):
        end = time.time()+t
        while time.time() < end and len(self.events()) < n: time.sleep(.05)
        return len(self.events())

@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path); yield e
    if e.p and e.p.poll() is None: e.kill()
    for s in (e.inf, e.siem, e.soar): s.stop()

def without(e, k): return {a:b for a,b in e.items() if a != k}
NO_US = flow(1); NO_US = {**NO_US, "flow":{**NO_US["flow"], "start":"2026-12-22T15:00:01+0700"}}

# --- C1: event buruk ---
@pytest.mark.parametrize("bad", ['{"a":\n', "[]\n", without(flow(1),"event_type"), without(flow(1),"src_ip"),
    {**without(flow(1),"flow"),"event_type":"http"}, {**flow(1),"flow":{}}], ids=["json_korup","bukan_objek","tanpa_event_type","tanpa_src_ip","tanpa_http","flow_kosong"])
def test_event_buruk_dilewati(env, bad):
    env.add(bad, flow(2)); env.start()
    assert env.wait(1) == 1 and env.p.poll() is None
    assert len(env.errors()) == 1 and "10.10.0" not in json.dumps(env.errors())   # tanpa IP asli
def test_waktu_tanpa_mikrodetik(env):
    env.add(NO_US, flow(2)); env.start(); assert env.wait(2) == 2

# --- C2: layanan putus ---
@pytest.mark.parametrize("name", ["inf","siem","soar"])
def test_layanan_putus_lalu_pulih(env, name):
    s = getattr(env, name); s.stop(); env.add(*[flow(i) for i in range(3)]); env.start(); time.sleep(2)
    assert env.p.poll() is None and env.events() == []
    s.start(); assert env.wait(3) == 3
    assert len(env.siem.got) == len(env.soar.got) == 3 and env.errors() == []   # tidak hilang, tidak ganda
def test_5xx_sesaat_diulang(env):
    env.siem.fail = 2; env.add(flow(1)); env.start(); assert env.wait(1) == 1 and env.errors() == []
def test_5xx_menetap_dicatat_dan_lanjut(env):
    env.siem.fail = 4; env.add(flow(1), flow(2)); env.start()
    assert env.wait(1) == 1 and [e["error"] for e in env.errors()] == ["Rejected"]

# --- S2: token SOAR ---
def test_token_hanya_dikirim_ke_soar(env):
    env.add(flow(1)); env.start(); env.wait(1)
    assert env.soar.auth == ["Bearer "+TOKEN] and set(env.siem.auth+env.inf.auth) == {None}
def test_token_ditolak_event_menunggu(env):
    env.soar.code = 401; env.soar.fail = 6; env.add(flow(1)); env.start(); time.sleep(2)
    assert env.events() == [] and env.errors() == [] and env.p.poll() is None
@pytest.mark.parametrize("k", ["SOAR_TOKEN","PSEUDO_KEY"])
def test_tanpa_rahasia_menolak_start(env, k, monkeypatch):
    r = subprocess.run([sys.executable, SRC+"/collector.py", str(env.eve)], cwd=env.d, capture_output=True, text=True, timeout=20,
                       env={**os.environ, "PYTHONPATH":SRC, "SOAR_TOKEN":"x"*20, "PSEUDO_KEY":"y"*20, k:""})
    assert r.returncode != 0 and k in r.stderr

# --- C3: restart ---
def test_restart_tidak_mengulang(env):
    env.add(*[flow(i) for i in range(5)]); env.start(); assert env.wait(5) == 5
    time.sleep(.3); env.kill(); env.add(flow(5), flow(6)); env.start()
    env.wait(7); time.sleep(1); assert len(env.events()) == 7 and len(env.soar.got) == 7
def test_fitur_jendela_sama_setelah_restart(env):
    env.add(*[flow(i) for i in range(5)]); env.start(); env.wait(5); time.sleep(.3); env.kill(); env.add(flow(5)); env.start(); env.wait(6)
    x = env.inf.got[-1]["x"]; assert x[10] == x[14] == 6   # n10 dan n60 mencakup 5 flow sebelum restart
def test_rotasi_eve(env):
    env.add(flow(1)); env.start(); env.wait(1); os.rename(env.eve, str(env.eve)+".1"); env.add(flow(2)); assert env.wait(2) == 2
def test_baris_belum_lengkap(env):
    s = json.dumps(flow(1)); env.add(s[:40]); env.start(); time.sleep(.5); assert env.events() == []
    env.add(s[40:]+"\n"); assert env.wait(1) == 1
