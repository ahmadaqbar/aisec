"""Layer 1-2: tail eve.json -> fitur -> inferensi -> SIEM -> SOAR. Argumen: path eve.json.

Ketahanan (lihat docs/PERUBAHAN.md, C1-C3):
- event rusak dicatat ke collector_errors.jsonl lalu dilewati, proses tidak berhenti;
- layanan yang putus dicoba lagi sampai pulih; eve.json berperan sebagai antrean;
- posisi baca disimpan, sehingga restart melanjutkan dan tidak mengulang event lama.
"""
import json, os, sys, time, requests, datetime as dt
from features import FlowFeaturizer, web_features
from common import pseudo, secret, MITRE
VICTIM = "10.10.0.10"
INFER = os.environ.get("INFER_URL", "http://127.0.0.1:9000")
SIEM = os.environ.get("SIEM_URL", "http://127.0.0.1:9001")
SOAR = os.environ.get("SOAR_URL", "http://127.0.0.1:9002")
TIMEOUT = (2, 10)      # detik: sambung, baca
MAX_TRIES = 4          # hanya untuk HTTP 5xx; layanan yang tidak tersambung ditunggu tanpa batas
MAX_BACKOFF = 5.0
AUTH = {"Authorization": "Bearer "+secret("SOAR_TOKEN")}; secret("PSEUDO_KEY")   # gagal saat start, bukan saat alert pertama

class Rejected(Exception):
    """Permintaan tidak dapat diselesaikan; event dilewati dan dicatat."""

class Collector:
    def __init__(self, eve, out="results/live"):
        self.eve, self.out = eve, out
        self.state_path = os.path.join(out, "collector_state.json"); self.state_fd = None
        self.S = requests.Session(); self.fz = FlowFeaturizer(); self.seen = {}; self.raw_saved = set()
        self.OUT = open(os.path.join(out, "events.jsonl"), "a")
        self.ERR = open(os.path.join(out, "collector_errors.jsonl"), "a")

    # --- komunikasi ---
    def post(self, url, body, safe_repeat=False):
        """safe_repeat: aman diulang setelah read timeout (inferensi). Alert/event SOAR tidak diulang
        pada kondisi itu, karena mungkin sudah diproses dan akan terhitung dua kali."""
        wait, tries = .2, 0
        while True:
            try:
                r = self.S.post(url, json=body, timeout=TIMEOUT, headers=AUTH if url.startswith(SOAR) else None)
                if r.status_code < 400: return r.json()
                why = f"HTTP {r.status_code}"
                if r.status_code != 401:      # 401 = salah konfigurasi token: tunggu, jangan buang event
                    tries += 1
                    if r.status_code < 500 or tries >= MAX_TRIES: raise Rejected(f"{url}: {why}")
            except requests.exceptions.ReadTimeout:
                if not safe_repeat: raise Rejected(f"{url}: read timeout, status tidak pasti") from None
                why = "read timeout"
            except requests.exceptions.ConnectionError as x: why = type(x).__name__
            print(f"collector: {url} {why}; coba lagi {wait:.1f}s", file=sys.stderr, flush=True)
            time.sleep(wait); wait = min(wait*2, MAX_BACKOFF)

    # --- pemrosesan ---
    @staticmethod
    def wanted(e): return e["event_type"] in ("flow","http") and e.get("dest_ip") == VICTIM

    def handle(self, e):
        if not self.wanted(e): return
        t, ip = e["event_type"], e["src_ip"]
        t0 = time.time()
        kind, x = ("flow", self.fz(e)) if t=="flow" else ("web", web_features(e["http"].get("url","")))
        req = {"kind":kind, "x":x}
        r = self.post(INFER+"/score", req, True); act = "log"; ta = None
        if r["score"] >= .6:
            key = (ip, r["label"])
            if key not in self.seen: self.seen[key] = self.post(INFER+"/score", {**req,"explain":True}, True)["xai"]
            tid, tname, tac = MITRE[r["label"]]
            alert = {"@timestamp":dt.datetime.now(dt.timezone.utc).isoformat(), "event":{"kind":"alert","dataset":"suricata."+t,"count":1},
                     "source":{"ip_pseudonym":pseudo(ip)}, "destination":{"port":e.get("dest_port")},
                     "rule":{"name":r["label"]}, "threat":{"framework":"MITRE ATT&CK","technique_id":tid,"technique":tname,"tactic":tac},
                     "ai":{"model":f"rf-{kind}-onnx","max_score":r["score"],"top_features":self.seen[key]}}
            self.post(SIEM+"/alerts", alert); ta = time.time()
            act = self.post(SOAR+"/event", {"ip":ip,"score":r["score"],"label":r["label"]})["action"]
            if r["label"] not in self.raw_saved: self.save_example(e, t, ip, r["label"], alert)
        ts = e["flow"]["start"] if t=="flow" else e["timestamp"]
        self.OUT.write(json.dumps({"ip":ip,"kind":kind,"score":r["score"],"label":r["label"],"action":act,"start":ts,"t_seen":t0,"t_alert":ta,"t_done":time.time()})+"\n"); self.OUT.flush()

    def save_example(self, e, t, ip, label, alert):
        self.raw_saved.add(label)
        raw = {k:v for k,v in e.items() if k in ("timestamp","event_type","src_ip","src_port","dest_ip","dest_port","proto",t)}
        with open(os.path.join(self.out, f"example_{label}.json"), "w") as f:
            json.dump({"raw":json.loads(json.dumps(raw).replace(ip, pseudo(ip))), "alert":alert}, f, indent=1)

    def process(self, line, pos):
        """Satu baris EVE. Isi baris tidak dicatat, karena dapat memuat IP/URL asli."""
        try: self.handle(json.loads(line))
        except Exception as x:
            why = str(x) if isinstance(x, Rejected) else ""
            self.ERR.write(json.dumps({"t":time.time(),"offset":pos,"error":type(x).__name__,"detail":why})+"\n"); self.ERR.flush()

    # --- posisi baca ---
    def save_state(self, inode, pos):
        """Satu pwrite dengan panjang tetap ke berkas yang tetap terbuka: jauh lebih murah daripada
        buat+rename per event, sehingga tidak menambah antrean saat flood."""
        if self.state_fd is None: self.state_fd = os.open(self.state_path, os.O_CREAT|os.O_WRONLY, 0o600)
        os.pwrite(self.state_fd, b'{"inode":%20d,"offset":%20d}\n' % (inode, pos), 0)

    def open_eve(self):
        """Buka eve.json; bila ada posisi tersimpan yang masih sah, lanjutkan dari sana."""
        f = open(self.eve, "rb"); st = os.fstat(f.fileno())
        try:
            with open(self.state_path) as h: s = json.load(h)
            pos = s["offset"] if s["inode"]==st.st_ino and s["offset"]<=st.st_size else 0
        except (OSError, ValueError, KeyError): pos = 0
        if pos:   # bangun ulang jendela 10/60 s tanpa mengirim apa pun, agar fitur sama seperti sebelum restart
            while f.tell() < pos:
                try:
                    e = json.loads(f.readline())
                    if self.wanted(e) and e["event_type"]=="flow": self.fz(e)
                except Exception: continue
            self.raw_saved = {n[8:-5] for n in os.listdir(self.out) if n.startswith("example_") and n.endswith(".json")}
            print(f"collector: melanjutkan dari offset {pos}", file=sys.stderr, flush=True)
        return f, st.st_ino, pos

    def rotated(self, inode, pos):
        try: st = os.stat(self.eve)
        except FileNotFoundError: return False
        return st.st_ino != inode or st.st_size < pos

    def run(self):
        f, inode, pos = self.open_eve(); buf = b""
        while True:
            c = f.readline()
            if not c:
                if self.rotated(inode, pos):
                    f.close(); f = open(self.eve, "rb"); inode = os.fstat(f.fileno()).st_ino; pos = 0; buf = b""
                time.sleep(.05); continue
            buf += c
            if not buf.endswith(b"\n"): continue
            self.process(buf, pos); pos += len(buf); buf = b""
            self.save_state(inode, pos)

if __name__ == "__main__":
    try: Collector(sys.argv[1]).run()
    except KeyboardInterrupt: pass
