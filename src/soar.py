"""Layer 5: SOAR - graduated response, whitelist, Human-in-the-Loop, rollback (TTL).

Ketahanan dan keamanan (lihat docs/PERUBAHAN.md):
- C4: blokir dan tiket disimpan ke SOAR_STATE; saat start, aturan iptables dicocokkan dengan keadaan itu;
- C5: hasil iptables diperiksa, sehingga blokir/rollback yang gagal tidak dilaporkan berhasil;
- C6: penolakan analis mengosongkan hitungan, sehingga blokir ulang butuh tiga event baru;
- C7/C8: satu tiket terbuka per (IP, jenis serangan); statusnya mengikuti blokir:
  pending -> auto_blocked -> released (blokir otomatis berakhir), atau approved/rejected (keputusan analis);
- S2: semua endpoint mensyaratkan "Authorization: Bearer $SOAR_TOKEN".
"""
import subprocess, time, json, os, sys, threading, ipaddress, hmac
from collections import defaultdict, deque
from fastapi import Depends, FastAPI, Header, HTTPException
from common import pseudo, secret
TOKEN = secret("SOAR_TOKEN"); secret("PSEUDO_KEY")
CFG = dict(alert=0.6, block=0.9, hits=3, window=30, ttl=int(os.environ.get("BLOCK_TTL","60")))
WHITELIST = [ipaddress.ip_network(x) for x in ["127.0.0.0/8","10.10.0.1/32","10.10.0.5/32","10.10.0.10/32"]]
LOG = os.environ.get("SOAR_LOG","results/live/soar.jsonl")
STATE = os.environ.get("SOAR_STATE", os.path.join(os.path.dirname(LOG), "soar_state.json"))
TAG = "aisec-soar"     # penanda aturan milik SOAR, agar aturan lain di INPUT tidak pernah disentuh

def auth(authorization: str = Header("")):
    if not hmac.compare_digest(authorization.encode(), f"Bearer {TOKEN}".encode()): raise HTTPException(401, "token tidak sah")
app = FastAPI(dependencies=[Depends(auth)], docs_url=None, redoc_url=None, openapi_url=None)
hits = defaultdict(deque); blocked = {}; tickets = []; pending = {}; lock = threading.Lock(); failing = set()

def log(**kw):
    kw["t"] = time.time()
    with open(LOG,"a") as f: f.write(json.dumps(kw)+"\n")
def save():
    """Memuat IP asli, jadi hanya dapat dibaca pemilik proses."""
    fd = os.open(STATE+".tmp", os.O_CREAT|os.O_WRONLY|os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f: json.dump({"blocked":blocked,"tickets":tickets}, f)
    os.replace(STATE+".tmp", STATE)

def mark(ip, old, new):
    """Ubah status semua tiket milik ip yang berstatus old."""
    for t in tickets:
        if t["ip"]==ip and t["status"]==old: t["status"] = new
    if old=="pending": [pending.pop(k) for k in list(pending) if k[0]==ip]
def ipt(*a):
    try: return subprocess.run(["iptables","-w","5",*a], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as x: return subprocess.CompletedProcess(a, 127, "", str(x))
def rule(ip): return ("INPUT","-s",ip,"-m","comment","--comment",TAG,"-j","DROP")
def failed(action, ip, why, r):
    """Catat kegagalan sekali per IP sampai berhasil, agar log tidak banjir saat flood."""
    if (action,ip) not in failing: failing.add((action,ip)); log(action=action, src=pseudo(ip), why=why, error=r.stderr.strip()[:200])

def block(ip, why):
    r = ipt("-I",*rule(ip))
    if r.returncode: failed("block_failed", ip, why, r); return False
    failing.discard(("block_failed",ip)); blocked[ip] = time.time()+CFG["ttl"]
    if why!="analyst": mark(ip,"pending","auto_blocked")
    save()
    log(action="block", src=pseudo(ip), why=why, ttl=CFG["ttl"]); return True
def unblock(ip, why):
    line = next((l for l in ipt("-L","INPUT","-v","-n","-x").stdout.splitlines() if ip in l.split() and TAG in l), "")
    r = ipt("-D",*rule(ip))
    if r.returncode and ipt("-C",*rule(ip)).returncode != 1:   # -C = 1 berarti aturan memang sudah tidak ada
        failed("rollback_failed", ip, why, r); return False    # tetap di `blocked`, dicoba lagi oleh expire()
    failing.discard(("rollback_failed",ip)); blocked.pop(ip,None); mark(ip,"auto_blocked","released"); save()
    log(action="rollback", src=pseudo(ip), why=why, dropped_packets=int(line.split()[0]) if line else None); return True

def owned():
    """IP pada aturan bertanda milik SOAR yang saat ini terpasang (dapat berulang)."""
    L = [l.split() for l in ipt("-S","INPUT").stdout.splitlines()]
    return [w[w.index("-s")+1].split("/")[0] for w in L if TAG in w and "-s" in w]
def recover():
    """Cocokkan keadaan tersimpan dengan iptables setelah restart."""
    try:
        with open(STATE) as f: s = json.load(f)
        T = s["tickets"]
        if isinstance(T, dict): T = [{**t,"ip":ip} for ip,t in T.items()]     # format sebelum Kelompok 5
        pending.update({(t["ip"],t["label"]):t for t in T if t["status"]=="pending"}); blocked.update(s["blocked"]); tickets.extend(T)
    except FileNotFoundError: pass
    except (ValueError, KeyError, TypeError) as x: print(f"soar: {STATE} rusak ({type(x).__name__}); memakai aturan iptables saja", file=sys.stderr)
    now, live = time.time(), owned()
    for ip in set(live):
        for _ in range(live.count(ip)-1): ipt("-D",*rule(ip))     # buang duplikat
        if ip not in blocked: blocked[ip] = now+CFG["ttl"]; log(action="adopt", src=pseudo(ip), why="aturan tanpa catatan", ttl=CFG["ttl"])
    for ip,t in list(blocked.items()):
        if t > now and ip not in live:
            r = ipt("-I",*rule(ip))
            if r.returncode: failed("block_failed", ip, "recover", r); blocked.pop(ip); mark(ip,"auto_blocked","released")
    if blocked: log(action="recover", blocked=len(blocked))
    save()
def expire():
    while True:
        time.sleep(1)
        try:
            with lock:
                for ip,t in list(blocked.items()):
                    if time.time()>t: unblock(ip,"ttl")
        except Exception as x: print(f"soar: expire {type(x).__name__}: {x}", file=sys.stderr, flush=True)
recover()
threading.Thread(target=expire, daemon=True).start()

@app.post("/event")
def event(e: dict):
    ip, s, now = e["ip"], e["score"], time.time()
    with lock:
        if s < CFG["alert"]: return {"action":"log"}
        if ip in blocked: return {"action":"already_blocked"}
        q = hits[ip]
        if s >= CFG["block"]: q.append(now)
        while q and q[0] < now-CFG["window"]: q.popleft()
        white = any(ipaddress.ip_address(ip) in n for n in WHITELIST)
        act = "escalate"
        if len(q) >= CFG["hits"] and not white:
            if block(ip, e["label"]): return {"action":"block"}
            act = "block_failed"       # tetap dieskalasi ke analis di bawah
        if (ip,e["label"]) not in pending:
            t = {"id":len(tickets)+1,"ip":ip,"label":e["label"],"score":s,"status":"pending","whitelisted":white}
            tickets.append(t); pending[ip,e["label"]] = t; save()
            log(action="escalate", src=pseudo(ip), why=e["label"], score=s, whitelisted=white, ticket=t["id"])
        return {"action":act}
@app.get("/tickets")
def lst():
    with lock: return [{**{k:v for k,v in t.items() if k!="ip"},"src":pseudo(t["ip"])} for t in tickets]
@app.post("/tickets/{tid}/{decision}")
def decide(tid: int, decision: str):
    with lock:
        for t in tickets:
            if t["id"]==tid:
                ip = t["ip"]
                if decision=="approve" and not t["whitelisted"]:
                    if ip not in blocked and not block(ip,"analyst"): return {"ok":False,"reason":"iptables gagal memasang aturan"}
                    t["status"]="approved"
                elif decision=="reject":
                    if ip in blocked and not unblock(ip,"analyst"): return {"ok":False,"reason":"iptables gagal menghapus aturan"}
                    hits.pop(ip,None); t["status"]="rejected"
                else: return {"ok":False,"reason":"whitelisted atau keputusan tidak dikenal"}
                if pending.get((ip,t["label"])) is t: del pending[ip,t["label"]]
                save(); log(action="hitl_"+decision, src=pseudo(ip), ticket=tid); return {"ok":True}
    return {"ok":False}
