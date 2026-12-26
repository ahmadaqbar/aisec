"""Layer 5: SOAR - graduated response, whitelist, Human-in-the-Loop, rollback (TTL)."""
import subprocess, time, json, os, threading, ipaddress
from collections import defaultdict, deque
from fastapi import FastAPI
from common import pseudo
CFG = dict(alert=0.6, block=0.9, hits=3, window=30, ttl=int(os.environ.get("BLOCK_TTL","60")))
WHITELIST = [ipaddress.ip_network(x) for x in ["127.0.0.0/8","10.10.0.1/32","10.10.0.5/32","10.10.0.10/32"]]
LOG = os.environ.get("SOAR_LOG","results/live/soar.jsonl")
app = FastAPI(); hits = defaultdict(deque); blocked = {}; tickets = {}; lock = threading.Lock()
def log(**kw):
    kw["t"] = time.time(); open(LOG,"a").write(json.dumps(kw)+"\n")
def ipt(*a): return subprocess.run(["iptables",*a], capture_output=True, text=True).stdout
def block(ip, why):
    ipt("-I","INPUT","-s",ip,"-j","DROP"); blocked[ip] = time.time()+CFG["ttl"]; log(action="block", src=pseudo(ip), why=why, ttl=CFG["ttl"])
def unblock(ip, why):
    line = next((l for l in ipt("-L","INPUT","-v","-n","-x").splitlines() if ip in l.split()), "")
    ipt("-D","INPUT","-s",ip,"-j","DROP"); blocked.pop(ip,None)
    log(action="rollback", src=pseudo(ip), why=why, dropped_packets=int(line.split()[0]) if line else None)
def expire():
    while True:
        time.sleep(1)
        with lock:
            for ip,t in list(blocked.items()):
                if time.time()>t: unblock(ip,"ttl")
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
        if len(q) >= CFG["hits"] and not white: block(ip, e["label"]); return {"action":"block"}
        if ip not in tickets:
            tickets[ip] = {"id":len(tickets)+1,"label":e["label"],"score":s,"status":"pending","whitelisted":white}
            log(action="escalate", src=pseudo(ip), why=e["label"], score=s, whitelisted=white, ticket=tickets[ip]["id"])
        return {"action":"escalate"}
@app.get("/tickets")
def lst(): return [{**t,"src":pseudo(ip)} for ip,t in tickets.items()]
@app.post("/tickets/{tid}/{decision}")
def decide(tid: int, decision: str):
    with lock:
        for ip,t in tickets.items():
            if t["id"]==tid:
                if decision=="approve" and not t["whitelisted"]:
                    t["status"]="approved"; block(ip,"analyst") if ip not in blocked else None
                elif decision=="reject":
                    t["status"]="rejected"; unblock(ip,"analyst") if ip in blocked else None
                else: return {"ok":False,"reason":"whitelisted atau keputusan tidak dikenal"}
                log(action="hitl_"+decision, src=pseudo(ip), ticket=tid); return {"ok":True}
    return {"ok":False}
