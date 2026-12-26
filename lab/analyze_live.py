import json, numpy as np, sys
sys.path.insert(0,"src")
from features import ts
from common import pseudo
R="results/live/"
man=json.load(open(R+"manifest.json")); ev=[json.loads(l) for l in open(R+"events.jsonl")]; so=[json.loads(l) for l in open(R+"soar.jsonl")]
eps=[]
for m in man:
    E=[e for e in ev if e["ip"]==m["ip"]]
    if not E: eps.append({**m,"events":0}); continue
    t0=min(ts(e["start"]) for e in E); al=[e["t_alert"] for e in E if e["t_alert"]]
    p=pseudo(m["ip"]); bl=[s["t"] for s in so if s["action"]=="block" and s["src"]==p]; rb=[s for s in so if s["action"]=="rollback" and s["src"]==p]
    eps.append({**m,"events":len(E),"detected_events":len(al),"mttd":min(al)-t0 if al else None,
      "mttr":min(bl)-min(al) if bl else None,"t_to_block":min(bl)-t0 if bl else None,"blocked":bool(bl),
      "dropped":rb[0]["dropped_packets"] if rb else None,"rolled_back":bool(rb),"classes":sorted({e["label"] for e in E if e["t_alert"]})})
ben=[e for e in ev if e["ip"]=="10.10.0.50"]
atk={m["ip"] for m in man}
tp=sum(e["score"]>=.6 for e in ev if e["ip"] in atk); n_at=sum(e["ip"] in atk for e in ev)
# flow SQLi berlabel benign pada model flow (lihat dataset.py): dikeluarkan dari hitungan flow serangan
sq={m["ip"] for m in man if m["label"]=="sqli"}
A=[e for e in ev if e["ip"] in atk and not (e["ip"] in sq and e["kind"]=="flow")]
tp=sum(e["score"]>=.6 for e in A); fp=sum(e["score"]>=.6 for e in ben); fn=len(A)-tp
lat=np.array([(e["t_done"]-e["t_seen"])*1000 for e in ev])
def st(v): return {"n":len(v),"mean":float(np.mean(v)),"std":float(np.std(v,ddof=1)) if len(v)>1 else 0,"median":float(np.median(v)),"max":float(max(v))} if v else {"n":0}
S={}
for k in ["portscan","bruteforce","dos","sqli"]:
    for slow in (False,True):
        x=[e for e in eps if e["label"]==k and e["slow"]==slow and not e["white"]]
        S[k+("_slow" if slow else "")]={"episodes":len(x),"detected":sum(e.get("mttd") is not None for e in x),"blocked":sum(bool(e.get("blocked")) for e in x),
          "mttd":st([e["mttd"] for e in x if e.get("mttd") is not None]),"mttr":st([e["mttr"] for e in x if e.get("mttr") is not None]),
          "block_from_start":st([e["t_to_block"] for e in x if e.get("t_to_block") is not None])}
al=json.load(open(R+"siem_alerts.json"))
P=tp/max(1,tp+fp); Rc=tp/max(1,tp+fn)
out={"per_scenario":S,"events":{"total":len(ev),"attack":len(A),"benign":len(ben),"tp":tp,"fp":fp,"fn":fn,"precision":P,"recall":Rc,"f1":2*P*Rc/max(1e-9,P+Rc),"fpr":fp/max(1,len(ben))},
 "pipeline_ms":{"p50":float(np.percentile(lat,50)),"p95":float(np.percentile(lat,95)),"max":float(lat.max())},
 "benign_blocked":any(s["action"]=="block" and s["src"]==pseudo("10.10.0.50") for s in so),
 "whitelist":[e for e in eps if e["white"]],"siem":{"rows":len(al),"risk_events":sum(a["event"]["count"] for a in al)},
 "actions":{a:sum(s["action"]==a for s in so) for a in {s["action"] for s in so}}}
json.dump(out,open("results/live_metrics.json","w"),indent=1); json.dump(eps,open("results/live_episodes.json","w"),indent=1)
for k,v in S.items(): print(k,v["episodes"],v["detected"],v["blocked"],v["mttd"],v["mttr"].get("mean"),v["block_from_start"].get("mean"))
for k in ["events","pipeline_ms","benign_blocked","whitelist","siem","actions"]: print(k,out[k])
