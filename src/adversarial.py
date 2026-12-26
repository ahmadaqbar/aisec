"""Uji evasion adversarial (black-box, perturbasi manual) terhadap model terlatih."""
import json, joblib, numpy as np
from dataset import load
from features import FLOW, web_features
res = {"flow":{}, "web":{}}
F,_ = load("results/capture/capT2"); m = joblib.load("models/flow.joblib"); bi = list(m.classes_).index("benign")
ix = {n:i for i,n in enumerate(FLOW)}
for cls in ["portscan","bruteforce","dos"]:
    X = np.array([f for f,l,_ in F if l==cls], float)
    for name,(bu,pu,bd,pd) in {"tanpa":(0,0,0,0),"pad_ringan":(200,2,200,1),"pad_sedang":(1000,6,3000,6),"pad_berat":(5000,20,20000,20)}.items():
        Z = X.copy()
        for k,v in [("bytes_up",bu),("pkts_up",pu),("bytes_down",bd),("pkts_down",pd)]: Z[:,ix[k]] += v
        if bu: Z[:,ix["small10"]] = 0
        res["flow"].setdefault(cls,{})[name] = float(((1-m.predict_proba(Z)[:,bi])>=.6).mean())
w = joblib.load("models/web.joblib"); bi = list(w.classes_).index("benign")
sets = {"tanpa_kutip":["1 OR 2>1","5 OR 7=7","0 UNION SELECT 1,2","1 AND 9>3","2 UNION ALL SELECT id,name FROM p","1 ORDER BY 9"],
        "padding_teks":[("kursi meja lampu buku kopi "*6)+p for p in ["' OR '1'='1","' UNION SELECT id,name FROM p--","admin'--","' AND SLEEP(2)--"]],
        "benign_sulit":["men's shoes","rock 'n' roll","select from union catalog","a or b like c","5'6\" (tall) -- size","c# & c++ (book); vol=2"]}
for n,ps in sets.items():
    s = 1-w.predict_proba(np.array([web_features("/search?q="+p) for p in ps]))[:,bi]
    res["web"][n] = {"n":len(ps), "rasio_terdeteksi":float((s>=.6).mean()), "skor":[round(float(x),2) for x in s]}
json.dump(res, open("results/adversarial.json","w"), indent=1); print(json.dumps(res))
