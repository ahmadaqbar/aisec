import json
from features import FlowFeaturizer, web_features
CLASSES = ["benign","portscan","bruteforce","dos","sqli"]
def load(d):
    """-> (flow_rows, web_rows) ; tiap row = (fitur, label, slow)"""
    man = {x["ip"]: x for x in json.load(open(d+"/manifest.json"))}
    fz, F, W = FlowFeaturizer(), [], []
    for e in map(json.loads, open(d+"/eve.json")):
        t = e["event_type"]; ip = e.get("src_ip")
        if t not in ("flow","http") or not (ip in man or ip == "10.10.0.50") or e.get("dest_ip") != "10.10.0.10": continue
        m = man.get(ip, {"label":"benign","slow":False})
        if t == "flow":
            # flow SQLi tidak dapat dibedakan di level L3/L4 -> diberi label benign, dideteksi model HTTP
            F.append((fz(e), "benign" if m["label"]=="sqli" else m["label"], m.get("slow",False)))
        else: W.append((web_features(e["http"].get("url","")), m["label"] if m["label"]=="sqli" else "benign", m.get("slow",False)))
    return F, W
