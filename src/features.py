"""Layer 2: ekstraksi fitur dari Suricata EVE JSON (dipakai sama untuk training & live)."""
from collections import defaultdict, deque
from datetime import datetime
from urllib.parse import unquote_plus
import re
def ts(s):
    try: return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError: return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S%z").timestamp()   # tanpa mikrodetik
FLOW = ["dport","tcp","pkts_up","pkts_down","bytes_up","bytes_down","duration","syn","ack","rst","n10","ports10","sameport10","small10","n60","ports60"]
WEB = ["url_len","quotes","specials","keywords","comments","tautology","digits_ratio"]
class FlowFeaturizer:
    def __init__(self): self.h = defaultdict(deque)
    def __call__(self, e):
        f, t = e["flow"], ts(e["flow"]["start"])
        dp = e.get("dest_port", 0); tcp = e.get("tcp", {})
        small = int(f["pkts_toserver"] <= 3)
        q = self.h[e["src_ip"]]; q.append((t, dp, small))
        newest = max(x[0] for x in q)
        while q and q[0][0] < newest-60: q.popleft()
        w = [x for x in q if x[0] >= newest-10]
        return [dp, int(e["proto"]=="TCP"), f["pkts_toserver"], f["pkts_toclient"], f["bytes_toserver"], f["bytes_toclient"],
                max(0, ts(f.get("end", f["start"]))-t), int(tcp.get("syn",False)), int(tcp.get("ack",False)), int(tcp.get("rst",False)),
                len(w), len({x[1] for x in w}), sum(x[1]==dp for x in w)/max(1,len(w)), sum(x[2] for x in w)/max(1,len(w)),
                len(q), len({x[1] for x in q})]
KW = re.compile(r"\b(union|select|insert|drop|sleep|order by|convert|substr|ascii|from|or|and|like)\b")
def web_features(url):
    u = unquote_plus(url).lower()
    return [len(u), u.count("'")+u.count('"'), sum(u.count(c) for c in ";()=<>|@*"), len(KW.findall(u)),
            u.count("--")+u.count("/*")+u.count("#"), int(bool(re.search(r"(\bor\b|\|\|).*(=|>|like)", u))), sum(c.isdigit() for c in u)/max(1,len(u))]
