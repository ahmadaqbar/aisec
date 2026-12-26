"""Layer 4: SIEM ringan - indeks alert (SQLite), korelasi per (sumber, teknik), dasbor."""
import sqlite3, json, time, os
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
db = sqlite3.connect(os.environ.get("SIEM_DB","results/live/siem.db"), check_same_thread=False, isolation_level=None)
db.execute("create table if not exists a(k text primary key, doc text)")
app = FastAPI()
@app.post("/alerts")
def put(a: dict):
    k = a["source"]["ip_pseudonym"]+"|"+a["rule"]["name"]
    row = db.execute("select doc from a where k=?", (k,)).fetchone()
    if row:
        d = json.loads(row[0]); d["event"]["count"] += 1; d["event"]["last_seen"] = a["@timestamp"]
        d["ai"]["max_score"] = max(d["ai"]["max_score"], a["ai"]["max_score"])
    else: d = a
    db.execute("replace into a values(?,?)", (k, json.dumps(d))); return {"id":k, "new": not row}
@app.get("/alerts")
def get(): return [json.loads(r[0]) for r in db.execute("select doc from a order by rowid")]
@app.get("/dashboard", response_class=HTMLResponse)
def dash():
    d = get()
    rows = "".join(f"<tr><td>{a['@timestamp'][11:19]}</td><td>{a['source']['ip_pseudonym']}</td><td>{a['rule']['name']}</td><td>{a['threat']['technique_id']}<br><small>{a['threat']['tactic']}</small></td><td>{a['ai']['max_score']:.2f}</td><td>{a['event']['count']}</td><td>{'; '.join(x['feature']+'='+format(x['value'],'g')+' ('+format(x['shap'],'+.2f')+')' for x in a['ai']['top_features'])}</td></tr>" for a in d[:14])
    return f"""<meta charset=utf-8><style>body{{font-family:sans-serif;margin:16px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #999;padding:5px;font-size:13px}}th{{background:#1f3a5f;color:#fff}}</style>
<h2>AI-SIEM Lab Dashboard</h2><p>Alert terkorelasi: <b>{len(d)}</b> &nbsp; Event berisiko tergabung: <b>{sum(a['event']['count'] for a in d)}</b></p>
<table><tr><th>Waktu (UTC)</th><th>Sumber (pseudonim)</th><th>Deteksi</th><th>MITRE ATT&amp;CK</th><th>Skor</th><th>Jumlah</th><th>Fitur kontributor (SHAP)</th></tr>{rows}</table>"""
