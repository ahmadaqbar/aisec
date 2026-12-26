"""Layer 4: SIEM ringan - indeks alert (SQLite), korelasi per (sumber, teknik), dasbor.

- C9: baca-ubah-tulis dikunci, sehingga permintaan paralel tidak kehilangan hitungan;
- C10: dasbor menampilkan semua alert;
- S5: seluruh teks pada dasbor di-escape; alert cacat ditolak (422) sebelum disimpan.
"""
import sqlite3, json, os, threading
from html import escape
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
db = sqlite3.connect(os.environ.get("SIEM_DB","results/live/siem.db"), check_same_thread=False, isolation_level=None)
db.execute("create table if not exists a(k text primary key, doc text)")
app = FastAPI(); lock = threading.Lock()

def row(a):
    feats = "; ".join(f"{x['feature']}={x['value']:g} ({x['shap']:+.2f})" for x in a["ai"]["top_features"])
    cells = [escape(str(v)) for v in (a["@timestamp"][11:19], a["source"]["ip_pseudonym"], a["rule"]["name"], a["threat"]["technique_id"],
             a["threat"]["tactic"], f"{a['ai']['max_score']:.2f}", f"{a['event']['count']:d}", feats)]
    cells[3:5] = [f"{cells[3]}<br><small>{cells[4]}</small>"]
    return "<tr>"+"".join(f"<td>{c}</td>" for c in cells)+"</tr>"
@app.post("/alerts")
def put(a: dict):
    try: row(a); k = a["source"]["ip_pseudonym"]+"|"+a["rule"]["name"]
    except (KeyError, TypeError, ValueError, AttributeError) as x: raise HTTPException(422, f"alert cacat: {type(x).__name__}")
    with lock:
        old = db.execute("select doc from a where k=?", (k,)).fetchone()
        if old:
            d = json.loads(old[0]); d["event"]["count"] += 1; d["event"]["last_seen"] = a["@timestamp"]
            d["ai"]["max_score"] = max(d["ai"]["max_score"], a["ai"]["max_score"])
        else: d = a
        db.execute("replace into a values(?,?)", (k, json.dumps(d)))
    return {"id":k, "new": not old}
@app.get("/alerts")
def get():
    with lock: return [json.loads(r[0]) for r in db.execute("select doc from a order by rowid")]
@app.get("/dashboard", response_class=HTMLResponse)
def dash():
    d = get()
    return f"""<meta charset=utf-8><style>body{{font-family:sans-serif;margin:16px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #999;padding:5px;font-size:13px}}th{{background:#1f3a5f;color:#fff}}</style>
<h2>AI-SIEM Lab Dashboard</h2><p>Alert terkorelasi: <b>{len(d)}</b> &nbsp; Event berisiko tergabung: <b>{sum(a['event']['count'] for a in d)}</b></p>
<table><tr><th>Waktu (UTC)</th><th>Sumber (pseudonim)</th><th>Deteksi</th><th>MITRE ATT&amp;CK</th><th>Skor</th><th>Jumlah</th><th>Fitur kontributor (SHAP)</th></tr>{"".join(map(row,d))}</table>"""
