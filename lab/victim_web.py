"""Aplikasi web korban (SENGAJA rentan SQL injection; hanya untuk lab)."""
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("create table p(id integer, name text)")
db.executemany("insert into p values(?,?)", [(i, f"item{i}") for i in range(50)])
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        try: body = str(db.execute(f"select * from p where name like '%{q}%' limit 20").fetchall())
        except Exception as e: body = "error"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body.encode())
    def log_message(self, *a): pass
ThreadingHTTPServer.request_queue_size = 256
ThreadingHTTPServer(("0.0.0.0", 80), H).serve_forever()
