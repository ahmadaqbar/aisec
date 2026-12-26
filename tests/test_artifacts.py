"""Bukti historis yang dirujuk paper tidak boleh berubah."""
import hashlib, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def test_bukti_historis_utuh():
    for l in open(os.path.join(ROOT, "HISTORICAL_SHA256SUMS")):
        h, p = l.split(maxsplit=1); p = p.strip()
        assert hashlib.sha256(open(os.path.join(ROOT, p), "rb").read()).hexdigest() == h, p
