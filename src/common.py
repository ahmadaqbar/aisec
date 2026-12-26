import hmac, hashlib, os
MIN_SECRET = 16
def secret(name):
    """Rahasia wajib dari environment. Tidak ada nilai bawaan: nilai bawaan di repositori publik bukan rahasia."""
    v = os.environ.get(name, "")
    if len(v) < MIN_SECRET:
        raise SystemExit(f"{name} belum diatur (minimal {MIN_SECRET} karakter). Jalankan: source lab/env.sh")
    return v
def pseudo(ip):
    # kunci lama yang pendek tetap diterima di sini, hanya untuk menganalisis ulang results/ historis
    key = os.environ.get("PSEUDO_KEY") or secret("PSEUDO_KEY")
    return "host-" + hmac.new(key.encode(), ip.encode(), hashlib.sha256).hexdigest()[:10]
MITRE = {"portscan":("T1046","Network Service Discovery","Discovery"),
         "bruteforce":("T1110.001","Brute Force: Password Guessing","Credential Access"),
         "dos":("T1499.001","Endpoint DoS: OS Exhaustion Flood","Impact"),
         "sqli":("T1190","Exploit Public-Facing Application","Initial Access")}
