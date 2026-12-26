import hmac, hashlib, os
KEY = os.environ.get("PSEUDO_KEY", "ganti-kunci-lab").encode()
def pseudo(ip): return "host-" + hmac.new(KEY, ip.encode(), hashlib.sha256).hexdigest()[:10]
MITRE = {"portscan":("T1046","Network Service Discovery","Discovery"),
         "bruteforce":("T1110.001","Brute Force: Password Guessing","Credential Access"),
         "dos":("T1499.001","Endpoint DoS: OS Exhaustion Flood","Impact"),
         "sqli":("T1190","Exploit Public-Facing Application","Initial Access")}
