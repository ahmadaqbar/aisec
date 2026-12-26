"""Jalankan episode dan simpan EVE JSON + manifest (dataset lab). Pakai: capture.py <nama> <seed>"""
import subprocess, sys, time, json, os, signal
R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def guard():
    """Folder repositori berisi bukti historis paper; eksperimen hanya boleh berjalan pada salinan di runs/."""
    if os.path.exists(R+"/HISTORICAL_SHA256SUMS"): sys.exit("Ditolak: akan menimpa bukti historis. Pakai run_all.sh atau lab/new_run.sh.")
def sensor(out):
    os.makedirs(out, exist_ok=True)
    opts = ["flow-timeouts.tcp.new=3","flow-timeouts.tcp.closed=1","flow-timeouts.tcp.established=30",
            "flow-timeouts.udp.new=3","flow-timeouts.default.new=3","unix-command.enabled=no","stats.interval=3600"]
    c = ["ip","netns","exec","victim","suricata","-i","eth0","-l",out,"-k","none","--runmode=autofp"]
    for o in opts: c += ["--set", o]
    p = subprocess.Popen(c, stdout=subprocess.DEVNULL, stderr=open(out+"/sensor.log","w"))
    for _ in range(120):
        time.sleep(.5)
        if os.path.exists(out+"/suricata.log") and "Engine started" in open(out+"/suricata.log").read(): return p
    raise RuntimeError(open(out+"/sensor.log").read()[-2000:])
def traffic(ns, kind, sec, seed, slow=False):
    return subprocess.Popen(["ip","netns","exec",ns,"python3",R+"/lab/traffic.py",kind,"--sec",str(sec),"--seed",str(seed)]+(["--slow"] if slow else []))
def set_ip(ip):
    subprocess.run(f"ip -n atk addr flush dev eth0; ip -n atk addr add {ip}/24 dev eth0", shell=True, check=True)
if __name__ == "__main__":
    guard()
    name, seed = sys.argv[1], int(sys.argv[2]); out = f"{R}/results/capture/{name}"
    s = sensor(out); man = []
    test = name.startswith("capT")
    b = traffic("client","benign",400 if test else 230,seed)
    ip = 100 + (seed % 7)*20
    plan = [("portscan",12,False),("bruteforce",20,False),("dos",8,False),("sqli",15,False)]
    plan = plan*2 + [("portscan",30,True),("bruteforce",40,True),("dos",20,True),("sqli",20,True)]*2 if test else plan*3
    for k, sec, slow in plan:
        ip += 1; set_ip(f"10.10.0.{ip}"); t = time.time()
        traffic("atk",k,sec,seed*100+ip,slow).wait(); man.append({"ip":f"10.10.0.{ip}","label":k,"slow":slow,"start":t,"end":time.time()})
        time.sleep(2)
    b.wait(); time.sleep(8); s.send_signal(signal.SIGINT); s.wait()
    json.dump(man, open(out+"/manifest.json","w"), indent=1)
