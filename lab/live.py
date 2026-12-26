"""Uji end-to-end live dengan blokir iptables nyata (dijalankan dari root netns)."""
import subprocess, time, json, os, signal, sys, shutil
from capture import R, guard, sensor, traffic, set_ip
guard()
for k in ("PSEUDO_KEY","SOAR_TOKEN"):
    if not os.environ.get(k): sys.exit(k+" belum diatur. Jalankan: source lab/env.sh")
os.chdir(R); os.makedirs("results/live", exist_ok=True)
NS = ["ip","netns","exec","victim"]; env = {**os.environ,"PYTHONPATH":R+"/src"}
procs = [subprocess.Popen(NS+["python3","-m","uvicorn",f"{m}:app","--port",str(p),"--log-level","warning"], env=env, stdout=open(f"results/live/{m}.log","w"), stderr=subprocess.STDOUT)
         for m,p in [("inference",9000),("siem",9001),("soar",9002)]]
def ready(port):
    """Tunggu layanan menjawab (kode HTTP apa pun), agar waktu start tidak ikut terhitung sebagai MTTD."""
    for _ in range(120):
        if subprocess.run(NS+["curl","-s","-o","/dev/null","-m","2",f"http://127.0.0.1:{port}/"]).returncode==0: return
        time.sleep(.5)
    [p.terminate() for p in procs]; sys.exit(f"Layanan port {port} tidak siap; lihat results/live/*.log")
for port in (9000,9001,9002): ready(port)
s = sensor(R+"/results/live/sensor"); time.sleep(6)
open("results/live/sensor/eve.json","a").close()
procs.append(subprocess.Popen(NS+["python3","src/collector.py","results/live/sensor/eve.json"], env=env, stderr=open("results/live/collector.log","w")))
man = []; b = traffic("client","benign",520,11)
def ep(ip,k,sec,slow,white=False):
    set_ip(ip); t=time.time(); traffic("atk",k,sec,int(ip.split('.')[-1])+900,slow).wait()
    man.append({"ip":ip,"label":k,"slow":slow,"white":white,"start":t,"end":time.time()}); time.sleep(3)
ip = 120
for rep in range(5):
    for k,sec in [("portscan",12),("bruteforce",20),("dos",8),("sqli",12)]: ip+=1; ep(f"10.10.0.{ip}",k,sec,False)
for k,sec in [("portscan",30),("bruteforce",40),("dos",20),("sqli",20)]: ip+=1; ep(f"10.10.0.{ip}",k,sec,True)
ep("10.10.0.5","portscan",12,False,True)
b.wait(); time.sleep(65)
for name,url in [("siem_alerts.json","9001/alerts"),("tickets.json","9002/tickets")]:
    open("results/live/"+name,"w").write(subprocess.run(NS+["curl","-s","-K","-","http://127.0.0.1:"+url],input=f'header = "Authorization: Bearer {os.environ["SOAR_TOKEN"]}"' if ":9002" in ":"+url else "",capture_output=True,text=True).stdout)
subprocess.run(NS+["wkhtmltoimage","--width","1100","http://127.0.0.1:9001/dashboard","results/live/dashboard.png"], stderr=subprocess.DEVNULL)
open("results/live/iptables_final.txt","w").write(subprocess.run(NS+["iptables","-L","INPUT","-n","-v"],capture_output=True,text=True).stdout)
json.dump(man, open("results/live/manifest.json","w"), indent=1)
for p in procs+[s]: p.send_signal(signal.SIGINT)
print("SELESAI")
