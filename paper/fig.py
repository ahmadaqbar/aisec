import json, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt, numpy as np
L=json.load(open("../results/live_metrics.json"))["per_scenario"]; O=json.load(open("../results/offline_metrics.json"))["flow"]
fig,ax=plt.subplots(1,2,figsize=(7.1,2.3)); k=["portscan","bruteforce","dos","sqli"]; x=np.arange(4)
a=[L[i]["mttd"]["mean"] for i in k]; b=[L[i]["mttr"]["mean"] for i in k]
ax[0].bar(x-.2,a,.4,label="MTTD",color="#1f3a5f"); ax[0].bar(x+.2,b,.4,label="MTTR",color="#d9822b"); ax[0].set_xticks(x,k); ax[0].set_ylabel("detik"); ax[0].legend(fontsize=7); ax[0].set_title("(a) Latensi operasional (serangan cepat)",fontsize=8)
m=[("RF",O["models"]["RandomForest"]),("DT",O["models"]["DecisionTree"]),("LR",O["models"]["LogisticRegression"]),("Aturan",O["rule_baseline"])]; x=np.arange(4)
for off,key,lab,c in [(-.2,"normal","cepat","#1f3a5f"),(.2,"evasion","lambat","#d9822b")]: ax[1].bar(x+off,[v[key]["f1"] for _,v in m],.4,label=lab,color=c)
ax[1].set_xticks(x,[n for n,_ in m]); ax[1].set_ylim(0,1.25); ax[1].set_ylabel("F1 (flow)"); ax[1].legend(fontsize=7,ncol=2); ax[1].set_title("(b) F1 offline; aturan = 0 pada serangan lambat",fontsize=8)
for q in ax: q.tick_params(labelsize=7); q.yaxis.label.set_size(7)
plt.tight_layout(); plt.savefig("fig_results.pdf")
