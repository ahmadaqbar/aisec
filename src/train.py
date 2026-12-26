import json, time, sys, numpy as np, joblib, onnxruntime as ort
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import precision_recall_fscore_support as prf, confusion_matrix
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
from dataset import load
from features import FLOW, WEB
def stack(names, i):
    r = [x for n in names for x in load("results/capture/"+n)[i]]
    return np.array([x[0] for x in r], float), np.array([x[1] for x in r]), np.array([x[2] for x in r])
def binm(y, p):
    a, b = y != "benign", p
    tp, fp, fn, tn = (a&b).sum(), (~a&b).sum(), (a&~b).sum(), (~a&~b).sum()
    P = tp/max(1,tp+fp); R = tp/max(1,tp+fn)
    return dict(precision=P, recall=R, f1=2*P*R/max(1e-9,P+R), fpr=fp/max(1,fp+tn), tp=int(tp), fp=int(fp), fn=int(fn), tn=int(tn))
def rule(X, kind):   # baseline aturan statis
    if kind == "web": return (X[:,1]>0) & (X[:,3]>0)
    c = {n:i for i,n in enumerate(FLOW)}
    return (X[:,c["ports10"]]>20) | ((X[:,c["dport"]]==22)&(X[:,c["n10"]]*X[:,c["sameport10"]]>=5)) | (X[:,c["n10"]]>200)
out = {}
for kind, i, names in [("flow",0,FLOW),("web",1,WEB)]:
    Xtr,ytr,_ = stack(["capA","capB"],i); Xv,yv,_ = stack(["capC"],i); Xt,yt,slow = stack(["capT2"],i)
    models = {"RandomForest": RandomForestClassifier(100, max_depth=12, min_samples_leaf=2, class_weight="balanced", random_state=42),
              "DecisionTree": DecisionTreeClassifier(max_depth=8, class_weight="balanced", random_state=42),
              "LogisticRegression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000, class_weight="balanced"))}
    r = {"n": {s: {c:int((y==c).sum()) for c in np.unique(y)} for s,y in [("train",ytr),("val",yv),("test",yt)]}, "models":{}}
    for mn, m in models.items():
        m.fit(Xtr,ytr); bi = list(m.classes_).index("benign")
        sv, st = 1-m.predict_proba(Xv)[:,bi], 1-m.predict_proba(Xt)[:,bi]
        sweep = {t: binm(yv, sv>=t) for t in [.3,.4,.5,.6,.7,.8,.9]}
        best = max(f["f1"] for f in sweep.values())
        ties = [t for t,f in sweep.items() if f["f1"]>=best-1e-9]; th = ties[len(ties)//2]
        r["models"][mn] = {"threshold":th, "val_sweep":sweep, "all":binm(yt,st>=th), "normal":binm(yt[(~slow)],st[~slow]>=th),
                           "evasion":binm(yt[slow|(yt=="benign")], st[slow|(yt=="benign")]>=th),
                           "recall_per_class":{f"{c}{'_evasion' if s else ''}": [float((st[(yt==c)&(slow==s)]>=th).mean()), int(((yt==c)&(slow==s)).sum())]
                                               for c in np.unique(yt) if c!="benign" for s in (False,True)}}
        if mn=="RandomForest":
            pred = m.predict(Xt); lab = list(m.classes_)
            r["confusion"] = {"labels":lab, "m":confusion_matrix(yt,pred,labels=lab).tolist()}
            r["importance"] = dict(zip(names, map(float,m.feature_importances_)))
            joblib.dump(m, f"models/{kind}.joblib")
            onx = convert_sklearn(m, initial_types=[("x",FloatTensorType([None,len(names)]))], options={id(m):{"zipmap":False}})
            open(f"models/{kind}.onnx","wb").write(onx.SerializeToString())
            so = ort.SessionOptions(); so.intra_op_num_threads = 1
            s = ort.InferenceSession(f"models/{kind}.onnx", so)
            def lat(f):
                v=[]
                for k in range(500):
                    x = Xt[k%len(Xt):k%len(Xt)+1]; t=time.perf_counter(); f(x); v.append((time.perf_counter()-t)*1000)
                return {"p50":float(np.percentile(v,50)), "p95":float(np.percentile(v,95))}
            r["latency_ms"] = {"sklearn":lat(m.predict_proba), "onnx":lat(lambda x: s.run(None,{"x":x.astype(np.float32)}))}
            po = s.run(None,{"x":Xt.astype(np.float32)})[1]
            r["onnx_max_abs_diff"] = float(np.abs(po-m.predict_proba(Xt)).max())
    r["rule_baseline"] = {k: binm(yt[sel], rule(Xt,kind)[sel]) for k,sel in [("all",np.ones(len(yt),bool)),("normal",~slow),("evasion",slow|(yt=="benign"))]}
    r["threshold"] = r["models"]["RandomForest"]["threshold"]
    out[kind] = r
json.dump(out, open("results/offline_metrics.json","w"), indent=1)
for k,r in out.items():
    print("==",k,r["n"]); print("onnx",r["latency_ms"],r["onnx_max_abs_diff"])
    for mn,v in r["models"].items(): print(mn,v["threshold"],{a:{x:round(v[a][x],4) for x in ["precision","recall","f1","fpr"]} for a in ["all","normal","evasion"]}); print("  ",v["recall_per_class"])
    print("rule",{a:{x:round(v[x],4) for x in ["precision","recall","f1","fpr"]} for a,v in r["rule_baseline"].items()})
    print(r["confusion"]); print(sorted(r["importance"].items(),key=lambda x:-x[1])[:5])
