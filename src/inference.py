"""Layer 3: layanan inferensi ONNX + penjelasan SHAP (XAI)."""
import numpy as np, joblib, shap, onnxruntime as ort
from fastapi import FastAPI
from features import FLOW, WEB
M = {}
for k,names in [("flow",FLOW),("web",WEB)]:
    skl = joblib.load(f"models/{k}.joblib"); so = ort.SessionOptions(); so.intra_op_num_threads = 1
    M[k] = (ort.InferenceSession(f"models/{k}.onnx", so), list(skl.classes_), shap.TreeExplainer(skl), names)
app = FastAPI()
@app.post("/score")
def score(r: dict):
    s, cls, ex, names = M[r["kind"]]; x = np.array([r["x"]], np.float32)
    p = s.run(None, {"x":x})[1][0]; score = float(1-p[cls.index("benign")])
    i = max((i for i,c in enumerate(cls) if c!="benign"), key=lambda i:p[i])
    out = {"score":score, "label":cls[i] if score>=.5 else "benign"}
    if r.get("explain"):
        v = np.array(ex.shap_values(x))
        v = v[0,:,i] if v.shape[-1]==len(cls) else v[i][0]
        top = np.argsort(-np.abs(v))[:3]
        out["xai"] = [{"feature":names[j], "value":float(x[0,j]), "shap":round(float(v[j]),3)} for j in top]
    return out
