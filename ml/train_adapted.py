import os
import shutil
import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, f1_score

CIC = r"C:\ids\ml\data\cicids2017_clean.pkl"
LAB = r"C:\ids\ml\data\lab_flows.csv"
MODEL_DIR = r"C:\ids\ml\models"
REPORT_DIR = r"C:\ids\ml\reports"
CURRENT = os.path.join(MODEL_DIR, "ids_model.joblib")
CIC_ONLY = os.path.join(MODEL_DIR, "ids_model_cic_only.joblib")
LAB_WEIGHT = 20
BENIGN_TRAIN_LIMIT = 400_000
EVAL_TAG = "TEST5"

FEATURES = joblib.load(CIC_ONLY)["features"]

# ---------- CIC ----------
print("Loading CIC-IDS2017...")
df = pd.read_pickle(CIC)
X = df[FEATURES].values.astype(np.float32)
y = df["Label"].values
del df
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
rng = np.random.default_rng(42)
b = np.where(ytr == "BENIGN")[0]
o = np.where(ytr != "BENIGN")[0]
b = rng.choice(b, min(len(b), BENIGN_TRAIN_LIMIT), replace=False)
keep = np.concatenate([b, o])
Xtr, ytr = Xtr[keep], ytr[keep]

# ---------- lab ----------
lab = pd.read_csv(LAB)
lab["note"] = lab["note"].fillna("")
train_lab = lab[~lab["note"].str.contains("TEST")]
eval_lab = lab[lab["note"].str.contains(EVAL_TAG)]
print(f"CIC train rows: {len(ytr):,}   Lab train rows: {len(train_lab)}   Lab eval rows: {len(eval_lab)}")
print(train_lab.groupby(["session", "Label"]).size().to_string())


def fit(Xl, yl):
    Xa = np.vstack([Xtr, Xl])
    ya = np.concatenate([ytr, yl])
    w = np.ones(len(ya))
    w[len(ytr):] = LAB_WEIGHT
    m = RandomForestClassifier(n_estimators=150, class_weight="balanced_subsample",
                               n_jobs=2, random_state=42)
    m.fit(Xa, ya, sample_weight=w)
    return m


def lab_xy(d):
    return d[FEATURES].values.astype(np.float32), d["Label"].values


lines = []

# ---------- leave-one-session-out ----------
print("\n=== Leave-One-Session-Out (training sessions) ===")
for s in sorted(train_lab["session"].unique()):
    tr = train_lab[train_lab["session"] != s]
    te = train_lab[train_lab["session"] == s]
    m = fit(*lab_xy(tr))
    Xs, ys = lab_xy(te)
    pred = m.predict(Xs)
    line = (f"session {s:<3} {ys[0]:<10} flows={len(ys):<4} correct={(pred == ys).mean():6.1%}  "
            f"note: {te['note'].iloc[0]}")
    print(line)
    lines.append(line)

# ---------- final model ----------
print("\n=== Final model (CIC + all training lab sessions) ===")
model = fit(*lab_xy(train_lab))
pred = model.predict(Xte)
cic_report = classification_report(yte, pred, digits=4)
cic_f1 = f1_score(yte, pred, average="macro")
print(cic_report)
print(f"Macro F1 on CIC test: {cic_f1:.4f}")

# ---------- before / after on unseen eval sessions ----------
old = joblib.load(CIC_ONLY)["model"]
Xe, ye = lab_xy(eval_lab)
p_old, p_new = np.array(joblib.load(CIC_ONLY)["classes"])[old.predict(Xe)], model.predict(Xe)
print(f"\n=== Unseen {EVAL_TAG} sessions: before vs after ===")
table = []
for lbl in sorted(set(ye)):
    m = ye == lbl
    if lbl == "BENIGN":
        row = (lbl, m.sum(), f"{(p_old[m] != 'BENIGN').mean():.1%} false alarms",
               f"{(p_new[m] != 'BENIGN').mean():.1%} false alarms")
    else:
        row = (lbl, m.sum(), f"{(p_old[m] == lbl).mean():.1%} detected",
               f"{(p_new[m] == lbl).mean():.1%} detected")
    table.append(row)
    print(f"{row[0]:<11} flows={row[1]:<4} BEFORE: {row[2]:<20} AFTER: {row[3]}")

os.makedirs(REPORT_DIR, exist_ok=True)
with open(os.path.join(REPORT_DIR, "report_adapted_v2.txt"), "w") as f:
    f.write("Leave-One-Session-Out:\n" + "\n".join(lines))
    f.write(f"\n\nCIC test Macro F1: {cic_f1:.4f}\n{cic_report}\n")
    f.write(f"Unseen {EVAL_TAG} sessions (before -> after):\n")
    for r in table:
        f.write(f"{r[0]} flows={r[1]}  {r[2]} -> {r[3]}\n")

joblib.dump({"model": model, "features": FEATURES, "classes": list(model.classes_),
             "name": "RandomForest (CIC + lab adapted v2)"}, CURRENT)
print("\nSaved ->", CURRENT)

