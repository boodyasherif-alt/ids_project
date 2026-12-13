import os
import time
import joblib
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from xgboost import XGBClassifier

DATA = r"C:\ids\ml\data\cicids2017_clean.pkl"
MODEL_DIR = r"C:\ids\ml\models"
REPORT_DIR = r"C:\ids\ml\reports"
os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(REPORT_DIR, exist_ok=True)

# features we can compute the same way from live traffic
FEATURES = [
    "Destination Port", "Flow Duration",
    "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Mean", "Bwd IAT Mean",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward",
]
BENIGN_TRAIN_LIMIT = 400_000   # downsample normal traffic in training only

print("Loading data...")
df = pd.read_pickle(DATA)
missing = [f for f in FEATURES if f not in df.columns]
if missing:
    raise SystemExit(f"Missing columns: {missing}")

X = df[FEATURES].values
le = LabelEncoder()
y = le.fit_transform(df["Label"].values)
classes = list(le.classes_)
del df

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42)

# downsample BENIGN in the training set only
benign = classes.index("BENIGN")
rng = np.random.default_rng(42)
idx_b = np.where(y_train == benign)[0]
idx_o = np.where(y_train != benign)[0]
if len(idx_b) > BENIGN_TRAIN_LIMIT:
    idx_b = rng.choice(idx_b, BENIGN_TRAIN_LIMIT, replace=False)
keep = np.concatenate([idx_b, idx_o])
rng.shuffle(keep)
X_train, y_train = X_train[keep], y_train[keep]
print(f"Train rows: {len(y_train):,}   Test rows: {len(y_test):,}")

weights = compute_sample_weight("balanced", y_train)

models = {
    "RandomForest": RandomForestClassifier(
        n_estimators=150, class_weight="balanced_subsample",
        n_jobs=-1, random_state=42),
    "XGBoost": XGBClassifier(
        n_estimators=300, max_depth=8, learning_rate=0.1,
        tree_method="hist", n_jobs=-1, random_state=42,
        eval_metric="mlogloss"),
}

results = {}
for name, model in models.items():
    print(f"\n=== Training {name} ===")
    t0 = time.time()
    if name == "XGBoost":
        model.fit(X_train, y_train, sample_weight=weights)
    else:
        model.fit(X_train, y_train)
    train_time = time.time() - t0

    t0 = time.time()
    pred = model.predict(X_test)
    pred_time = time.time() - t0

    macro_f1 = f1_score(y_test, pred, average="macro")
    results[name] = (model, macro_f1, pred)
    print(f"Train time: {train_time:.1f}s   Predict time: {pred_time:.1f}s")
    print(f"Macro F1: {macro_f1:.4f}")
    report = classification_report(y_test, pred, target_names=classes, digits=4)
    print(report)
    with open(os.path.join(REPORT_DIR, f"report_{name}.txt"), "w") as f:
        f.write(f"Train time: {train_time:.1f}s\nMacro F1: {macro_f1:.4f}\n\n{report}")

    # normalized confusion matrix
    cm = confusion_matrix(y_test, pred, normalize="true")
    fig, ax = plt.subplots(figsize=(8, 7))
    im = ax.imshow(cm, cmap="Blues", vmin=0, vmax=1)
    ax.set_xticks(range(len(classes)), classes, rotation=45, ha="right")
    ax.set_yticks(range(len(classes)), classes)
    for i in range(len(classes)):
        for j in range(len(classes)):
            ax.text(j, i, f"{cm[i, j]:.2f}", ha="center", va="center",
                    color="white" if cm[i, j] > 0.5 else "black", fontsize=8)
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual")
    ax.set_title(f"{name} - Confusion Matrix (normalized)")
    fig.colorbar(im); fig.tight_layout()
    fig.savefig(os.path.join(REPORT_DIR, f"confusion_{name}.png"), dpi=150)
    plt.close(fig)

    # feature importance
    imp = pd.Series(model.feature_importances_, index=FEATURES).sort_values()
    fig, ax = plt.subplots(figsize=(8, 9))
    imp.plot.barh(ax=ax)
    ax.set_title(f"{name} - Feature Importance")
    fig.tight_layout()
    fig.savefig(os.path.join(REPORT_DIR, f"importance_{name}.png"), dpi=150)
    plt.close(fig)

best = max(results, key=lambda k: results[k][1])
print(f"\nBest model: {best} (Macro F1 = {results[best][1]:.4f})")
joblib.dump({"model": results[best][0], "features": FEATURES,
             "classes": classes, "name": best},
            os.path.join(MODEL_DIR, "ids_model.joblib"))
print(r"Saved -> C:\ids\ml\models\ids_model.joblib")
print(r"Reports and charts -> C:\ids\ml\reports")
