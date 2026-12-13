import glob
import numpy as np
import pandas as pd

DATA_DIR = r"C:\ids\ml\data"
OUT_FILE = r"C:\ids\ml\data\cicids2017_clean.pkl"

files = sorted(glob.glob(DATA_DIR + r"\**\*.csv", recursive=True))
print(f"Found {len(files)} CSV files")

parts = []
for f in files:
    df = pd.read_csv(f, encoding="latin-1", low_memory=False)
    df.columns = df.columns.str.strip()
    print(f"  {f.split(chr(92))[-1]:<60} {len(df):>9,} rows")
    parts.append(df)

df = pd.concat(parts, ignore_index=True)
del parts
print(f"\nTotal rows: {len(df):,}   columns: {df.shape[1]}")

# 1) drop the duplicated column
if "Fwd Header Length.1" in df.columns:
    df = df.drop(columns=["Fwd Header Length.1"])

# 2) clean labels and group attacks into families
lab = df["Label"].astype(str).str.strip()
def group(l):
    if l == "BENIGN":                return "BENIGN"
    if l == "DDoS":                  return "DDoS"
    if l.startswith("DoS"):          return "DoS"
    if l == "PortScan":              return "PortScan"
    if l in ("FTP-Patator", "SSH-Patator"): return "BruteForce"
    if "Web Attack" in l:            return "WebAttack"
    if l == "Bot":                   return "Bot"
    return "DROP"                    # Heartbleed / Infiltration: too few samples
df["Label"] = lab.map(group)

# 3) numbers only, fix Infinity / NaN
feat_cols = [c for c in df.columns if c != "Label"]
df[feat_cols] = df[feat_cols].apply(pd.to_numeric, errors="coerce")
df[feat_cols] = df[feat_cols].replace([np.inf, -np.inf], np.nan)
before = len(df)
df = df.dropna()
print(f"Removed rows with NaN/Infinity: {before - len(df):,}")

# 4) remove exact duplicates and the tiny classes
before = len(df)
df = df.drop_duplicates()
print(f"Removed duplicate rows: {before - len(df):,}")
df = df[df["Label"] != "DROP"]

# 5) smaller memory footprint
df[feat_cols] = df[feat_cols].astype("float32")

print(f"\nClean rows: {len(df):,}   features: {len(feat_cols)}")
print("\nClass distribution:")
counts = df["Label"].value_counts()
for k, v in counts.items():
    print(f"  {k:<12} {v:>10,}   ({v / len(df) * 100:5.2f}%)")

df.to_pickle(OUT_FILE)
print(f"\nSaved clean dataset -> {OUT_FILE}")
