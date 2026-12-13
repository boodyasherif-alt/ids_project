import pandas as pd

LOG = r"C:\ids\logs\ml_flows.csv"
SESSIONS = r"C:\ids\ml\lab_sessions.csv"
OUT = r"C:\ids\ml\data\lab_flows.csv"
KALI = "192.168.56.101"
WINDOWS = "192.168.56.1"
EXPORT_DELAY = 10

log = pd.read_csv(LOG)
log["time"] = pd.to_datetime(log["time"])
sess = pd.read_csv(SESSIONS).dropna(subset=["end"])
sess["start"] = pd.to_datetime(sess["start"])
sess["end"] = pd.to_datetime(sess["end"])
sess["note"] = sess["note"].fillna("")

kali = log[(log["src"] == KALI) & (log["dst"] == WINDOWS) & (log["sport"] != 22)]

parts = []
print(f"{'#':<3} {'label':<11} {'flows':>5}  {'pred BENIGN':>11} {'pred attack':>11}  note")
for i, s in sess.reset_index(drop=True).iterrows():
    m = (kali["time"] >= s["start"]) & (kali["time"] <= s["end"] + pd.Timedelta(seconds=EXPORT_DELAY))
    chunk = kali[m].drop_duplicates(subset=["time", "sport", "dport"]).copy()
    chunk["Label"] = s["label"]
    chunk["session"] = i + 1
    chunk["note"] = s["note"]
    parts.append(chunk)
    nb = (chunk["prediction"] == "BENIGN").sum()
    print(f"{i + 1:<3} {s['label']:<11} {len(chunk):>5}  {nb:>11} {len(chunk) - nb:>11}  {s['note']}")

lab = pd.concat(parts, ignore_index=True)
lab.to_csv(OUT, index=False)
print(f"\nSaved -> {OUT}")
