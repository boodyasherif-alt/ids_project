import os
import sys
import csv
import time

SESSIONS = r"C:\ids\ml\lab_sessions.csv"
LABELS = ["BENIGN", "BruteForce", "PortScan", "DoS", "DDoS", "WebAttack", "Bot"]


def load():
    if not os.path.exists(SESSIONS):
        return []
    # utf-8-sig tolerates a BOM (PowerShell Set-Content/Out-File adds one)
    with open(SESSIONS, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def save(rows):
    with open(SESSIONS, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["label", "start", "end", "note"])
        w.writeheader()
        w.writerows(rows)


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


rows = load()
cmd = sys.argv[1] if len(sys.argv) > 1 else "list"

if cmd == "start":
    if len(sys.argv) < 3 or sys.argv[2] not in LABELS:
        sys.exit("Usage: python mark.py start <" + "|".join(LABELS) + "> [note]")
    if rows and not rows[-1]["end"]:
        sys.exit(f"A session is still open ({rows[-1]['label']}). Run: python mark.py stop")
    note = " ".join(sys.argv[3:])
    rows.append({"label": sys.argv[2], "start": now(), "end": "", "note": note})
    save(rows)
    print(f"[START] {sys.argv[2]} at {rows[-1]['start']}  {note}")

elif cmd == "stop":
    if not rows or rows[-1]["end"]:
        sys.exit("No open session.")
    rows[-1]["end"] = now()
    save(rows)
    print(f"[STOP]  {rows[-1]['label']} at {rows[-1]['end']}")
    print("Wait ~10 seconds before starting the next session.")

else:
    print(f"{'#':<3} {'label':<11} {'start':<20} {'end':<20} note")
    for i, r in enumerate(rows, 1):
        print(f"{i:<3} {r['label']:<11} {r['start']:<20} {r['end'] or 'OPEN':<20} {r['note']}")


