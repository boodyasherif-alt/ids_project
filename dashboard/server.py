import os
import io
import sys
import csv
import json
import time
import sqlite3
import threading
import ipaddress
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import requests
sys.path.insert(0, r"C:\ids\ml")
from ml_policy import AlertPolicy
policy = AlertPolicy()
import notifier

BASE = r"C:\ids\dashboard"
DB_FILE = os.path.join(BASE, "ids.db")
HTML_FILE = os.path.join(BASE, "index.html")
EVE = r"C:\ids\logs\eve.json"
ML_LOG = r"C:\ids\logs\ml_flows.csv"

HOST, PORT = "127.0.0.1", 8080
PROTECTED = {"192.168.56.1"}      # our own machines (never the attacker)
ML_MIN_CONF = 0.60
INCIDENT_GAP = 60                 # same attacker + same attack within 60s = same incident
ML_SEVERITY = {"PortScan": 2}     # everything else from ML = 1 (high)
CHUNK = 4 * 1024 * 1024
IMPORT_HISTORY = "--history" in sys.argv

# ---------------- database ----------------
db_lock = threading.Lock()
conn = sqlite3.connect(DB_FILE, check_same_thread=False)
conn.execute("PRAGMA journal_mode=WAL")
conn.executescript("""
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    first_seen REAL, last_seen REAL, source TEXT, attacker TEXT, attack TEXT,
    category TEXT, severity INTEGER, count INTEGER, conf_sum REAL,
    targets TEXT, country TEXT, city TEXT);
CREATE INDEX IF NOT EXISTS idx_last ON incidents(last_seen);
CREATE TABLE IF NOT EXISTS per_minute (minute INTEGER, source TEXT, n INTEGER,
    PRIMARY KEY (minute, source));
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
""")
conn.commit()


def meta_get(key):
    with db_lock:
        r = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return int(r[0]) if r else None


def meta_set(key, value):
    with db_lock:
        conn.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, str(value)))
        conn.commit()


# ---------------- geo ----------------
geo_cache = {}


def geo(ip):
    if ip in geo_cache:
        return geo_cache[ip]
    res = ("Unknown", "")
    try:
        a = ipaddress.ip_address(ip)
        if a.is_private or a.is_loopback or a.is_link_local:
            res = ("Local network", "")
        else:
            r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,city", timeout=3).json()
            if r.get("status") == "success":
                res = (r.get("country", "Unknown"), r.get("city", ""))
    except Exception:
        pass
    geo_cache[ip] = res
    return res


# ---------------- recording ----------------
def record(ts, source, attacker, target, attack, category, severity, conf, n=1):
    if attacker in ("0.0.0.0", ""):
        return
    country, city = geo(attacker)
    with db_lock:
        row = conn.execute(
            "SELECT id, last_seen, targets FROM incidents WHERE source=? AND attacker=? AND attack=? "
            "ORDER BY last_seen DESC LIMIT 1", (source, attacker, attack)).fetchone()
        if row and ts - row[1] <= INCIDENT_GAP:
            targets = row[2].split(", ") if row[2] else []
            if target and target not in targets and len(targets) < 10:
                targets.append(target)
            conn.execute(
                "UPDATE incidents SET last_seen=MAX(last_seen, ?), count=count+?, conf_sum=conf_sum+?, "
                "severity=MIN(severity, ?), targets=? WHERE id=?",
                (ts, n, conf * n, severity, ", ".join(targets), row[0]))
        else:
            conn.execute(
                "INSERT INTO incidents (first_seen, last_seen, source, attacker, attack, category, severity, "
                "count, conf_sum, targets, country, city) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (ts, ts, source, attacker, attack, category, severity, n, conf * n, target, country, city))
        conn.execute(
            "INSERT INTO per_minute VALUES (?, ?, ?) ON CONFLICT(minute, source) DO UPDATE SET n = n + excluded.n",
            (int(ts // 60), source, n))
        notifier.add(ts, source, attacker, target, attack, severity, conf, n, country, city)
        conn.commit()


# ---------------- readers ----------------
def handle_eve(line):
    try:
        e = json.loads(line)
    except json.JSONDecodeError:
        return
    if e.get("event_type") != "alert":
        return
    a = e.get("alert", {})
    src, dst = e.get("src_ip", ""), e.get("dest_ip", "")
    if src in PROTECTED:            # rule matched on the response direction
        attacker, victim, port = dst, src, e.get("src_port", "")
    else:
        attacker, victim, port = src, dst, e.get("dest_port", "")
    try:
        ts = time.mktime(time.strptime(e["timestamp"][:19], "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        ts = time.time()
    record(ts, "Suricata", attacker, f"{victim}:{port}", a.get("signature", "Unknown"),
           a.get("category", ""), int(a.get("severity", 3)), 0.0)


ml_header = None


def handle_ml(line):
    global ml_header
    if line.startswith("time,"):
        ml_header = next(csv.reader([line]))
        return
    if ml_header is None:
        with open(ML_LOG, encoding="utf-8", errors="ignore") as f:
            ml_header = next(csv.reader(f))
    row = dict(zip(ml_header, next(csv.reader([line]))))
    pred = row.get("prediction", "BENIGN")
    try:
        conf = float(row.get("confidence", 0))
    except ValueError:
        return
    if pred == "BENIGN":
        return
    try:
        ts = time.mktime(time.strptime(row["time"], "%Y-%m-%d %H:%M:%S"))
    except Exception:
        ts = time.time()
    n = policy.decide(ts, row["src"], pred, conf)
    if not n:
        return
    record(ts, "ML", row["src"], f'{row["dst"]}:{row["dport"]}', pred, "ML detection",
           ML_SEVERITY.get(pred, 1), conf, n)


def tail(path, key, handler):
    offset = meta_get(key)
    while True:
        try:
            if not os.path.exists(path):
                time.sleep(3)
                continue
            size = os.path.getsize(path)
            if offset is None:
                offset = 0 if IMPORT_HISTORY else size
            if size < offset:           # file was recreated
                offset = 0
            if size > offset:
                with open(path, "rb") as f:
                    f.seek(offset)
                    data = f.read(CHUNK)
                nl = data.rfind(b"\n")
                if nl != -1:
                    chunk = data[:nl + 1]
                    offset += len(chunk)
                    for line in chunk.decode("utf-8", "ignore").splitlines():
                        if line.strip():
                            handler(line)
                    meta_set(key, offset)
                    continue        # more may be waiting
        except Exception as ex:
            print(f"[{key}] reader error: {ex}")
        time.sleep(1)


# ---------------- API ----------------
def query(sql, args=()):
    with db_lock:
        cur = conn.execute(sql, args)
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]


PROTO_NAME = {"6": "TCP", "17": "UDP", "1": "ICMP"}


def recent_connections(limit=100, ip=None):
    """Return the most recent flows from ml_flows.csv (ALL traffic, not just attacks)."""
    if not os.path.exists(ML_LOG):
        return []
    # read only the tail of the file for speed
    with open(ML_LOG, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - 400 * 1024))
        data = f.read().decode("utf-8", "ignore")
    lines = data.splitlines()
    hdr = ml_header
    if hdr is None:
        try:
            with open(ML_LOG, encoding="utf-8", errors="ignore") as f:
                hdr = next(csv.reader(f))
        except Exception:
            return []
    out = []
    for line in reversed(lines):
        if not line.strip() or line.startswith("time,"):
            continue
        try:
            row = dict(zip(hdr, next(csv.reader([line]))))
        except Exception:
            continue
        if "src" not in row or "prediction" not in row:
            continue
        if ip and ip not in (row.get("src"), row.get("dst")):
            continue
        out.append({
            "time": row.get("time"),
            "src": row.get("src"),
            "dst": row.get("dst"),
            "dport": row.get("dport"),
            "proto": PROTO_NAME.get(str(row.get("proto")), row.get("proto")),
            "packets": row.get("packets"),
            "prediction": row.get("prediction"),
            "confidence": row.get("confidence"),
        })
        if len(out) >= limit:
            break
    return out


def api(path, qs):
    hours = float(qs.get("hours", ["24"])[0])
    since = time.time() - hours * 3600
    if path == "/api/summary":
        totals = query("SELECT COUNT(*) AS incidents, COALESCE(SUM(count),0) AS alerts, "
                       "COUNT(DISTINCT attacker) AS attackers FROM incidents WHERE last_seen>=?", (since,))[0]
        now_min = int(time.time() // 60)
        tl = query("SELECT minute, source, n FROM per_minute WHERE minute>=?", (now_min - 59,))
        timeline = {"minutes": list(range(now_min - 59, now_min + 1)), "Suricata": [0] * 60, "ML": [0] * 60}
        for r in tl:
            if r["source"] in timeline:
                timeline[r["source"]][r["minute"] - (now_min - 59)] = r["n"]
        return {
            "totals": totals,
            "by_source": query("SELECT source, COUNT(*) AS incidents, SUM(count) AS alerts FROM incidents "
                               "WHERE last_seen>=? GROUP BY source", (since,)),
            "by_attack": query("SELECT attack, source, SUM(count) AS alerts FROM incidents WHERE last_seen>=? "
                               "GROUP BY attack, source ORDER BY alerts DESC LIMIT 10", (since,)),
            "by_severity": query("SELECT severity, COUNT(*) AS incidents FROM incidents WHERE last_seen>=? "
                                 "GROUP BY severity", (since,)),
            "timeline": timeline,
        }
    if path == "/api/incidents":
        limit = int(qs.get("limit", ["50"])[0])
        rows = query("SELECT * FROM incidents WHERE last_seen>=? ORDER BY last_seen DESC LIMIT ?", (since, limit))
        for r in rows:
            r["avg_conf"] = round(r["conf_sum"] / r["count"], 3) if r["source"] == "ML" else None
        return rows
    if path == "/api/attackers":
        return query("SELECT attacker, country, city, SUM(count) AS alerts, COUNT(*) AS incidents, "
                     "MAX(last_seen) AS last_seen, GROUP_CONCAT(DISTINCT attack) AS attacks "
                     "FROM incidents WHERE last_seen>=? GROUP BY attacker ORDER BY alerts DESC LIMIT 10", (since,))
    if path == "/api/connections":
        limit = int(qs.get("limit", ["120"])[0])
        ip = (qs.get("ip", [""])[0] or "").strip() or None
        return recent_connections(limit, ip)
    if path == "/api/health":
        out = {}
        for name, p in (("suricata", EVE), ("ml", r"C:\ids\logs\ml_heartbeat.txt")):
            out[name] = {"exists": os.path.exists(p),
                         "seconds_since_update": round(time.time() - os.path.getmtime(p)) if os.path.exists(p) else None}
        return out
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path.startswith("/api/"):
            try:
                data = api(u.path, parse_qs(u.query))
            except Exception as ex:
                return self.send(500, json.dumps({"error": str(ex)}).encode(), "application/json")
            if data is None:
                return self.send(404, b'{"error":"not found"}', "application/json")
            return self.send(200, json.dumps(data, default=str).encode(), "application/json")
        if u.path in ("/", "/index.html"):
            if os.path.exists(HTML_FILE):
                with open(HTML_FILE, "rb") as f:
                    return self.send(200, f.read(), "text/html; charset=utf-8")
            return self.send(200, b"Dashboard UI not installed yet. Try /api/summary", "text/plain")
        self.send(404, b"not found", "text/plain")


if __name__ == "__main__":
    threading.Thread(target=tail, args=(EVE, "eve_offset", handle_eve), daemon=True).start()
    threading.Thread(target=tail, args=(ML_LOG, "ml_offset", handle_ml), daemon=True).start()
    print(f"IDS server running -> http://{HOST}:{PORT}   (Ctrl+C to stop)")
    print("History import:", "ON" if IMPORT_HISTORY else "OFF (only new alerts)")
    notifier.start()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")



