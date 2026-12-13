import time
import threading
from collections import defaultdict
import requests

WEBHOOK_FILE = r"C:\Users\pc\webhook.txt"
BATCH_SECONDS = 30
DASHBOARD_URL = "http://127.0.0.1:8080"
START = time.time()

COLORS = {1: 0xE74C3C, 2: 0xE67E22, 3: 0xF1C40F}
SEV = {1: "High", 2: "Medium", 3: "Low"}
SIREN = "\U0001F6A8"

_lock = threading.Lock()
_pending = {}


def add(ts, source, attacker, target, attack, severity, conf, n, country, city):
    if ts < START - 60:
        return
    with _lock:
        a = _pending.setdefault(attacker, {"country": country, "city": city,
                                           "items": {}, "targets": defaultdict(set)})
        it = a["items"].setdefault((source, attack), [0, severity, 0.0])
        it[0] += n
        it[1] = min(it[1], severity)
        it[2] += conf * n
        if target and ":" in target:
            host, port = target.rsplit(":", 1)
            a["targets"][host].add(port)


def _targets_text(targets):
    parts = []
    for host, ports in sorted(targets.items()):
        ps = sorted(ports, key=lambda p: int(p) if p.isdigit() else 0)
        if len(ps) <= 5:
            parts.append(f"{host} (port {', '.join(ps)})")
        else:
            parts.append(f"{host} ({len(ps)} ports)")
    return "\n".join(parts)[:1000] or "-"


def _post(url, payload):
    for _ in range(3):
        try:
            r = requests.post(url, json=payload, timeout=10)
            if r.status_code == 429:
                time.sleep(float(r.json().get("retry_after", 2)))
                continue
            if r.status_code >= 400:
                print(f"[notifier] Discord error {r.status_code}: {r.text[:200]}")
            return
        except Exception as e:
            print("[notifier] Discord error:", e)
            return


def _flush():
    with _lock:
        data = dict(_pending)
        _pending.clear()
    if not data:
        return
    with open(WEBHOOK_FILE, encoding="utf-8") as f:
        url = f.read().strip()
    embeds = []
    for attacker, a in list(data.items())[:10]:
        items = sorted(a["items"].items(), key=lambda kv: (kv[1][1], -kv[1][0]))
        lines = []
        for (source, attack), (hits, sev, csum) in items[:12]:
            conf = f" ({csum / hits:.0%})" if source == "ML" else ""
            lines.append(f"`{source}` **{attack}**{conf}  x{hits}")
        if len(items) > 12:
            lines.append(f"... and {len(items) - 12} more attack types")
        worst = min(v[1] for v in a["items"].values())
        total = sum(v[0] for v in a["items"].values())
        engines = " + ".join(sorted({s for (s, _) in a["items"]}))
        loc = a["country"] + (f", {a['city']}" if a["city"] else "")
        embeds.append({
            "title": f"{SIREN} {SEV.get(worst, 'Low')} severity attack from {attacker}",
            "description": "\n".join(lines),
            "color": COLORS.get(worst, 0x95A5A6),
            "fields": [
                {"name": "Location", "value": loc or "Unknown", "inline": True},
                {"name": "Alerts", "value": str(total), "inline": True},
                {"name": "Detected by", "value": engines, "inline": True},
                {"name": "Targets", "value": _targets_text(a["targets"]), "inline": False},
            ],
            "footer": {"text": f"Hybrid IDS | last {BATCH_SECONDS}s | "
                               f"{time.strftime('%Y-%m-%d %H:%M:%S')} | {DASHBOARD_URL}"},
        })
        print(f"[notifier] sent summary for {attacker}: {total} alerts ({engines})")
    _post(url, {"embeds": embeds})


def _loop():
    while True:
        time.sleep(BATCH_SECONDS)
        try:
            _flush()
        except Exception as e:
            print("[notifier] error:", e)


def start():
    threading.Thread(target=_loop, daemon=True).start()
    print(f"Discord notifier: ON (one summary per attacker every {BATCH_SECONDS}s)")
