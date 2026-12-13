import os
import sys
import csv
import time
import threading
from collections import defaultdict
import numpy as np
import joblib
import requests
from scapy.all import AsyncSniffer, IP, TCP, UDP, conf

sys.path.insert(0, r"C:\ids\ml")
from ml_policy import AlertPolicy

WINDOWS_IP = "192.168.56.1"
MODEL_FILE = r"C:\ids\ml\models\ids_model.joblib"
WEBHOOK_FILE = r"C:\Users\pc\webhook.txt"
FLOW_LOG = r"C:\ids\logs\ml_flows.csv"

ACTIVITY_TIMEOUT = 5.0
FLOW_TIMEOUT = 120.0
MIN_PACKETS = 2
BATCH_SECONDS = 30

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
ROBOT = "\U0001F916"
policy = AlertPolicy()

print("Loading model...")
bundle = joblib.load(MODEL_FILE)
model, FEATURES, CLASSES = bundle["model"], bundle["features"], bundle["classes"]
try:
    model.n_jobs = 1
except Exception:
    pass
print(f"Model: {bundle['name']}  |  classes: {', '.join(CLASSES)}")

with open(WEBHOOK_FILE, encoding="utf-8") as f:
    WEBHOOK_URL = f.read().strip()


class Flow:
    def __init__(self, src, dst, sport, dport, proto, ts):
        self.src, self.dst, self.sport, self.dport, self.proto = src, dst, sport, dport, proto
        self.first = self.last = ts
        self.all_ts, self.fwd_ts, self.bwd_ts = [], [], []
        self.fwd_len, self.bwd_len = [], []
        self.flags = {"S": 0, "F": 0, "R": 0, "P": 0, "A": 0}
        self.init_win_fwd = -1
        self.init_win_bwd = -1
        self.done = False
        self.last_sig = None

    def add(self, ts, is_fwd, plen, tcp, sig):
        if sig == self.last_sig:
            return
        self.last_sig = sig
        self.last = max(self.last, ts)
        self.all_ts.append(ts)
        (self.fwd_ts if is_fwd else self.bwd_ts).append(ts)
        (self.fwd_len if is_fwd else self.bwd_len).append(plen)
        if tcp is not None:
            fl = int(tcp.flags)
            if fl & SYN: self.flags["S"] += 1
            if fl & FIN: self.flags["F"] += 1
            if fl & RST: self.flags["R"] += 1
            if fl & PSH: self.flags["P"] += 1
            if fl & ACK: self.flags["A"] += 1
            if is_fwd and self.init_win_fwd == -1:
                self.init_win_fwd = tcp.window
            if not is_fwd and self.init_win_bwd == -1:
                self.init_win_bwd = tcp.window
            if fl & (FIN | RST):
                self.done = True

    def packets(self):
        return len(self.fwd_len) + len(self.bwd_len)

    def features(self):
        def st(a):
            if len(a) == 0:
                return 0.0, 0.0, 0.0, 0.0
            a = np.asarray(a, dtype=np.float64)
            std = a.std(ddof=1) if len(a) > 1 else 0.0
            return a.max(), a.min(), a.mean(), std

        def iat(ts):
            return np.diff(np.sort(np.asarray(ts, dtype=np.float64))) * 1e6

        dur = (self.last - self.first) * 1e6
        secs = dur / 1e6
        f_max, f_min, f_mean, f_std = st(self.fwd_len)
        b_max, b_min, b_mean, b_std = st(self.bwd_len)
        total_bytes = sum(self.fwd_len) + sum(self.bwd_len)
        fi, a_iat, b_iat = iat(self.all_ts), iat(self.fwd_ts), iat(self.bwd_ts)
        v = {
            "Destination Port": self.dport,
            "Flow Duration": dur,
            "Total Fwd Packets": len(self.fwd_len),
            "Total Backward Packets": len(self.bwd_len),
            "Total Length of Fwd Packets": sum(self.fwd_len),
            "Total Length of Bwd Packets": sum(self.bwd_len),
            "Fwd Packet Length Max": f_max, "Fwd Packet Length Min": f_min,
            "Fwd Packet Length Mean": f_mean, "Fwd Packet Length Std": f_std,
            "Bwd Packet Length Max": b_max, "Bwd Packet Length Min": b_min,
            "Bwd Packet Length Mean": b_mean, "Bwd Packet Length Std": b_std,
            "Flow Bytes/s": total_bytes / secs if secs > 0 else 0.0,
            "Flow Packets/s": self.packets() / secs if secs > 0 else 0.0,
            "Flow IAT Mean": fi.mean() if len(fi) else 0.0,
            "Flow IAT Std": fi.std(ddof=1) if len(fi) > 1 else 0.0,
            "Flow IAT Max": fi.max() if len(fi) else 0.0,
            "Flow IAT Min": fi.min() if len(fi) else 0.0,
            "Fwd IAT Mean": a_iat.mean() if len(a_iat) else 0.0,
            "Bwd IAT Mean": b_iat.mean() if len(b_iat) else 0.0,
            "SYN Flag Count": self.flags["S"], "FIN Flag Count": self.flags["F"],
            "RST Flag Count": self.flags["R"], "PSH Flag Count": self.flags["P"],
            "ACK Flag Count": self.flags["A"],
            "Init_Win_bytes_forward": self.init_win_fwd,
            "Init_Win_bytes_backward": self.init_win_bwd,
        }
        return [float(v[name]) for name in FEATURES]


flows = {}
finished = []
lock = threading.Lock()


def on_packet(pkt):
    if IP not in pkt:
        return
    ip = pkt[IP]
    if TCP in pkt:
        l4, proto = pkt[TCP], 6
        plen = max(len(pkt), 60) - 14 - ip.ihl * 4 - l4.dataofs * 4
        tcp = l4
    elif UDP in pkt:
        l4, proto = pkt[UDP], 17
        plen = max(len(pkt), 60) - 14 - ip.ihl * 4 - 8
        tcp = None
    else:
        return
    ts = float(pkt.time)
    kf = (ip.src, ip.dst, l4.sport, l4.dport,proto)
    kb = (ip.dst, ip.src, l4.dport, l4.sport, proto)
    with lock:
        if kf in flows:
            fl, key, is_fwd = flows[kf], kf, True
        elif kb in flows:
            fl, key, is_fwd = flows[kb], kb, False
        else:
            fl, key, is_fwd = Flow(*kf, ts), kf, True
            flows[kf] = fl
        sig = (round(ts, 6), ip.id, is_fwd, plen, int(l4.flags) if tcp is not None else 0)
        fl.add(ts, is_fwd, max(plen, 0), tcp, sig)
        if fl.done:
            finished.append(flows.pop(key))


new_log = not os.path.exists(FLOW_LOG)
log_f = open(FLOW_LOG, "a", newline="", encoding="utf-8")
log_w = csv.writer(log_f)
if new_log:
    log_w.writerow(["time", "src", "dst", "sport", "dport", "proto", "packets",
                    "prediction", "confidence"] + FEATURES)

pending = defaultdict(lambda: defaultdict(lambda: [0, 0.0]))
targets = defaultdict(set)
stats = {"flows": 0, "alerts": 0}


def post(payload):
    for _ in range(3):
        try:
            r = requests.post(WEBHOOK_URL, json=payload, timeout=10)
            if r.status_code == 429:
                time.sleep(float(r.json().get("retry_after", 2)))
                continue
            return
        except Exception as e:
            print("Discord error:", e)
            return


def flush():
    print(f"[ML] last {BATCH_SECONDS}s: {stats['flows']} flows classified, {stats['alerts']} alerts")
    stats["flows"] = stats["alerts"] = 0
    if not pending:
        return
    embeds = []
    for src, labels in list(pending.items())[:10]:
        lines, total = [], 0
        for label, (cnt, csum) in sorted(labels.items(), key=lambda x: -x[1][0]):
            lines.append(f"- **{label}**  x{cnt}  (avg confidence {csum / cnt:.0%})")
            total += cnt
        embeds.append({
            "title": f"{ROBOT} ML detection from {src}",
            "description": "\n".join(lines),
            "color": 0x9B59B6,
            "fields": [
                {"name": "Suspicious flows", "value": str(total), "inline": True},
                {"name": "Targets", "value": ", ".join(sorted(targets[src]))[:1000] or "-", "inline": False},
            ],
            "footer": {"text": f"Source: ML ({bundle['name']}) | last {BATCH_SECONDS}s | "
                               + time.strftime("%Y-%m-%d %H:%M:%S")},
        })
        print(f"[ML ALERT] {src}: " + ", ".join(f"{l} x{c[0]}" for l, c in labels.items()))
    # Discord is now sent by the dashboard server (notifier.py)
    pending.clear()
    targets.clear()


def exporter():
    last_flush = time.time()
    while True:
        time.sleep(1)
        now = time.time()
        with lock:
            ready = finished[:]
            finished.clear()
            for k in list(flows.keys()):
                fl = flows[k]
                if now - fl.last > ACTIVITY_TIMEOUT or fl.last - fl.first > FLOW_TIMEOUT:
                    ready.append(flows.pop(k))
        ready = [f for f in ready if f.packets() >= MIN_PACKETS]
        if ready:
            X = np.array([f.features() for f in ready], dtype=np.float32)
            proba = model.predict_proba(X)
            for fl, p, feats in zip(ready, proba, X):
                i = int(np.argmax(p))
                label, confv = CLASSES[i], float(p[i])
                stats["flows"] += 1
                log_w.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), fl.src, fl.dst, fl.sport, fl.dport,
                                fl.proto, fl.packets(), label, f"{confv:.3f}"] + [f"{x:.4f}" for x in feats])
                n = policy.decide(now, fl.src, label, confv)
                if n:
                    stats["alerts"] += n
                    entry = pending[fl.src][label]
                    entry[0] += n
                    entry[1] += confv * n
                    targets[fl.src].add(f"{fl.dst}:{fl.dport}")
            log_f.flush()
        if int(now) % 10 == 0:
            with open(r"C:\ids\logs\ml_heartbeat.txt", "w") as hb:
                hb.write(str(now))
        if now - last_flush >= BATCH_SECONDS:
            flush()
            last_flush = now


iface = next((i for i in conf.ifaces.values() if i.ip == WINDOWS_IP), None)
if iface is None:
    raise SystemExit("Couldn't find the network card for " + WINDOWS_IP)
print("Using card:", iface.description)
threading.Thread(target=exporter, daemon=True).start()
sniffer = AsyncSniffer(iface=iface, prn=on_packet, store=False, filter="tcp or udp")
sniffer.start()
print("ML IDS running... (Ctrl+C to stop)")
try:
    while True:
        time.sleep(0.5)
except KeyboardInterrupt:
    sniffer.stop()
    log_f.close()
    print("Stopped.")


