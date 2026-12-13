# Hybrid Intrusion Detection System (IDS)

A hybrid, machine-learning + signature-based intrusion detection system that
monitors live network traffic, detects attacks in real time, and reports them to
a web dashboard and to Discord.

Graduation project — Ibrahim Mohamed Elamin.

---

## What it does

- **Captures live traffic** on the monitored host and reconstructs it into network
  *flows* (connections).
- **Detects attacks two independent ways at the same time (hybrid design):**
  - **Suricata** — a signature engine with ~53,000 rules (Emerging Threats +
    6 custom rules).
  - **Machine-learning engine** — a Random Forest model that classifies each live
    flow (BENIGN / PortScan / BruteForce / DoS / DDoS / WebAttack / Bot).
- **Groups raw alerts into incidents** (one attack = one row, not thousands).
- **Shows everything live** on a web dashboard, and **sends one summary alert per
  attacker to Discord**, including the attacker IP and geolocation.

The core idea: if one layer misses an attack, the other catches it — proven live
during testing.

---

## Architecture

```
            ┌─────────────┐
 live       │  Suricata   │── eve.json ──┐
 traffic ──►│ (signatures)│              │
            └─────────────┘              ▼
            ┌─────────────┐        ┌───────────┐     ┌──────────────┐
            │  ML engine  │── CSV ►│  Dashboard │────►│  SQLite DB   │
            │(RandomForest)│ flows  │   server  │     │ (incidents)  │
            └─────────────┘        └─────┬─────┘     └──────────────┘
                                         │  ├──► Web dashboard (127.0.0.1:8080)
                                         │  └──► Discord (notifier)
                                         └──► GeoIP lookup (attacker location)
```

The server never modifies the detectors — it only reads the log files they write,
so any part can restart without breaking the others.

---

## Folder layout

```
ids/
├── start_ids.bat          # one-click launcher (Suricata + ML + dashboard)
├── update_rules.ps1       # download/refresh Emerging Threats rules
├── rules/
│   ├── local.rules        # 6 custom Suricata rules
│   └── combined.rules     # local + Emerging Threats (generated, not in git)
├── ml/
│   ├── ml_ids.py          # live capture → flows → features → model → alerts
│   ├── ml_policy.py       # alert policy (temporal aggregation)
│   ├── prepare_data.py    # clean CIC-IDS2017 into a training set
│   ├── train.py           # train & compare RandomForest vs XGBoost (baseline)
│   ├── train_adapted.py   # domain adaptation: CIC + lab data → final model
│   ├── mark.py            # label lab recording sessions
│   ├── build_lab_dataset.py # join sessions with flow log → labeled lab data
│   ├── lab_sessions.csv   # recorded lab session labels
│   ├── models/            # trained models (.joblib, not in git — large)
│   ├── data/              # datasets (not in git — large)
│   └── reports/           # training reports, confusion matrices, charts
├── dashboard/
│   ├── server.py          # reads logs → incidents DB → REST API + UI
│   ├── notifier.py        # one Discord summary per attacker every 30s
│   └── index.html         # the live dashboard UI
└── logs/                  # runtime logs (not in git)
```

---

## How to run

**Requirements:** Windows, Python 3.x, Suricata, Npcap, and the Python packages
`scapy pandas numpy scikit-learn xgboost joblib requests`.

1. Double-click **`start_ids.bat`** (grant admin). It stops any old copies, then
   starts Suricata, the ML engine, and the dashboard server, and opens the
   dashboard at <http://127.0.0.1:8080>.
2. Discord alerts need a webhook URL saved in `webhook.txt` (kept out of git).

### Lab testing (attacker = Kali VM on a Host-Only network)

- Port scan:   `sudo nmap -sS 192.168.56.1`
- SSH brute force: `hydra -l user -P wordlist.txt ssh://192.168.56.1`
- DoS (Slowloris): `slowhttptest -c 300 -H -i 10 -r 100 -u http://192.168.56.1:8000 -l 45`

---

## Machine-learning approach (the core contribution)

1. **Trained** on CIC-IDS2017 (2.52M flows after cleaning; 29 features chosen so
   they can be computed identically from live traffic).
2. **Discovered the live gap:** a model with 0.96 Macro F1 on the dataset detected
   **0%** of live attacks (dataset shift). Diagnosed the cause by comparing feature
   values (Ethernet padding, a known CICFlowMeter flag-count bug, different
   environment).
3. **Domain adaptation:** recorded labeled traffic from the real test network and
   retrained (CIC + lab data). Live detection rose from 0% to:

| Attack (unseen live test) | Before | After |
|---|---|---|
| Port scan | 0% | ~99% |
| SSH / FTP brute force | 0% | ~93–100% |
| DoS (Slowloris) | 0% | 99.7% |

Macro F1 on the CIC-IDS2017 test set stayed **0.9614** (unchanged), i.e. adding
lab data did not hurt dataset performance.

### Alert policy (handling an inherent limit of flow-based detection)

A single flow alerts at ≥60% model confidence. Flows at 40–60% are weak evidence:
they only alert when ≥10 occur from the same source with the same label within
60 seconds (temporal aggregation). This suppresses isolated false positives — e.g.
one benign SSH login misclassified at 52% raises no alert — while bursts of attack
flows still do.

---

## Known limitations (stated honestly)

- A single host sees only traffic to/from itself. Whole-network coverage needs the
  IDS on the gateway or a mirrored switch port.
- Lab data is small and from one environment; each new network needs its own
  recording + retraining pass.
- The dashboard is local-only (no authentication yet).
