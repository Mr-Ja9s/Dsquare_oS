# TopoGuard-SDN — Complete Backend Setup & Run Guide (Stages 1–5)

Topology-Aware, Robust Graph Neural Network Security Framework for Software-Defined Networks  
Stack: Ubuntu 22.04 / WSL2 · Python 3.10 · Mininet · Ryu (OpenFlow 1.3) · PyTorch Geometric · FastAPI · React Dashboard

## Folder Structure

```text
topoguard/
  config.yaml                 # Thresholds, polling interval, controller ports, whitelist
  requirements.txt
  README.md
  mininet/
    topology.py               # 3 switches (s1-s3), 8 hosts (h1-h8), 1 server/victim (h9), alt 4-switch topo
    traffic_normal.py         # Mixed ping, iperf3, HTTP baseline traffic (10.0.0.0/24 only)
  ryu_app/
    monitor.py                # OpenFlow 1.3 learning switch + 3s flow-stats polling + CSV & binding logger
    mitigation.py             # Approval-gated drop, rate-limit (meter), monitor, delete + verification
  data/                       # Raw CSV flow telemetry, topology metadata, observed bindings, ML artifacts
  ml/
    preprocess.py             # Cleaning, fan-in engineering, leakage-free chronological train/val/test split
    graph_builder.py          # Dynamic PyG Data builder (hosts, switches, controller + flow/link edges)
    models.py                 # (a) Random Forest, (b) Plain 2-Layer GCN, (c) Robust TopoGuard-GATv2
    train.py                  # Train & evaluate on held-out future window (+ optional alt topology)
    explain.py                # Fast GAT attention/gradient attribution, source localization, optional SHAP
    trust.py                  # IP-MAC-switch-port consistency scoring & spoofing detection
    adversarial.py            # Offline PGD/mimicry/low-and-slow tensor robustness & adversarial training
    evaluate.py               # Consolidated evaluation report generator
  api/
    schemas.py                # Pydantic models matching React dashboard types
    main.py                   # FastAPI server (GET topology/flows/alerts/health, POST predict/mitigate)
```

---

## Stage 1 — Environment Setup & Mininet Verification

```bash
# 1. Install system packages and start Open vSwitch
sudo apt-get update
sudo apt-get install -y python3.10 python3.10-venv python3-pip \
  mininet openvswitch-switch openvswitch-common iperf3 curl net-tools iproute2
sudo service openvswitch-switch start

# 2. Create Python 3.10 virtual environment and install dependencies (local Mininet + Ryu + PyG)
cd topoguard
python3.10 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip "setuptools<68" wheel
pip install torch==2.2.2 --index-url https://download.pytorch.org/whl/cpu
pip install torch-geometric==2.5.3
pip install -r requirements.txt -r requirements-ml.txt
pip install --no-build-isolation -r requirements-sdn.txt
```

> **Cloud / Render.com Deployment (FastAPI Backend Only):** Set Root Directory to `topoguard`, Build Command to `pip install -r requirements.txt`, and Start Command to `uvicorn api.main:app --host 0.0.0.0 --port $PORT`. Legacy `ryu==4.34` and heavy ML packages are separated into `requirements-sdn.txt` and `requirements-ml.txt` so cloud deploys succeed cleanly on Python 3.11+.

Quick connectivity check (before Stage 2):
```bash
# Terminal 1
source .venv/bin/activate
ryu-manager ryu.app.simple_switch_13 --ofp-tcp-listen-port 6653

# Terminal 2
sudo python3 mininet/topology.py
# Inside mininet>: pingall
```

---

## Stage 2 — Ryu Monitor App with 3 s Flow-Stats Polling & CSV Logging

Start Ryu with **both** `ryu.app.ofctl_rest` (REST API on port 8080) and `ryu_app/monitor.py`:

```bash
# Terminal 1 (Controller + Flow Monitor)
cd topoguard
source .venv/bin/activate
ryu-manager ryu.app.ofctl_rest ryu_app/monitor.py \
  --ofp-tcp-listen-port 6653 --wsapi-port 8080
```

Launch Mininet in **Terminal 2**:
```bash
sudo mn -c
sudo python3 mininet/topology.py
```

Collect labeled normal windows (`label = 0`) and high-load / labeled anomaly windows (`label = 1`):
```bash
# Mark normal traffic collection
echo "0" > data/current_label.txt
```
Inside `mininet>`:
```text
mininet> h2 python3 mininet/traffic_normal.py --target 10.0.0.9 --duration 120 &
mininet> h3 python3 mininet/traffic_normal.py --target 10.0.0.9 --duration 120 &
mininet> h4 python3 mininet/traffic_normal.py --target 10.0.0.9 --duration 120 &
```

To test congestion / anomaly telemetry safely inside Mininet (or import labeled flows from public SDN datasets like **InSDN** / **CIC-DDoS2019** mapped to `data/flows_raw.csv` headers):
```bash
echo "1" > data/current_label.txt
# Example benign high-throughput stress test inside mininet>:
# mininet> h5 iperf3 -c 10.0.0.9 -t 30 -P 4 &
# After test window completes, return to normal label:
echo "0" > data/current_label.txt
```

Verify CSV output:
```bash
head -n 5 data/flows_raw.csv
wc -l data/flows_raw.csv
```

---

## Stage 3 — Preprocessing, PyG Graph Builder & Model Training

Run chronological (time-based, leakage-free) training and evaluation of Random Forest, Plain GCN, and Proposed TopoGuard-GATv2:

```bash
cd topoguard
source .venv/bin/activate

# Verify time-based split and scaler
python3 -m ml.preprocess

# Train all three models and evaluate on the held-out future time window
python3 -m ml.train --csv data/flows_raw.csv --meta data/topology_meta.json --epochs 35
```

Optional cross-topology evaluation (after collecting a separate CSV on `sudo python3 mininet/topology.py --topo alt`):
```bash
python3 -m ml.train --csv data/flows_raw.csv --alt-csv data/flows_alt_topo.csv --alt-meta data/topology_alt_meta.json
```

Artifacts saved under `data/artifacts/`:
- `scaler.joblib` (fitted on training split only)
- `rf_baseline.joblib`, `gcn_baseline.pt`, `best_gnn.pt`
- `eval_metrics.json` (real accuracy, precision, recall, F1, FPR, confusion matrix, latency)

---

## Stage 4 — FastAPI Backend & Connecting the React Dashboard

Start the FastAPI backend (works in **Live Mode** when Ryu + `best_gnn.pt` are active, and automatically falls back to **Simulation Mode** if Mininet/Ryu is stopped):

```bash
cd topoguard
source .venv/bin/activate
uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
```

Verify endpoints:
```bash
curl http://127.0.0.1:8000/api/health
curl http://127.0.0.1:8000/api/topology
curl http://127.0.0.1:8000/api/flows
curl -X POST http://127.0.0.1:8000/api/predict -H "Content-Type: application/json" -d '{}'
```

### Connecting the React Dashboard
1. In the root React project, add to `.env`:
   ```bash
   VITE_TOPOGUARD_API_URL=http://127.0.0.1:8000
   ```
2. Import the typed client from `src/services/apiClient.ts` (`topoGuardApi.getHealth()`, `getTopology()`, `getFlows()`, `getAlerts()`, `predict()`, `mitigate()`).
3. Ensure your dashboard origin (e.g., `http://localhost:3000`) is listed under `api.cors_origins` in `topoguard/config.yaml`.

---

## Stage 5 — Approval-Gated Mitigation, Trust Score & Adversarial Robustness

### 1. Test Approval-Gated OpenFlow Mitigation & Whitelist Protection

```bash
# Unapproved block (must be rejected with HTTP 400)
curl -X POST http://127.0.0.1:8000/api/mitigate \
  -H "Content-Type: application/json" \
  -d '{"action":"block","source_ip":"10.0.0.5","approved":false}'

# Attempting to block protected victim 10.0.0.9 (must be rejected with HTTP 403)
curl -X POST http://127.0.0.1:8000/api/mitigate \
  -H "Content-Type: application/json" \
  -d '{"action":"block","source_ip":"10.0.0.9","approved":true}'

# Approved block with 120s auto-expiry + closed-loop traffic-drop verification
curl -X POST http://127.0.0.1:8000/api/mitigate \
  -H "Content-Type: application/json" \
  -d '{"action":"block","source_ip":"10.0.0.5","approved":true,"hard_timeout_sec":120}'

# Release block early
curl -X POST http://127.0.0.1:8000/api/mitigate \
  -H "Content-Type: application/json" \
  -d '{"action":"release","source_ip":"10.0.0.5","approved":true}'
```

### 2. Run Adversarial Robustness Evaluation & Hardened Training

```bash
cd topoguard
source .venv/bin/activate
python3 -m ml.adversarial --csv data/flows_raw.csv --epsilon 0.25 --epochs 20
```

This evaluates clean vs PGD/mimicry/low-and-slow accuracy on real held-out test tensors and saves the hardened checkpoint to `data/artifacts/best_gnn_robust.pt` (automatically preferred by `api/main.py` on restart).

### 3. Run Consolidated Final Evaluation (with optional offline SHAP)

```bash
python3 -m ml.evaluate --csv data/flows_raw.csv --shap
```

---

## Reproducible Research & Evaluation Framework (Stages A–D)

The research evaluation framework strictly separates **Measured** (`real_telemetry`), **Benchmark-Derived** (`benchmark`), **Synthetic** (`synthetic`), and **Simulated** data across every manifest and report. No operational DDoS or packet-flooding tools are used.

### Stage A — Dataset Ingestion, Synthetic Features & Validation
- `ml/feature_mapping.py` — Canonical 23-column SDN + provenance schema.
- `ml/dataset_ingestion.py` — Ingests `cic_ids2017`, `cic_ddos2019`, `unsw_nb15`, `insdn`, and `ryu_monitor` CSVs while preserving original timestamps and ground-truth labels.
- `ml/synthetic_features.py` — Deterministic offline tabular feature generator across 5 controlled defensive patterns (`normal`, `high_volume`, `low_rate_distributed`, `suspicious_identity`, `unusual_traffic`).
- `ml/dataset_validator.py` — Audits schema, missing values, duplicates, types, label consistency, and provenance integrity.

### Stage B — Reproducible Experiment Runner (`experiments/run_experiments.py`)
```bash
cd topoguard

# Small 3-switch topology (seed=42)
python3 -m experiments.run_experiments --config experiments/configs/small.yaml --strict

# Medium 4-switch topology (seed=1042)
python3 -m experiments.run_experiments --config experiments/configs/medium.yaml --strict

# Authorized local benchmark dataset (CIC-IDS2017 / CIC-DDoS2019 / UNSW-NB15 / InSDN)
python3 -m experiments.run_experiments \
  --config experiments/configs/small.yaml \
  --source benchmark \
  --benchmark-input /path/to/dataset.csv \
  --benchmark-format cic_ids2017 \
  --strict

# Genuine benign Mininet + Ryu capture (Ubuntu/WSL2 with sudo + Ryu running)
sudo python3 -m experiments.run_experiments \
  --config experiments/configs/small.yaml \
  --source live_benign \
  --enable-live-collection \
  --strict
```

### Stage C — Multi-Seed Baselines, Ablations & Controlled Robustness (`experiments/run_evaluation.py`)
```bash
cd topoguard
python3 -m experiments.run_evaluation \
  --run-dir data/runs/<run_id> \
  --seeds 42 1042 2042
```
Evaluates `RuleBasedThreshold`, `LogisticRegression`, `TrustAwareLinear`, plus optional `RandomForest`, `PlainGCN`, `TopoGuardGAT_NoTrust` (ablation), and `TopoGuardGAT_Full` (when `requirements-ml.txt` + PyTorch/PyG are installed) on the exact same chronological 60/20/20 split, writing `evaluation_summary.json`, `comparison_table.csv`, and `comparison_report.md` into `<run_id>/results/`.

### Stage D — FastAPI & React Dashboard Ledger
- `GET /api/experiments/runs` — Lists saved Stage B/C runs from `data/runs/`.
- `GET /api/experiments/runs/{run_id}` — Returns `manifest.json`, `validation_report.json`, and `evaluation_summary.json`.
- `POST /api/experiments/run` — Triggers a safe offline Stage B + Stage C run and surfaces verified provenance, validation status, and multi-seed benchmarks in the React dashboard **Reports** tab.

### Automated Verification Suite
```bash
cd topoguard
python3 -m unittest discover -s tests -v
```

