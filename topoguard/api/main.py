#!/usr/bin/env python3
"""
TopoGuard-SDN — FastAPI Backend Server (Stage 4)
------------------------------------------------
Exposes REST endpoints consumed by the React TopoGuard-SDN dashboard:
  - GET  /api/health
  - GET  /api/topology
  - GET  /api/flows
  - GET  /api/alerts
  - POST /api/predict
  - POST /api/mitigate

Automatically uses the live Ryu controller + trained PyTorch Geometric model
when available, and seamlessly falls back to Simulation Mode when Mininet/Ryu
or model artifacts are not running so the dashboard remains fully functional.

Run:
  uvicorn api.main:app --host 0.0.0.0 --port 8000 --reload
"""

import base64
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from api.schemas import (
    Alert,
    ExperimentRunDetail,
    ExperimentRunRequest,
    ExperimentRunSummary,
    FeatureImportance,
    Flow,
    HealthResponse,
    Host,
    MitigateRequest,
    MitigationAction,
    PredictRequest,
    PredictResponse,
    SuspiciousSource,
    Switch,
    TopologyResponse,
)
from experiments.run_evaluation import run_stage_c_evaluation
from experiments.run_experiments import load_yaml_config, run_experiment
from ml.trust import compute_trust_report, load_observed_bindings
from ryu_app.mitigation import MitigationSafetyError, RyuMitigationController

PROTOCOL_NAMES: Dict[int, str] = {1: "ICMP", 6: "TCP", 17: "UDP"}

try:
    import joblib
    import pandas as pd
    import torch
    from ml.explain import PROTOCOL_NAMES as _ML_PROTO_NAMES, explain_window_prediction
    from ml.graph_builder import (
        EDGE_FEATURE_DIM,
        NODE_FEATURE_DIM,
        build_window_graph,
        load_topology_meta as _ml_load_topology_meta,
    )
    from ml.models import TopoGuardGAT

    PROTOCOL_NAMES = _ML_PROTO_NAMES
    ML_AVAILABLE = True
except ImportError:
    joblib = None  # type: ignore[assignment]
    pd = None  # type: ignore[assignment]
    torch = None  # type: ignore[assignment]
    explain_window_prediction = None  # type: ignore[assignment]
    build_window_graph = None  # type: ignore[assignment]
    TopoGuardGAT = None  # type: ignore[assignment]
    _ml_load_topology_meta = None
    NODE_FEATURE_DIM = 8
    EDGE_FEATURE_DIM = 8
    ML_AVAILABLE = False


def load_topology_meta(meta_path: Path) -> dict:
    """Load Mininet-exported topology metadata, falling back to default 3-switch layout."""
    if _ml_load_topology_meta is not None:
        return _ml_load_topology_meta(meta_path)
    if meta_path.exists():
        with open(meta_path, "r", encoding="utf-8") as f:
            return json.load(f)

    hosts = [
        {
            "id": f"h{i}",
            "ip": f"10.0.0.{i}",
            "mac": f"00:00:00:00:00:{i:02x}",
            "switch_id": "s2" if i <= 5 else "s3",
            "switch_port": (i + 1) if i <= 5 else (i - 4),
            "role": "victim" if i == 9 else "host",
        }
        for i in range(1, 10)
    ]
    switches = [
        {"id": "s1", "dpid": "0000000000000001", "dpid_int": 1},
        {"id": "s2", "dpid": "0000000000000002", "dpid_int": 2},
        {"id": "s3", "dpid": "0000000000000003", "dpid_int": 3},
    ]
    links = [
        {"source": "s1", "target": "s2"},
        {"source": "s1", "target": "s3"},
    ] + [{"source": h["id"], "target": h["switch_id"]} for h in hosts]

    return {
        "topology": "standard",
        "controller": {"ip": "127.0.0.1", "port": 6653},
        "victim_host": "h9",
        "victim_ip": "10.0.0.9",
        "switches": switches,
        "hosts": hosts,
        "links": links,
    }


PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROJECT_ROOT / "config.yaml"
DATA_DIR = PROJECT_ROOT / "data"
ARTIFACTS_DIR = DATA_DIR / "artifacts"


def load_config() -> dict:
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    return {}


CONFIG = load_config()
API_CFG = CONFIG.get("api", {})
DET_CFG = CONFIG.get("detection", {})
MON_CFG = CONFIG.get("monitoring", {})

app = FastAPI(
    title="TopoGuard-SDN Security API",
    description="Topology-Aware Robust GNN Detection, Source Localization & OpenFlow Mitigation Backend",
    version="1.0.0",
)

# Explicit CORS allowlist from config.yaml + optional CORS_ORIGINS env var
allowed_origins = list(
    API_CFG.get(
        "cors_origins",
        ["http://localhost:3000", "http://127.0.0.1:3000", "http://localhost:5173"],
    )
)
extra_origins = os.environ.get("CORS_ORIGINS", "")
for origin in extra_origins.split(","):
    cleaned = origin.strip().rstrip("/")
    if cleaned and cleaned not in allowed_origins:
        allowed_origins.append(cleaned)

cors_origin_regex = os.environ.get(
    "CORS_ORIGIN_REGEX", r"^https://[a-zA-Z0-9-]+\.vercel\.app$"
).strip() or None

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_origin_regex=cors_origin_regex,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "Accept"],
)


class BackendState:
    """Holds loaded ML artifacts, Ryu client, and in-memory alert/mitigation history."""

    def __init__(self) -> None:
        self.device = (
            torch.device("cuda" if torch.cuda.is_available() else "cpu")
            if ML_AVAILABLE and torch is not None
            else None
        )
        self.ryu = RyuMitigationController(CONFIG)
        self.model: Optional[Any] = None
        self.model_file: Optional[str] = None
        self.scaler = None
        self.alerts: List[Alert] = []
        self.mitigations: List[MitigationAction] = []
        self.blocked_ips: set = set()
        self.rate_limited_ips: set = set()
        self._load_ml_artifacts()

    def _load_ml_artifacts(self) -> None:
        if not ML_AVAILABLE or torch is None or TopoGuardGAT is None:
            return
        scaler_path = ARTIFACTS_DIR / "scaler.joblib"
        # Prefer adversarially hardened model if Stage 5 training has been run
        robust_path = ARTIFACTS_DIR / "best_gnn_robust.pt"
        base_path = ARTIFACTS_DIR / "best_gnn.pt"
        chosen = robust_path if robust_path.exists() else base_path

        if scaler_path.exists() and joblib is not None:
            try:
                self.scaler = joblib.load(scaler_path)
            except Exception:
                self.scaler = None

        if chosen.exists():
            try:
                ckpt = torch.load(chosen, map_location=self.device, weights_only=True)
                model = TopoGuardGAT(
                    ckpt.get("node_in_dim", NODE_FEATURE_DIM),
                    ckpt.get("edge_in_dim", EDGE_FEATURE_DIM),
                )
                model.load_state_dict(ckpt["state_dict"])
                model.to(self.device)
                model.eval()
                self.model = model
                self.model_file = chosen.name
            except Exception:
                self.model = None
                self.model_file = None

    def get_topology_meta(self) -> dict:
        meta_path = PROJECT_ROOT / MON_CFG.get("topology_meta_json", "data/topology_meta.json")
        return load_topology_meta(meta_path)

    def get_live_flow_rows(self) -> List[dict]:
        live_json = DATA_DIR / "live_flows.json"
        if live_json.exists():
            try:
                rows = json.loads(live_json.read_text(encoding="utf-8"))
                if isinstance(rows, list):
                    return [
                        r
                        for r in rows
                        if r.get("src_ip") != "0.0.0.0" and r.get("dst_ip") != "0.0.0.0"
                    ]
            except Exception:
                pass
        return []

    def get_live_flows_df(self) -> Any:
        if not ML_AVAILABLE or pd is None:
            return None
        rows = self.get_live_flow_rows()
        if not rows:
            return pd.DataFrame()
        try:
            df = pd.DataFrame(rows)
            df = df.drop(columns=["fan_in_count"], errors="ignore")
            fan_in = (
                df.groupby(["window_id", "dst_ip"])["src_ip"]
                .nunique()
                .reset_index(name="fan_in_count")
            )
            df = df.merge(fan_in, on=["window_id", "dst_ip"], how="left")
            df["fan_in_count"] = df["fan_in_count"].fillna(1.0)
            return df
        except Exception:
            return pd.DataFrame()


STATE = BackendState()


def classify_risk_tier(risk_score: float) -> tuple[str, str]:
    low_max = float(DET_CFG.get("low_risk_max", 39))
    med_max = float(DET_CFG.get("medium_risk_max", 69))
    if risk_score <= low_max:
        return "Low", "monitor"
    if risk_score <= med_max:
        return "Medium", "rate_limit"
    return "High", "block"


def _simulated_flows(topo_meta: dict) -> List[Flow]:
    """Fallback simulated baseline flows when Mininet/Ryu is not running."""
    now = time.strftime("%H:%M:%S")
    victim_ip = topo_meta.get("victim_ip", "10.0.0.9")
    hosts = [h for h in topo_meta.get("hosts", []) if h["ip"] != victim_ip][:6]
    flows: List[Flow] = []
    for idx, h in enumerate(hosts):
        if h["ip"] in STATE.blocked_ips:
            pps = 0.0
        elif h["ip"] in STATE.rate_limited_ips:
            pps = round(random.uniform(40.0, 85.0), 1)
        else:
            pps = round(random.uniform(60.0, 155.0), 1)
        flows.append(
            Flow(
                id=f"sim-fl-{idx + 1}",
                source_ip=h["ip"],
                dest_ip=victim_ip,
                switch_id=h["switch_id"],
                protocol=random.choice(["TCP", "UDP", "ICMP"]),
                packets_per_sec=pps,
                bytes_per_sec=round(pps * random.uniform(500, 780), 1),
                duration_sec=round(random.uniform(3.0, 24.0), 1),
                inter_arrival_ms=round(1000.0 / max(pps, 1.0), 2),
                prediction="Normal",
                confidence=round(random.uniform(94.0, 99.1), 1),
                timestamp=now,
            )
        )
    return flows


# ---------- REST Endpoints ----------


@app.get("/")
def root() -> dict:
    return {
        "service": "TopoGuard-SDN Security API",
        "status": "ok",
        "ml_available": ML_AVAILABLE,
        "endpoints": [
            "/api/health",
            "/api/topology",
            "/api/flows",
            "/api/alerts",
            "/api/predict",
            "/api/mitigate",
        ],
    }


@app.get("/api/health", response_model=HealthResponse)
def get_health() -> HealthResponse:
    ryu_ok, dpids = STATE.ryu.check_ryu_health()
    live_rows = STATE.get_live_flow_rows()
    is_live = ryu_ok and STATE.model is not None
    return HealthResponse(
        status="ok" if is_live else "degraded",
        mode="live" if is_live else "simulation",
        ryu_connected=ryu_ok,
        switches_online=[int(d) for d in dpids],
        model_loaded=STATE.model is not None,
        model_file=STATE.model_file,
        active_flow_count=len(live_rows),
        whitelist_size=len(STATE.ryu.whitelist),
    )


@app.get("/api/topology", response_model=TopologyResponse)
def get_topology() -> TopologyResponse:
    ryu_ok, _ = STATE.ryu.check_ryu_health()
    topo_meta = STATE.get_topology_meta()
    bindings = load_observed_bindings(DATA_DIR / "observed_bindings.json")
    _, trust_reports = compute_trust_report(topo_meta, bindings)
    trust_by_ip = {r["ip"]: r for r in trust_reports}

    switches = [
        Switch(
            id=sw["id"],
            name=f"Switch {sw['id']}",
            dpid=str(sw.get("dpid", "0000000000000001")),
            active_ports=len(sw.get("ports", [])) or 4,
            status="normal",
        )
        for sw in topo_meta.get("switches", [])
    ]

    hosts = []
    for h in topo_meta.get("hosts", []):
        ip = h["ip"]
        tr = trust_by_ip.get(ip, {})
        status = "normal"
        if ip in STATE.blocked_ips:
            status = "blocked"
        elif ip in STATE.rate_limited_ips:
            status = "rate-limited"
        elif tr.get("spoofing_detected"):
            status = "suspicious"

        hosts.append(
            Host(
                id=h["id"],
                name=h["id"],
                role=h.get("role", "host"),
                ip=ip,
                mac=str(tr.get("observed_mac") or h["mac"]),
                expected_mac=h["mac"],
                switch_id=str(tr.get("observed_switch") or h["switch_id"]),
                switch_port=int(tr.get("observed_port") or h.get("switch_port", 1)),
                expected_switch_port=int(h.get("switch_port", 1)),
                trust_score=float(tr.get("trust_score", 100.0)),
                status=status,
                spoofing_detected=bool(tr.get("spoofing_detected", False)),
                spoofing_reason="; ".join(tr.get("reasons", [])) or None,
            )
        )

    return TopologyResponse(
        mode="live" if ryu_ok else "simulation",
        controller=topo_meta.get("controller", {"ip": "127.0.0.1", "port": 6653}),
        switches=switches,
        hosts=hosts,
        links=topo_meta.get("links", []),
    )


@app.get("/api/flows", response_model=List[Flow])
def get_flows() -> List[Flow]:
    live_rows = STATE.get_live_flow_rows()
    topo_meta = STATE.get_topology_meta()

    if not live_rows:
        return _simulated_flows(topo_meta)

    now = time.strftime("%H:%M:%S")
    flows: List[Flow] = []
    for idx, row in enumerate(live_rows[-100:]):
        proto_num = int(row.get("protocol", 6))
        proto = PROTOCOL_NAMES.get(proto_num, f"IP-{proto_num}")
        flows.append(
            Flow(
                id=f"fl-{int(row.get('window_id', 1))}-{idx}",
                source_ip=str(row.get("src_ip", "0.0.0.0")),
                dest_ip=str(row.get("dst_ip", "0.0.0.0")),
                switch_id=f"s{int(row.get('dpid', 1))}",
                protocol=proto,
                packets_per_sec=round(float(row.get("packets_per_sec", 0.0)), 2),
                bytes_per_sec=round(float(row.get("bytes_per_sec", 0.0)), 2),
                duration_sec=round(float(row.get("duration_sec", 0.0)), 2),
                inter_arrival_ms=round(float(row.get("inter_arrival_ms", 0.0)), 2),
                prediction="DDoS" if int(row.get("label", 0)) == 1 else "Normal",
                confidence=95.0,
                timestamp=now,
            )
        )
    return flows


@app.get("/api/alerts", response_model=List[Alert])
def get_alerts() -> List[Alert]:
    return STATE.alerts[:50]


@app.post("/api/predict", response_model=PredictResponse)
def predict_window(req: Optional[PredictRequest] = None) -> PredictResponse:
    topo_meta = STATE.get_topology_meta()
    bindings = load_observed_bindings(DATA_DIR / "observed_bindings.json")
    trust_norm, trust_reports = compute_trust_report(topo_meta, bindings)
    trust_scores_pct = {r["ip"]: float(r["trust_score"]) for r in trust_reports}

    # Resolve input flows: explicit request payload -> live Ryu CSV/JSON -> simulation fallback
    win_df = None
    if ML_AVAILABLE and pd is not None:
        if req and req.flows:
            rows = [
                {
                    "window_id": 1,
                    "dpid": f.dpid,
                    "in_port": f.in_port,
                    "src_ip": f.src_ip,
                    "dst_ip": f.dst_ip,
                    "protocol": f.protocol,
                    "packet_count": f.packet_count,
                    "byte_count": f.byte_count,
                    "duration_sec": f.duration_sec,
                    "packets_per_sec": f.packets_per_sec,
                    "bytes_per_sec": f.bytes_per_sec,
                    "inter_arrival_ms": f.inter_arrival_ms,
                    "label": 0,
                }
                for f in req.flows
            ]
            win_df = pd.DataFrame(rows)
            fan_in = win_df.groupby("dst_ip")["src_ip"].nunique().reset_index(name="fan_in_count")
            win_df = win_df.merge(fan_in, on="dst_ip", how="left")
        else:
            win_df = STATE.get_live_flows_df()

    # Live GNN Inference Path
    if (
        ML_AVAILABLE
        and STATE.model is not None
        and win_df is not None
        and not win_df.empty
        and build_window_graph is not None
        and explain_window_prediction is not None
    ):
        graph = build_window_graph(win_df, topo_meta, scaler=STATE.scaler, trust_scores=trust_norm)
        result = explain_window_prediction(
            STATE.model,
            graph,
            trust_scores=trust_norm,
            device=STATE.device,
        )
        tier, rec_action = classify_risk_tier(result["risk_score"])

        if result["prediction"] == "DDoS" and result["top_suspicious_sources"]:
            lead = result["top_suspicious_sources"][0]
            sev = "Critical" if result["risk_score"] >= 85 else ("High" if result["risk_score"] >= 70 else "Medium")
            alert = Alert(
                id=f"ALT-{uuid.uuid4().hex[:6].upper()}",
                timestamp=time.strftime("%H:%M:%S"),
                severity=sev,
                attack_type="GNN-Detected SDN Traffic Anomaly",
                source_ip=lead["source_ip"],
                target_ip=result["target_host"] or topo_meta.get("victim_ip", "10.0.0.9"),
                protocol="TCP/UDP",
                risk_score=result["risk_score"],
                trust_score=lead["trust_score"],
                explanation=result["explanation"],
                feature_importances=[FeatureImportance(**f) for f in result["top_features"]],
                recommended_action=rec_action,
                status="Pending Approval",
            )
            STATE.alerts.insert(0, alert)
            STATE.alerts = STATE.alerts[:50]

        return PredictResponse(
            mode="live",
            risk_score=result["risk_score"],
            prediction=result["prediction"],
            confidence=result["confidence"],
            risk_tier=tier,
            recommended_action=rec_action,
            top_suspicious_sources=[SuspiciousSource(**s) for s in result["top_suspicious_sources"]],
            target_host=result["target_host"],
            top_features=[FeatureImportance(**f) for f in result["top_features"]],
            human_readable_explanation=result["explanation"],
            trust_scores=trust_scores_pct,
        )

    # Simulation Mode Fallback (when Mininet/Ryu or trained model file is not yet available)
    if not API_CFG.get("simulation_fallback", True):
        raise HTTPException(
            status_code=503,
            detail="Live model or flow telemetry unavailable and simulation_fallback is disabled.",
        )

    sim_risk = round(random.uniform(9.0, 18.0), 1)
    tier, rec_action = classify_risk_tier(sim_risk)
    return PredictResponse(
        mode="simulation",
        risk_score=sim_risk,
        prediction="Normal",
        confidence=round(100.0 - sim_risk, 1),
        risk_tier=tier,
        recommended_action=rec_action,
        top_suspicious_sources=[],
        target_host=None,
        top_features=[
            FeatureImportance(feature="Packet Rate", importance=32.0, value_label="112 pps"),
            FeatureImportance(feature="Byte Rate", importance=24.0, value_label="78 KB/s"),
            FeatureImportance(feature="Inter-Arrival Time", importance=18.0, value_label="9.2 ms"),
        ],
        human_readable_explanation=(
            "Simulation Mode fallback active (Ryu monitor or trained model artifact not loaded). "
            "Baseline simulated traffic is within normal bounds."
        ),
        trust_scores=trust_scores_pct,
    )


@app.post("/api/mitigate", response_model=MitigationAction)
def mitigate_traffic(req: MitigateRequest) -> MitigationAction:
    # 1. Enforce risk-tiered approval gate
    if req.action in ("rate_limit", "block") and not req.approved:
        raise HTTPException(
            status_code=400,
            detail=f"Action '{req.action}' requires explicit administrator approval (approved=true).",
        )

    # 2. Enforce whitelist & subnet safety boundary (never block controller, victim, or whitelist)
    try:
        STATE.ryu.validate_target_ip(req.source_ip, req.action)
    except MitigationSafetyError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    topo_meta = STATE.get_topology_meta()
    host_lookup = {h["ip"]: h for h in topo_meta.get("hosts", [])}
    host_info = host_lookup.get(req.source_ip, {})
    sw_match = re.search(r"\d+", str(host_info.get("switch_id", "s2")))
    inferred_dpid = int(sw_match.group(0)) if sw_match else 2
    dpid = req.switch_dpid or inferred_dpid
    target_ip = req.target_ip or topo_meta.get("victim_ip", "10.0.0.9")
    hard_timeout = req.hard_timeout_sec or STATE.ryu.default_hard_timeout

    ryu_connected, _ = STATE.ryu.check_ryu_health()
    before_pps = STATE.ryu.measure_victim_pps(victim_ip=target_ip, sample_sec=1.0) if ryu_connected else 420.0

    # 3. Execute OpenFlow 1.3 rule via Ryu REST (or record simulated enforcement if Ryu offline)
    if req.action == "monitor":
        res = STATE.ryu.install_monitor_rule(dpid, req.source_ip, target_ip, hard_timeout)
    elif req.action == "rate_limit":
        res = STATE.ryu.install_rate_limit_rule(
            dpid, req.source_ip, target_ip, req.rate_limit_kbps, hard_timeout=hard_timeout
        )
        STATE.rate_limited_ips.add(req.source_ip)
    elif req.action == "block":
        res = STATE.ryu.install_drop_rule(dpid, req.source_ip, target_ip, hard_timeout)
        STATE.blocked_ips.add(req.source_ip)
        STATE.rate_limited_ips.discard(req.source_ip)
    else:  # release
        res = STATE.ryu.remove_rule(dpid, req.source_ip)
        STATE.blocked_ips.discard(req.source_ip)
        STATE.rate_limited_ips.discard(req.source_ip)

    # 4. Closed-loop verification: confirm whether traffic to victim dropped
    if ryu_connected and res["ok"] and req.action in ("block", "rate_limit"):
        ver = STATE.ryu.verify_mitigation_effect(before_pps=before_pps or 0.0, victim_ip=target_ip, wait_sec=3)
        status = "Verified" if ver["verified"] else "Executed"
        after_pps = ver["after_pps"]
        ver_note = ver["reason"]
        mode = "live"
    elif ryu_connected and res["ok"]:
        status = "Executed"
        after_pps = before_pps
        ver_note = res["message"]
        mode = "live"
    else:
        # Clean simulation fallback when Ryu is not connected
        status = "Verified" if req.action in ("block", "rate_limit", "release") else "Approved"
        after_pps = 0.0 if req.action == "block" else (95.0 if req.action == "rate_limit" else 120.0)
        ver_note = f"Simulation Mode fallback ({res['message']})"
        mode = "simulation"

    record = MitigationAction(
        id=f"MIT-{uuid.uuid4().hex[:6].upper()}",
        created_at=time.strftime("%H:%M:%S"),
        source_ip=req.source_ip,
        target_ip=target_ip,
        switch_dpid=dpid,
        action=req.action,
        approved=req.approved,
        hard_timeout_sec=hard_timeout,
        status=status,
        ryu_endpoint=res["endpoint"],
        ryu_payload=res["payload"],
        before_pps=before_pps,
        after_pps=after_pps,
        verification_note=ver_note,
        mode=mode,
    )
    STATE.mitigations.insert(0, record)
    STATE.mitigations = STATE.mitigations[:50]
    return record


# ---------- Stage D: Reproducible Experiment & Stage C Evaluation Routes ----------

_SAFE_RUN_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


def _get_runs_root() -> Path:
    runs_dir = DATA_DIR / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    return runs_dir


def _resolve_safe_run_dir(run_id: str) -> Path:
    if not _SAFE_RUN_ID_RE.fullmatch(run_id):
        raise HTTPException(status_code=400, detail="Invalid run_id format.")
    runs_root = _get_runs_root().resolve()
    candidate = (runs_root / run_id).resolve()
    if candidate.parent != runs_root or not candidate.is_dir():
        raise HTTPException(status_code=404, detail=f"Experiment run '{run_id}' not found.")
    return candidate


def _read_optional_json(path: Path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


@app.get("/api/experiments/runs", response_model=List[ExperimentRunSummary])
def list_experiment_runs() -> List[ExperimentRunSummary]:
    """List recorded Stage B/C experiment runs from `data/runs/` (newest first)."""
    runs_root = _get_runs_root()
    summaries: List[ExperimentRunSummary] = []

    for entry in sorted(runs_root.iterdir(), key=lambda p: p.name, reverse=True):
        if not entry.is_dir():
            continue
        manifest = _read_optional_json(entry / "manifest.json")
        if not manifest:
            continue
        eval_exists = (entry / "results" / "evaluation_summary.json").exists()
        topo_info = manifest.get("topology", {})
        summaries.append(
            ExperimentRunSummary(
                run_id=str(manifest.get("run_id", entry.name)),
                experiment_name=str(manifest.get("experiment_name", entry.name)),
                status=str(manifest.get("status", "unknown")),
                validation_status=str(manifest.get("validation_status", "UNKNOWN")),
                start_time_utc=str(manifest.get("start_time_utc", "")),
                duration_sec=float(manifest.get("duration_sec", 0.0)),
                seed=int(manifest.get("seed", 0)),
                topology_id=str(topo_info.get("id", "small")) if isinstance(topo_info, dict) else "small",
                dataset_source=str(manifest.get("dataset_source", "unknown")),
                total_records=int(manifest.get("total_records", 0)),
                data_provenance={
                    k: int(v) for k, v in (manifest.get("data_provenance") or {}).items()
                },
                has_evaluation=eval_exists,
            )
        )
    return summaries[:50]


@app.get("/api/experiments/runs/{run_id}", response_model=ExperimentRunDetail)
def get_experiment_run(run_id: str) -> ExperimentRunDetail:
    """Return manifest.json, validation_report.json, and Stage C evaluation_summary.json for a run."""
    run_dir = _resolve_safe_run_dir(run_id)
    manifest = _read_optional_json(run_dir / "manifest.json")
    if manifest is None:
        raise HTTPException(status_code=404, detail=f"manifest.json missing for run '{run_id}'.")
    validation = _read_optional_json(run_dir / "validation_report.json")
    evaluation = _read_optional_json(run_dir / "results" / "evaluation_summary.json")
    return ExperimentRunDetail(
        manifest=manifest,
        validation_report=validation,
        evaluation_summary=evaluation,
    )


@app.post("/api/experiments/run", response_model=ExperimentRunDetail)
def trigger_reproducible_experiment(req: ExperimentRunRequest) -> ExperimentRunDetail:
    """
    Execute a safe, offline Stage B synthetic feature-level experiment and optional
    Stage C baseline + robustness evaluation, returning the real saved artifacts.
    """
    cfg_file = PROJECT_ROOT / "experiments" / "configs" / f"{req.topology_id}.yaml"
    cfg = load_yaml_config(cfg_file)
    cfg["experiment"]["seed"] = int(req.seed)
    cfg["dataset"]["source"] = "synthetic"
    cfg["dataset"]["synthetic"]["enabled"] = True
    cfg["dataset"]["synthetic"]["num_windows"] = int(req.num_windows)
    cfg["dataset"]["benchmark"]["enabled"] = False
    cfg["traffic_collection"]["enabled"] = False

    manifest = run_experiment(cfg, project_root=PROJECT_ROOT, output_dir_override=_get_runs_root())
    run_dir = Path(manifest["run_directory"])
    validation = _read_optional_json(run_dir / "validation_report.json")

    evaluation: Optional[Dict[str, Any]] = None
    if req.run_stage_c and manifest.get("total_records", 0) > 0:
        clean_seeds = [int(s) for s in req.eval_seeds[:5]] or [int(req.seed)]
        evaluation = run_stage_c_evaluation(
            run_dir=run_dir,
            seeds=clean_seeds,
            gnn_epochs=12,
            run_robustness=True,
        )

    return ExperimentRunDetail(
        manifest=manifest,
        validation_report=validation,
        evaluation_summary=evaluation,
    )


# ---------- JWT Admin Authentication (parity with Express server.ts) ----------

_JWT_SECRET = (
    os.environ.get("JWT_SECRET", "").strip()
    if len(os.environ.get("JWT_SECRET", "").strip()) >= 16
    else secrets.token_hex(32)
)
_JWT_TTL_SECONDS = 60 * 60 * 4
_AUTH_USERNAME_RE = re.compile(r"^[a-zA-Z0-9@._-]+$")
_CLAIMED_ADMIN: Optional[Dict[str, str]] = None
_REVOKED_JTIS: set[str] = set()
_FAILED_LOGINS: Dict[str, Tuple[int, float]] = {}


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _sign_jwt(username: str) -> Tuple[str, Dict[str, Any]]:
    now = int(time.time())
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    payload: Dict[str, Any] = {
        "sub": username,
        "role": "SOC Administrator",
        "iat": now,
        "exp": now + _JWT_TTL_SECONDS,
        "jti": str(uuid.uuid4()),
    }
    body = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = _b64url_encode(
        hmac.new(_JWT_SECRET.encode("utf-8"), f"{header}.{body}".encode("utf-8"), hashlib.sha256).digest()
    )
    return f"{header}.{body}.{sig}", payload


def _verify_jwt(token: str) -> Optional[Dict[str, Any]]:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header, body, sig = parts
    expected = _b64url_encode(
        hmac.new(_JWT_SECRET.encode("utf-8"), f"{header}.{body}".encode("utf-8"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
        if not payload.get("sub") or int(payload.get("exp", 0)) <= int(time.time()):
            return None
        if payload.get("jti") in _REVOKED_JTIS:
            return None
        return payload
    except Exception:
        return None


def _hash_scrypt(password: str, salt: str) -> str:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64).hex()


def _has_env_admin() -> bool:
    return bool(os.environ.get("ADMIN_PASSWORD", "").strip())


def _env_admin_username() -> str:
    return os.environ.get("ADMIN_USERNAME", "admin").strip() or "admin"


def _extract_bearer(req: Request) -> Optional[str]:
    auth = req.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return None
    tok = auth[7:].strip()
    return tok or None


def _check_rate_limit(client_key: str) -> bool:
    now = time.time()
    entry = _FAILED_LOGINS.get(client_key)
    if not entry or now > entry[1]:
        return True
    return entry[0] < 10


def _record_failed_login(client_key: str) -> None:
    now = time.time()
    if len(_FAILED_LOGINS) > 500:
        for k, v in list(_FAILED_LOGINS.items()):
            if now > v[1]:
                _FAILED_LOGINS.pop(k, None)
    entry = _FAILED_LOGINS.get(client_key)
    if not entry or now > entry[1]:
        _FAILED_LOGINS[client_key] = (1, now + 60.0)
    else:
        _FAILED_LOGINS[client_key] = (entry[0] + 1, entry[1])


@app.get("/api/auth/status")
def auth_status() -> Dict[str, Any]:
    env_cfg = _has_env_admin()
    needs_setup = (not env_cfg) and (_CLAIMED_ADMIN is None)
    hint = _env_admin_username() if env_cfg else (_CLAIMED_ADMIN["username"] if _CLAIMED_ADMIN else "admin")
    return {"configuredViaEnv": env_cfg, "needsSetup": needs_setup, "usernameHint": hint}


@app.post("/api/auth/setup")
async def auth_setup(req: Request) -> JSONResponse:
    global _CLAIMED_ADMIN
    if _has_env_admin() or _CLAIMED_ADMIN is not None:
        return JSONResponse(
            status_code=409,
            content={"error": "Admin credentials are already configured. Sign in with your existing password."},
        )
    body = await req.json()
    raw_user = str(body.get("username", "")).strip()
    raw_pass = str(body.get("password", ""))
    if len(raw_user) < 3 or len(raw_user) > 32 or not _AUTH_USERNAME_RE.fullmatch(raw_user):
        return JSONResponse(
            status_code=400,
            content={"error": "Username must be 3-32 characters using letters, numbers, @, dots, underscores, or hyphens."},
        )
    if len(raw_pass) < 6 or len(raw_pass) > 128:
        return JSONResponse(status_code=400, content={"error": "Password must be at least 6 characters long."})

    salt = secrets.token_hex(16)
    _CLAIMED_ADMIN = {"username": raw_user, "salt": salt, "hashHex": _hash_scrypt(raw_pass, salt)}
    token, payload = _sign_jwt(raw_user)
    return JSONResponse(
        status_code=201,
        content={
            "token": token,
            "tokenType": "Bearer",
            "expiresIn": _JWT_TTL_SECONDS,
            "user": {"username": payload["sub"], "role": payload["role"], "exp": payload["exp"]},
        },
    )


@app.post("/api/auth/login")
async def auth_login(req: Request) -> JSONResponse:
    client_key = req.client.host if req.client else "unknown"
    if not _check_rate_limit(client_key):
        return JSONResponse(
            status_code=429,
            content={"error": "Too many failed sign-in attempts. Wait one minute and retry."},
        )
    body = await req.json()
    raw_user = str(body.get("username", "")).strip()
    raw_pass = str(body.get("password", ""))
    if not raw_user or not raw_pass:
        return JSONResponse(status_code=400, content={"error": "Username and password are required."})

    env_cfg = _has_env_admin()
    if not env_cfg and _CLAIMED_ADMIN is None:
        return JSONResponse(
            status_code=412,
            content={"error": "First-run admin setup is required before signing in.", "needsSetup": True},
        )

    valid = False
    resolved_user = raw_user
    if env_cfg:
        env_user = _env_admin_username()
        env_pass = os.environ.get("ADMIN_PASSWORD", "").strip()
        valid = hmac.compare_digest(raw_user, env_user) and hmac.compare_digest(raw_pass, env_pass)
        resolved_user = env_user
    elif _CLAIMED_ADMIN is not None:
        derived = _hash_scrypt(raw_pass, _CLAIMED_ADMIN["salt"])
        valid = hmac.compare_digest(raw_user, _CLAIMED_ADMIN["username"]) and hmac.compare_digest(
            derived, _CLAIMED_ADMIN["hashHex"]
        )
        resolved_user = _CLAIMED_ADMIN["username"]

    if not valid:
        _record_failed_login(client_key)
        return JSONResponse(status_code=401, content={"error": "Invalid username or password."})

    _FAILED_LOGINS.pop(client_key, None)
    token, payload = _sign_jwt(resolved_user)
    return JSONResponse(
        status_code=200,
        content={
            "token": token,
            "tokenType": "Bearer",
            "expiresIn": _JWT_TTL_SECONDS,
            "user": {"username": payload["sub"], "role": payload["role"], "exp": payload["exp"]},
        },
    )


@app.get("/api/auth/me")
def auth_me(req: Request) -> JSONResponse:
    token = _extract_bearer(req)
    if not token:
        return JSONResponse(status_code=401, content={"error": "Missing Authorization Bearer token."})
    payload = _verify_jwt(token)
    if not payload:
        return JSONResponse(status_code=401, content={"error": "Invalid or expired JWT session."})
    return JSONResponse(
        status_code=200,
        content={
            "authenticated": True,
            "user": {
                "username": payload["sub"],
                "role": payload["role"],
                "exp": payload["exp"],
                "jti": payload["jti"],
            },
        },
    )


@app.post("/api/auth/logout")
def auth_logout(req: Request) -> Dict[str, bool]:
    token = _extract_bearer(req)
    if token:
        payload = _verify_jwt(token)
        if payload and payload.get("jti"):
            _REVOKED_JTIS.add(str(payload["jti"]))
    return {"ok": True}
