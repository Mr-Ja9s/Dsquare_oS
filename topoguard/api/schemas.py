#!/usr/bin/env python3
"""
TopoGuard-SDN — Pydantic API Schemas (Stage 4)
----------------------------------------------
Matches the TypeScript interfaces in `src/types/sdn.ts`:
  Host, Switch, Flow, Alert, MitigationAction, plus Predict & Health models.
"""

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class Host(BaseModel):
    id: str
    name: str
    role: str
    ip: str
    mac: str
    expected_mac: str
    switch_id: str
    switch_port: int
    expected_switch_port: int
    trust_score: float = Field(..., ge=0, le=100)
    packets_per_sec: float = 0.0
    bytes_per_sec: float = 0.0
    risk_contribution: float = Field(0.0, ge=0, le=100)
    status: Literal["normal", "suspicious", "target", "blocked", "rate-limited"] = "normal"
    spoofing_detected: bool = False
    spoofing_reason: Optional[str] = None


class Switch(BaseModel):
    id: str
    name: str
    dpid: str
    role: str = "OpenFlow 1.3 Switch"
    active_ports: int = 4
    packets_per_sec: float = 0.0
    bytes_per_sec: float = 0.0
    trust_score: float = 99.0
    risk_contribution: float = 0.0
    status: Literal["normal", "suspicious"] = "normal"


class Flow(BaseModel):
    id: str
    source_ip: str
    dest_ip: str
    switch_id: str
    protocol: str
    packets_per_sec: float
    bytes_per_sec: float
    duration_sec: float
    inter_arrival_ms: float
    prediction: Literal["Normal", "DDoS"]
    confidence: float = Field(..., ge=0, le=100)
    timestamp: str


class FeatureImportance(BaseModel):
    feature: str
    importance: float = Field(..., ge=0, le=100)
    value_label: str = ""


class Alert(BaseModel):
    id: str
    timestamp: str
    severity: Literal["Low", "Medium", "High", "Critical"]
    attack_type: str
    source_ip: str
    target_ip: str
    protocol: str
    risk_score: float = Field(..., ge=0, le=100)
    trust_score: float = Field(..., ge=0, le=100)
    explanation: str
    feature_importances: List[FeatureImportance] = []
    recommended_action: Literal["monitor", "rate_limit", "block"]
    status: Literal["Active", "Pending Approval", "Mitigated", "Dismissed"] = "Pending Approval"


class MitigationAction(BaseModel):
    id: str
    created_at: str
    source_ip: str
    target_ip: Optional[str] = None
    switch_dpid: int
    action: Literal["monitor", "rate_limit", "block", "release"]
    approved: bool
    hard_timeout_sec: int
    status: Literal["Pending", "Approved", "Executed", "Verified", "Rejected"]
    ryu_endpoint: str
    ryu_payload: Dict
    before_pps: Optional[float] = None
    after_pps: Optional[float] = None
    verification_note: Optional[str] = None
    mode: Literal["live", "simulation"]


class TopologyResponse(BaseModel):
    mode: Literal["live", "simulation"]
    controller: Dict
    switches: List[Switch]
    hosts: List[Host]
    links: List[Dict]


class PredictFlowInput(BaseModel):
    dpid: int = 1
    in_port: int = 1
    src_ip: str
    dst_ip: str
    protocol: int = 6
    packet_count: float = Field(ge=0)
    byte_count: float = Field(ge=0)
    duration_sec: float = Field(ge=0)
    packets_per_sec: float = Field(ge=0)
    bytes_per_sec: float = Field(ge=0)
    inter_arrival_ms: float = Field(ge=0)


class PredictRequest(BaseModel):
    """Optional explicit flow list; if omitted, API predicts on latest live Ryu window."""
    flows: Optional[List[PredictFlowInput]] = None


class SuspiciousSource(BaseModel):
    source_ip: str
    host_id: str
    switch_id: str
    risk_score: float
    ddos_probability: float
    packets_per_sec: float
    trust_score: float


class PredictResponse(BaseModel):
    mode: Literal["live", "simulation"]
    risk_score: float = Field(..., ge=0, le=100)
    prediction: Literal["Normal", "DDoS"]
    confidence: float = Field(..., ge=0, le=100)
    risk_tier: Literal["Low", "Medium", "High"]
    recommended_action: Literal["monitor", "rate_limit", "block"]
    top_suspicious_sources: List[SuspiciousSource]
    target_host: Optional[str]
    top_features: List[FeatureImportance]
    human_readable_explanation: str
    trust_scores: Dict[str, float]


class MitigateRequest(BaseModel):
    action: Literal["monitor", "rate_limit", "block", "release"]
    source_ip: str
    approved: bool = False
    target_ip: Optional[str] = None
    switch_dpid: Optional[int] = None
    hard_timeout_sec: Optional[int] = Field(default=None, ge=10, le=3600)
    rate_limit_kbps: Optional[int] = Field(default=None, ge=64, le=100000)


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    mode: Literal["live", "simulation"]
    ryu_connected: bool
    switches_online: List[int]
    model_loaded: bool
    model_file: Optional[str]
    active_flow_count: int
    whitelist_size: int


class ExperimentRunRequest(BaseModel):
    topology_id: Literal["small", "medium"] = "small"
    seed: int = Field(default=42, ge=0, le=999999)
    num_windows: int = Field(default=24, ge=8, le=120)
    run_stage_c: bool = True
    eval_seeds: List[int] = Field(default_factory=lambda: [42, 1042])


class ExperimentRunSummary(BaseModel):
    run_id: str
    experiment_name: str
    status: str
    validation_status: str
    start_time_utc: str
    duration_sec: float = 0.0
    seed: int
    topology_id: str
    dataset_source: str
    total_records: int = 0
    data_provenance: Dict[str, int] = Field(default_factory=dict)
    has_evaluation: bool = False


class ExperimentRunDetail(BaseModel):
    manifest: Dict[str, Any]
    validation_report: Optional[Dict[str, Any]] = None
    evaluation_summary: Optional[Dict[str, Any]] = None
