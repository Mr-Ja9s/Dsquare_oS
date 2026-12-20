#!/usr/bin/env python3
"""
TopoGuard-SDN — Fast GNN Explainability, Source Localization & Optional SHAP (Stage 5)
--------------------------------------------------------------------------------------
1. Fast Online Explanation (`explain_window_prediction`):
   - Uses GATv2 attention weights + edge-feature gradient saliency (`|dL/de * e|`)
     to produce real-time feature importance scores in milliseconds.
   - Performs Source Localization (ranks suspicious source hosts by aggregated
     malicious flow probability and rate) and Target Identification (highest
     malicious fan-in destination host).
   - Generates a plain-English human-readable explanation sentence for analysts.

2. Optional Offline SHAP Analysis (`compute_offline_shap_summary`):
   - Runs `shap.TreeExplainer` on the saved Random Forest baseline over held-out
     test flows for offline report plots.
"""

from typing import Dict, List, Optional, Tuple

import numpy as np
import torch
from torch_geometric.data import Data

from ml.models import TopoGuardGAT
from ml.preprocess import EDGE_FEATURE_COLS


PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

FEATURE_DISPLAY_NAMES = {
    "packet_count": "Packet Count",
    "byte_count": "Byte Count",
    "duration_sec": "Flow Duration",
    "packets_per_sec": "Packet Rate",
    "bytes_per_sec": "Byte Rate",
    "inter_arrival_ms": "Inter-Arrival Time",
    "protocol": "Protocol",
    "fan_in_count": "Fan-In Count",
}


def explain_window_prediction(
    model: TopoGuardGAT,
    graph: Data,
    trust_scores: Optional[Dict[str, float]] = None,
    baseline_pps: float = 120.0,
    device: Optional[torch.device] = None,
) -> dict:
    """
    Run forward + gradient saliency pass on one PyG window graph to produce:
      - risk_score (0-100), prediction ('Normal' | 'DDoS'), confidence (0-100)
      - top_suspicious_sources (ranked list)
      - target_host (identified destination)
      - top_features (ranked feature importances 0-100)
      - explanation (plain-English summary)
      - flow_predictions (per-flow probabilities)
    """
    dev = device or next(model.parameters()).device
    model.eval()
    g = graph.to(dev)

    if not g.flow_mask.any():
        return {
            "risk_score": 0.0,
            "prediction": "Normal",
            "confidence": 100.0,
            "top_suspicious_sources": [],
            "target_host": None,
            "top_features": [],
            "explanation": "No active IPv4 flows observed in the current polling window.",
            "flow_predictions": [],
        }

    # Enable gradient tracking on edge_attr strictly for fast input-gradient attribution
    edge_attr_req = g.edge_attr.detach().clone().requires_grad_(True)
    logits, attn_weights = model(
        g.x,
        g.edge_index,
        edge_attr_req,
        g.edge_trust,
        return_attention=True,
    )
    flow_logits = logits[g.flow_mask]
    flow_probs = torch.sigmoid(flow_logits)

    # Backpropagate max flow logit (or mean of top suspicious flows) to compute feature saliency
    top_k = min(3, flow_logits.numel())
    target_scalar = torch.topk(flow_logits, k=top_k).values.mean()
    model.zero_grad(set_to_none=True)
    target_scalar.backward()

    if edge_attr_req.grad is not None:
        grad_attr = edge_attr_req.grad[g.flow_mask].detach().cpu().numpy()
    else:
        grad_attr = np.zeros_like(edge_attr_req[g.flow_mask].detach().cpu().numpy())
    raw_attr = edge_attr_req[g.flow_mask].detach().cpu().numpy()
    saliency = np.mean(np.abs(grad_attr * raw_attr), axis=0)
    max_sal = float(np.max(saliency)) if saliency.size > 0 and np.max(saliency) > 0 else 1.0

    probs_np = flow_probs.detach().cpu().numpy()
    flow_meta: List[dict] = getattr(graph, "flow_meta", [])
    trust_map = trust_scores or {}

    # Aggregate per-source and per-target suspicion for localization
    src_scores: Dict[str, List[float]] = {}
    src_pps: Dict[str, float] = {}
    src_meta: Dict[str, dict] = {}
    dst_malicious_weight: Dict[str, float] = {}
    dst_fan_in: Dict[str, set] = {}
    flow_predictions: List[dict] = []

    for idx, prob in enumerate(probs_np):
        meta = flow_meta[idx] if idx < len(flow_meta) else {}
        src_ip = meta.get("src_ip", "unknown")
        dst_ip = meta.get("dst_ip", "unknown")
        pps = float(meta.get("packets_per_sec", 0.0))

        src_scores.setdefault(src_ip, []).append(float(prob))
        src_pps[src_ip] = src_pps.get(src_ip, 0.0) + pps
        src_meta[src_ip] = meta

        if prob >= 0.5:
            dst_malicious_weight[dst_ip] = dst_malicious_weight.get(dst_ip, 0.0) + float(prob) * max(1.0, pps)
            dst_fan_in.setdefault(dst_ip, set()).add(src_ip)

        flow_predictions.append(
            {
                **meta,
                "prediction": "DDoS" if prob >= 0.5 else "Normal",
                "confidence": round(float(prob if prob >= 0.5 else (1.0 - prob)) * 100.0, 2),
                "ddos_probability": round(float(prob), 4),
            }
        )

    # Window-level risk score combines peak flow probability and fraction of flagged flows
    max_prob = float(np.max(probs_np))
    flagged_ratio = float(np.mean(probs_np >= 0.5))
    risk_score = round(min(100.0, (0.75 * max_prob + 0.25 * flagged_ratio) * 100.0), 1)
    is_ddos = risk_score >= 50.0
    confidence = round((max_prob if is_ddos else (1.0 - max_prob)) * 100.0, 2)

    # Rank suspicious source hosts
    ranked_sources = []
    for ip, plist in src_scores.items():
        peak_p = max(plist)
        t_score = float(trust_map.get(ip, 1.0))
        combined_risk = round(min(100.0, (0.8 * peak_p + 0.2 * (1.0 - t_score)) * 100.0), 1)
        ranked_sources.append(
            {
                "source_ip": ip,
                "host_id": src_meta[ip].get("src_node", ip),
                "switch_id": f"s{src_meta[ip].get('dpid', 1)}",
                "risk_score": combined_risk,
                "ddos_probability": round(peak_p, 4),
                "packets_per_sec": round(src_pps[ip], 1),
                "trust_score": round(t_score * 100.0, 1),
            }
        )
    ranked_sources.sort(key=lambda r: (r["risk_score"], r["packets_per_sec"]), reverse=True)

    # Target host identification
    target_ip: Optional[str] = None
    if dst_malicious_weight:
        target_ip = max(dst_malicious_weight.items(), key=lambda kv: kv[1])[0]

    # Top feature importances
    top_features = []
    lead_meta = src_meta.get(ranked_sources[0]["source_ip"], {}) if ranked_sources else {}
    for col, val in zip(EDGE_FEATURE_COLS, saliency):
        pct = round(float(val / max_sal) * 100.0, 1)
        raw_val = lead_meta.get(col, "")
        top_features.append(
            {
                "feature": FEATURE_DISPLAY_NAMES.get(col, col),
                "importance": pct,
                "value_label": str(round(raw_val, 2)) if isinstance(raw_val, float) else str(raw_val),
            }
        )
    top_features.sort(key=lambda x: x["importance"], reverse=True)

    # Plain-English explanation
    if is_ddos and ranked_sources:
        lead = ranked_sources[0]
        proto_num = int(lead_meta.get("protocol", 6))
        proto_str = PROTOCOL_NAMES.get(proto_num, f"IP-Proto-{proto_num}")
        mult = round(lead["packets_per_sec"] / max(1.0, baseline_pps), 1)
        tgt_str = target_ip or lead_meta.get("dst_ip", "unknown")
        trust_desc = "low" if lead["trust_score"] < 60 else "normal"
        top_driver = top_features[0]["feature"] if top_features else "flow anomaly pattern"
        explanation = (
            f"Host {lead['source_ip']} sent {lead['packets_per_sec']:.0f} packets/s to {tgt_str} "
            f"({mult}x baseline); protocol {proto_str}; top driver: {top_driver}; "
            f"trust score {trust_desc} ({lead['trust_score']:.0f}/100)."
        )
    else:
        explanation = (
            f"Network traffic is within normal baseline across {len(flow_predictions)} active flows "
            f"(composite risk {risk_score:.1f}/100)."
        )

    return {
        "risk_score": risk_score,
        "prediction": "DDoS" if is_ddos else "Normal",
        "confidence": confidence,
        "top_suspicious_sources": ranked_sources[:5],
        "target_host": target_ip,
        "top_features": top_features[:6],
        "explanation": explanation,
        "flow_predictions": flow_predictions,
        "attention_mean": round(float(attn_weights.mean().item()), 4) if attn_weights is not None else None,
    }


def compute_offline_shap_summary(rf_model, X_sample: np.ndarray) -> List[Tuple[str, float]]:
    """Optional offline SHAP analysis on Random Forest baseline for academic report figures."""
    try:
        import shap
    except ImportError as exc:
        raise RuntimeError("SHAP is not installed. Run `pip install shap`.") from exc

    explainer = shap.TreeExplainer(rf_model.clf)
    shap_values = explainer.shap_values(X_sample[:250])
    # Binary classification: select class-1 SHAP values
    vals = shap_values[1] if isinstance(shap_values, list) else shap_values
    if vals.ndim == 3:
        vals = vals[:, :, 1]
    mean_abs = np.mean(np.abs(vals), axis=0)
    ranked = sorted(
        zip([FEATURE_DISPLAY_NAMES.get(c, c) for c in EDGE_FEATURE_COLS], mean_abs.tolist()),
        key=lambda kv: kv[1],
        reverse=True,
    )
    return [(name, round(score, 5)) for name, score in ranked]
