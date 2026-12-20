#!/usr/bin/env python3
"""
TopoGuard-SDN — IP-MAC-Switch-Port Consistency & Trust Module (Stage 5)
-----------------------------------------------------------------------
Computes per-host and per-edge trust scores by verifying live observed bindings
(recorded by Ryu in `data/observed_bindings.json`) against the expected Mininet
topology inventory (`data/topology_meta.json`).

Used by:
  - `ml/graph_builder.py` to down-weight suspicious/spoofed nodes & edges in GATv2
  - `api/main.py` to surface spoofing alerts and host trust scores to the dashboard
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple


def load_observed_bindings(bindings_path: Path) -> Dict[str, dict]:
    if not bindings_path.exists():
        return {}
    try:
        with open(bindings_path, "r", encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, json.JSONDecodeError):
        return {}


def compute_trust_report(
    topology_meta: dict,
    observed_bindings: Dict[str, dict],
    flow_anomaly_rates: Optional[Dict[str, float]] = None,
) -> Tuple[Dict[str, float], List[dict]]:
    """
    Returns:
      - normalized_trust_map: {ip_or_node_id -> float in [0.05, 1.0]} for GNN graph builder
      - host_reports: detailed per-host trust & spoofing diagnostics (0-100 scale)
    """
    anomaly_rates = flow_anomaly_rates or {}
    expected_by_ip = {h["ip"]: h for h in topology_meta.get("hosts", [])}
    normalized_trust: Dict[str, float] = {"c0": 1.0}
    host_reports: List[dict] = []

    for sw in topology_meta.get("switches", []):
        normalized_trust[sw["id"]] = 0.99

    # 1. Evaluate registered hosts
    for ip, expected in expected_by_ip.items():
        obs = observed_bindings.get(ip)
        score = 100.0
        reasons: List[str] = []
        spoofing_detected = False

        if obs is not None:
            obs_mac = str(obs.get("mac", "")).lower()
            exp_mac = str(expected.get("mac", "")).lower()
            obs_sw = str(obs.get("switch_id", ""))
            exp_sw = str(expected.get("switch_id", ""))
            obs_port = int(obs.get("in_port", expected.get("switch_port", 0)))
            exp_port = int(expected.get("switch_port", 0))

            if obs_mac and exp_mac and obs_mac != exp_mac:
                score -= 55.0
                spoofing_detected = True
                reasons.append(f"MAC mismatch (observed {obs_mac}, expected {exp_mac})")

            if obs_sw and exp_sw and obs_sw != exp_sw:
                score -= 25.0
                spoofing_detected = True
                reasons.append(f"Switch mismatch (observed {obs_sw}, expected {exp_sw})")
            elif obs_port and exp_port and obs_port != exp_port:
                score -= 20.0
                spoofing_detected = True
                reasons.append(f"Port mismatch on {exp_sw} (observed port {obs_port}, expected {exp_port})")

        # Behavioral penalty from recent GNN anomaly probability
        anom_prob = float(anomaly_rates.get(ip, 0.0))
        if anom_prob > 0.5:
            score -= min(30.0, anom_prob * 30.0)
            reasons.append(f"High recent anomaly probability ({anom_prob:.2f})")

        score = max(5.0, min(100.0, score))
        norm_val = round(score / 100.0, 4)
        normalized_trust[ip] = norm_val
        normalized_trust[expected["id"]] = norm_val

        host_reports.append(
            {
                "host_id": expected["id"],
                "ip": ip,
                "expected_mac": expected.get("mac"),
                "observed_mac": obs.get("mac") if obs else expected.get("mac"),
                "expected_switch": expected.get("switch_id"),
                "observed_switch": obs.get("switch_id") if obs else expected.get("switch_id"),
                "expected_port": expected.get("switch_port"),
                "observed_port": obs.get("in_port") if obs else expected.get("switch_port"),
                "trust_score": round(score, 1),
                "spoofing_detected": spoofing_detected,
                "reasons": reasons,
            }
        )

    # 2. Flag unregistered / spoofed source IPs seen on switches
    for ip, obs in observed_bindings.items():
        if ip not in expected_by_ip:
            normalized_trust[ip] = 0.15
            host_reports.append(
                {
                    "host_id": f"ext_{ip}",
                    "ip": ip,
                    "expected_mac": None,
                    "observed_mac": obs.get("mac"),
                    "expected_switch": None,
                    "observed_switch": obs.get("switch_id"),
                    "expected_port": None,
                    "observed_port": obs.get("in_port"),
                    "trust_score": 15.0,
                    "spoofing_detected": True,
                    "reasons": ["Unregistered source IP observed on switch (potential IP spoofing)"],
                }
            )

    return normalized_trust, host_reports
