#!/usr/bin/env python3
"""
TopoGuard-SDN — Controlled Defensive Feature & Graph Robustness Suite (Stage C)
-------------------------------------------------------------------------------
Evaluates offline ML/GNN resilience against controlled feature-level and
structural perturbations WITHOUT generating any network packets or attacks:

  1. feature_noise      : Bounded multiplicative Gaussian jitter on rate/IAT features
  2. rate_camouflage    : Shifts anomalous rate/IAT features partway toward benign
                          training medians while preserving window fan-in structure
  3. low_rate_stretch   : Attenuates anomalous packet rate and stretches flow
                          duration + IAT (low-and-slow evasion simulation)
  4. identity_degrade   : Perturbs host trust hints on anomalous records to test
                          trust-weighted vs unweighted model sensitivity

Pure Python stdlib compatible; complements the PyG tensor-level PGD suite in
`ml/adversarial.py`.
"""

from __future__ import annotations

import copy
import random
from typing import Any, Callable, Dict, List, Sequence

from ml.baselines import (
    _percentile,
    compute_classification_metrics,
    recompute_window_aggregates,
    timed_window_predictions,
)


def compute_benign_reference_stats(train_rows: Sequence[Dict[str, Any]]) -> Dict[str, float]:
    """Compute median benign flow metrics strictly from the training split."""
    benign = [r for r in train_rows if int(r.get("label", 0)) == 0]
    sample = benign if benign else list(train_rows)
    if not sample:
        return {
            "packets_per_sec": 30.0,
            "bytes_per_sec": 12000.0,
            "inter_arrival_ms": 35.0,
            "duration_sec": 8.0,
        }
    return {
        "packets_per_sec": _percentile([float(r["packets_per_sec"]) for r in sample], 0.50),
        "bytes_per_sec": _percentile([float(r["bytes_per_sec"]) for r in sample], 0.50),
        "inter_arrival_ms": _percentile([float(r["inter_arrival_ms"]) for r in sample], 0.50),
        "duration_sec": _percentile([float(r["duration_sec"]) for r in sample], 0.50),
    }


def apply_feature_noise(
    rows: Sequence[Dict[str, Any]],
    epsilon: float = 0.20,
    seed: int = 42,
) -> List[Dict[str, Any]]:
    """Apply bounded multiplicative feature noise to anomalous flow records."""
    rng = random.Random(seed)
    perturbed = copy.deepcopy(list(rows))
    for r in perturbed:
        if int(r.get("label", 0)) != 1:
            continue
        for key in ("packets_per_sec", "bytes_per_sec", "inter_arrival_ms", "duration_sec"):
            delta = max(-epsilon, min(epsilon, rng.gauss(0.0, epsilon * 0.6)))
            r[key] = max(0.001, float(r[key]) * (1.0 + delta))
    recompute_window_aggregates(perturbed)
    return perturbed


def apply_rate_camouflage(
    rows: Sequence[Dict[str, Any]],
    benign_stats: Dict[str, float],
    blend: float = 0.55,
) -> List[Dict[str, Any]]:
    """
    Blend anomalous flow rates and IAT toward benign training medians while keeping
    topology fan-in structure intact (mimicry-style offline robustness stress test).
    """
    perturbed = copy.deepcopy(list(rows))
    alpha = max(0.0, min(0.95, float(blend)))
    for r in perturbed:
        if int(r.get("label", 0)) != 1:
            continue
        for key in ("packets_per_sec", "bytes_per_sec", "inter_arrival_ms"):
            target = float(benign_stats.get(key, r[key]))
            r[key] = max(0.001, (1.0 - alpha) * float(r[key]) + alpha * target)
        r["packet_count"] = max(1.0, float(r["packets_per_sec"]) * max(0.01, float(r["duration_sec"])))
        r["byte_count"] = max(40.0, float(r["bytes_per_sec"]) * max(0.01, float(r["duration_sec"])))
    recompute_window_aggregates(perturbed)
    return perturbed


def apply_low_rate_stretch(
    rows: Sequence[Dict[str, Any]],
    rate_scale: float = 0.35,
    duration_scale: float = 2.5,
) -> List[Dict[str, Any]]:
    """Simulate low-and-slow feature profile shift on anomalous flows."""
    perturbed = copy.deepcopy(list(rows))
    for r in perturbed:
        if int(r.get("label", 0)) != 1:
            continue
        r["packets_per_sec"] = max(1.0, float(r["packets_per_sec"]) * rate_scale)
        r["bytes_per_sec"] = max(40.0, float(r["bytes_per_sec"]) * rate_scale)
        r["duration_sec"] = max(0.5, float(r["duration_sec"]) * duration_scale)
        r["inter_arrival_ms"] = max(1.0, float(r["inter_arrival_ms"]) / max(rate_scale, 0.05))
    recompute_window_aggregates(perturbed)
    return perturbed


def evaluate_robustness_perturbations(
    predict_fn: Callable[[Sequence[Dict[str, Any]]], Sequence[float]],
    test_rows: Sequence[Dict[str, Any]],
    benign_stats: Dict[str, float],
    seed: int = 42,
    noise_epsilon: float = 0.20,
    camouflage_blend: float = 0.55,
) -> Dict[str, Any]:
    """Run clean + 3 controlled offline perturbations and report F1 retention."""
    y_true = [int(r["label"]) for r in test_rows]

    scenarios: Dict[str, List[Dict[str, Any]]] = {
        "clean": list(test_rows),
        "feature_noise": apply_feature_noise(test_rows, epsilon=noise_epsilon, seed=seed),
        "rate_camouflage": apply_rate_camouflage(test_rows, benign_stats, blend=camouflage_blend),
        "low_rate_stretch": apply_low_rate_stretch(test_rows),
    }

    out: Dict[str, Any] = {}
    clean_f1 = 0.0
    for name, s_rows in scenarios.items():
        probs, lats = timed_window_predictions(predict_fn, s_rows)
        metrics = compute_classification_metrics(y_true, probs, latencies_ms=lats)
        if name == "clean":
            clean_f1 = float(metrics["f1"])
        metrics["f1_delta_vs_clean"] = round(float(metrics["f1"]) - clean_f1, 4)
        out[name] = metrics

    return out
