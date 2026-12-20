#!/usr/bin/env python3
"""
TopoGuard-SDN — Stage C Baselines, Feature Extraction & Evaluation Metrics
--------------------------------------------------------------------------
Provides transparent, reproducible baseline detectors and unified evaluation
metrics that run on the exact same chronological time-based split as the
existing GNN models (`ml/models.py`):

  1. RuleBasedThresholdDetector: SDN rule-based baseline (per-destination PPS,
     destination fan-in, and flows-per-window percentiles fitted strictly on
     benign training flows).
  2. LogisticRegressionBaseline: Pure-Python L2-regularized linear baseline on
     the 8 canonical log1p-standardized edge features.
  3. TrustAwareLinearBaseline: Lightweight trust-augmented ablation combining
     flow features with IP-MAC-port trust hints (`ml/trust.py`).
  4. Unified classification & source-localization metrics (Accuracy, Precision,
     Recall, F1, FPR, ROC-AUC, PR-AUC, Confusion Matrix, Latency, Top-K Source
     Localization Hit Rate / Precision / Recall).

Runs with pure Python stdlib (zero heavy ML dependencies required), while
remaining 100% schema-compatible with `ml/preprocess.py` and `ml/models.py`.
"""

from __future__ import annotations

import csv
import math
import random
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ml.feature_mapping import safe_float


EDGE_FEATURE_NAMES: Tuple[str, ...] = (
    "packet_count",
    "byte_count",
    "duration_sec",
    "packets_per_sec",
    "bytes_per_sec",
    "inter_arrival_ms",
    "protocol",
    "fan_in_count",
)


# ---------------------------------------------------------------------------
# Canonical CSV Loading & Chronological Splitting (Pure Python)
# ---------------------------------------------------------------------------


def load_canonical_flow_rows(csv_path: Path) -> List[Dict[str, Any]]:
    """
    Load a canonical Stage A/B flow CSV, sanitize numeric fields, compute
    per-window destination `fan_in_count` and `dst_flow_count` (matching
    `ml/preprocess.py`), and sort strictly chronologically.
    """
    if not csv_path.exists():
        raise FileNotFoundError(f"Canonical flow CSV not found: {csv_path}")

    rows: List[Dict[str, Any]] = []
    with open(csv_path, "r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for raw in reader:
            src_ip = (raw.get("src_ip") or "").strip()
            dst_ip = (raw.get("dst_ip") or "").strip()
            if not src_ip or not dst_ip or src_ip == "0.0.0.0" or dst_ip == "0.0.0.0":
                continue

            ts = safe_float(raw.get("timestamp"), None)
            wid_f = safe_float(raw.get("window_id"), None)
            lbl_f = safe_float(raw.get("label"), None)
            if ts is None or wid_f is None or lbl_f is None:
                continue

            row: Dict[str, Any] = {
                "timestamp": float(ts),
                "window_id": int(round(wid_f)),
                "dpid": int(round(safe_float(raw.get("dpid"), 1.0) or 1.0)),
                "in_port": int(round(safe_float(raw.get("in_port"), 1.0) or 1.0)),
                "eth_src": (raw.get("eth_src") or "00:00:00:00:00:00").strip().lower(),
                "eth_dst": (raw.get("eth_dst") or "00:00:00:00:00:00").strip().lower(),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": float(max(0.0, safe_float(raw.get("protocol"), 0.0) or 0.0)),
                "packet_count": float(max(0.0, safe_float(raw.get("packet_count"), 0.0) or 0.0)),
                "byte_count": float(max(0.0, safe_float(raw.get("byte_count"), 0.0) or 0.0)),
                "duration_sec": float(max(0.0, safe_float(raw.get("duration_sec"), 0.0) or 0.0)),
                "packets_per_sec": float(max(0.0, safe_float(raw.get("packets_per_sec"), 0.0) or 0.0)),
                "bytes_per_sec": float(max(0.0, safe_float(raw.get("bytes_per_sec"), 0.0) or 0.0)),
                "inter_arrival_ms": float(max(0.0, safe_float(raw.get("inter_arrival_ms"), 0.0) or 0.0)),
                "label": 1 if lbl_f > 0 else 0,
                "original_timestamp": (raw.get("original_timestamp") or str(ts)).strip(),
                "original_label": (raw.get("original_label") or ("BENIGN" if lbl_f <= 0 else "ATTACK")).strip(),
                "pattern_category": (raw.get("pattern_category") or ("normal" if lbl_f <= 0 else "anomaly")).strip(),
                "data_provenance": (raw.get("data_provenance") or "unknown").strip(),
                "source_dataset": (raw.get("source_dataset") or "unknown").strip(),
                "is_synthetic": int(round(safe_float(raw.get("is_synthetic"), 0.0) or 0.0)),
                "trust_hint": float(max(0.05, min(1.0, safe_float(raw.get("trust_hint"), 1.0) or 1.0))),
            }
            rows.append(row)

    if not rows:
        raise ValueError(f"No valid IPv4 flow rows remained in {csv_path}.")

    recompute_window_aggregates(rows)
    rows.sort(key=lambda r: (r["timestamp"], r["window_id"]))
    return rows


def recompute_window_aggregates(rows: List[Dict[str, Any]]) -> None:
    """Compute per-(window_id, dst_ip) unique source fan-in, total dst PPS, and flow count."""
    win_dst_sources: Dict[Tuple[int, str], set] = defaultdict(set)
    win_dst_pps: Dict[Tuple[int, str], float] = defaultdict(float)
    win_dst_flows: Dict[Tuple[int, str], int] = defaultdict(int)

    for r in rows:
        key = (int(r["window_id"]), str(r["dst_ip"]))
        win_dst_sources[key].add(str(r["src_ip"]))
        win_dst_pps[key] += float(r["packets_per_sec"])
        win_dst_flows[key] += 1

    for r in rows:
        key = (int(r["window_id"]), str(r["dst_ip"]))
        r["fan_in_count"] = float(len(win_dst_sources[key]))
        r["dst_window_pps"] = float(win_dst_pps[key])
        r["dst_window_flows"] = float(win_dst_flows[key])


def split_rows_chronologically(
    rows: List[Dict[str, Any]],
    train_ratio: float = 0.60,
    val_ratio: float = 0.20,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Strictly chronological window-level split matching `ml/preprocess.py:time_based_window_split`.
    Guarantees test windows occur strictly AFTER train and validation windows.
    """
    window_min_ts: Dict[int, float] = {}
    for r in rows:
        wid = int(r["window_id"])
        ts = float(r["timestamp"])
        if wid not in window_min_ts or ts < window_min_ts[wid]:
            window_min_ts[wid] = ts

    ordered_windows = [w for w, _ in sorted(window_min_ts.items(), key=lambda kv: (kv[1], kv[0]))]
    n_windows = len(ordered_windows)
    if n_windows < 5:
        raise ValueError(
            f"Need at least 5 distinct polling windows for chronological split; found {n_windows}."
        )

    train_end = max(1, int(n_windows * train_ratio))
    val_end = max(train_end + 1, int(n_windows * (train_ratio + val_ratio)))
    val_end = min(val_end, n_windows - 1)

    train_w = set(ordered_windows[:train_end])
    val_w = set(ordered_windows[train_end:val_end])
    test_w = set(ordered_windows[val_end:])

    train_rows = [r for r in rows if int(r["window_id"]) in train_w]
    val_rows = [r for r in rows if int(r["window_id"]) in val_w]
    test_rows = [r for r in rows if int(r["window_id"]) in test_w]
    return train_rows, val_rows, test_rows


# ---------------------------------------------------------------------------
# Feature Scaling & Statistical Utilities (Pure Python)
# ---------------------------------------------------------------------------


def _percentile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    pos = max(0.0, min(1.0, q)) * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(ordered[lo])
    frac = pos - lo
    return float(ordered[lo] * (1.0 - frac) + ordered[hi] * frac)


def _sigmoid(z: float) -> float:
    if z >= 0:
        ez = math.exp(-min(z, 60.0))
        return 1.0 / (1.0 + ez)
    ez = math.exp(max(z, -60.0))
    return ez / (1.0 + ez)


class PureLogStandardScaler:
    """Log1p + z-score feature scaler fitted strictly on training split."""

    def __init__(self, feature_names: Sequence[str] = EDGE_FEATURE_NAMES):
        self.feature_names = tuple(feature_names)
        self.means: List[float] = [0.0] * len(self.feature_names)
        self.stds: List[float] = [1.0] * len(self.feature_names)

    def _raw_vec(self, row: Dict[str, Any]) -> List[float]:
        return [math.log1p(max(0.0, float(row.get(col, 0.0)))) for col in self.feature_names]

    def fit(self, rows: Sequence[Dict[str, Any]]) -> "PureLogStandardScaler":
        n = len(rows)
        if n == 0:
            return self
        vecs = [self._raw_vec(r) for r in rows]
        dim = len(self.feature_names)
        self.means = [sum(v[j] for v in vecs) / n for j in range(dim)]
        self.stds = []
        for j in range(dim):
            var = sum((v[j] - self.means[j]) ** 2 for v in vecs) / max(1, n)
            sd = math.sqrt(var)
            self.stds.append(sd if sd > 1e-6 else 1.0)
        return self

    def transform(self, rows: Sequence[Dict[str, Any]]) -> List[List[float]]:
        out: List[List[float]] = []
        for r in rows:
            raw = self._raw_vec(r)
            out.append([(raw[j] - self.means[j]) / self.stds[j] for j in range(len(self.feature_names))])
        return out


# ---------------------------------------------------------------------------
# Baseline Models
# ---------------------------------------------------------------------------


class RuleBasedThresholdDetector:
    """
    Rule-based SDN threshold detector similar to conventional flow-rate sensors.
    Calibrates per-flow PPS, per-destination aggregate PPS, and per-destination
    fan-in thresholds strictly from benign training-split quantiles (no leakage).
    """

    def __init__(
        self,
        pps_quantile: float = 0.96,
        dst_pps_quantile: float = 0.96,
        fan_in_quantile: float = 0.95,
    ):
        self.pps_quantile = pps_quantile
        self.dst_pps_quantile = dst_pps_quantile
        self.fan_in_quantile = fan_in_quantile
        self.flow_pps_thresh: float = 120.0
        self.dst_pps_thresh: float = 350.0
        self.fan_in_thresh: float = 5.0

    def fit(self, train_rows: Sequence[Dict[str, Any]]) -> "RuleBasedThresholdDetector":
        benign = [r for r in train_rows if int(r.get("label", 0)) == 0]
        sample = benign if benign else list(train_rows)
        if not sample:
            return self

        self.flow_pps_thresh = max(
            20.0,
            _percentile([float(r["packets_per_sec"]) for r in sample], self.pps_quantile) * 1.15,
        )
        self.dst_pps_thresh = max(
            50.0,
            _percentile([float(r.get("dst_window_pps", r["packets_per_sec"])) for r in sample], self.dst_pps_quantile)
            * 1.15,
        )
        self.fan_in_thresh = max(
            3.0,
            _percentile([float(r.get("fan_in_count", 1.0)) for r in sample], self.fan_in_quantile) + 1.0,
        )
        return self

    def predict_proba(self, rows: Sequence[Dict[str, Any]]) -> List[float]:
        probs: List[float] = []
        for r in rows:
            flow_ratio = float(r["packets_per_sec"]) / max(self.flow_pps_thresh, 1.0)
            dst_ratio = float(r.get("dst_window_pps", r["packets_per_sec"])) / max(self.dst_pps_thresh, 1.0)
            fan_ratio = float(r.get("fan_in_count", 1.0)) / max(self.fan_in_thresh, 1.0)
            # Peak exceedance score mapped smoothly via logistic curve centered at threshold=1.0
            peak_ratio = max(flow_ratio, 0.85 * dst_ratio, 0.90 * fan_ratio)
            prob = _sigmoid(3.5 * (peak_ratio - 1.0))
            probs.append(round(prob, 6))
        return probs


class LogisticRegressionBaseline:
    """
    Deterministic pure-Python L2-regularized Logistic Regression baseline operating
    on the 8 canonical edge features (with optional trust feature for ablation).
    """

    def __init__(
        self,
        include_trust: bool = False,
        lr: float = 0.08,
        l2_reg: float = 1e-3,
        epochs: int = 80,
        seed: int = 42,
    ):
        self.include_trust = include_trust
        self.lr = lr
        self.l2_reg = l2_reg
        self.epochs = epochs
        self.seed = seed
        self.feature_names: Tuple[str, ...] = (
            EDGE_FEATURE_NAMES + ("trust_hint",) if include_trust else EDGE_FEATURE_NAMES
        )
        self.scaler = PureLogStandardScaler(self.feature_names)
        self.weights: List[float] = [0.0] * len(self.feature_names)
        self.bias: float = 0.0

    def fit(self, train_rows: Sequence[Dict[str, Any]]) -> "LogisticRegressionBaseline":
        if not train_rows:
            return self
        self.scaler.fit(train_rows)
        X = self.scaler.transform(train_rows)
        y = [int(r.get("label", 0)) for r in train_rows]

        pos = sum(1 for v in y if v == 1)
        neg = len(y) - pos
        if pos == 0 or neg == 0:
            self.weights = [0.0] * len(self.feature_names)
            self.bias = 6.0 if pos > 0 else -6.0
            return self

        pos_weight = neg / max(1, pos)
        rng = random.Random(self.seed)
        dim = len(self.feature_names)
        self.weights = [rng.uniform(-0.02, 0.02) for _ in range(dim)]
        self.bias = 0.0

        indices = list(range(len(X)))
        for epoch in range(self.epochs):
            rng.shuffle(indices)
            step_lr = self.lr / (1.0 + 0.015 * epoch)
            grad_w = [0.0] * dim
            grad_b = 0.0
            total_w = 0.0

            for idx in indices:
                xi = X[idx]
                yi = y[idx]
                sw = pos_weight if yi == 1 else 1.0
                z = self.bias + sum(self.weights[j] * xi[j] for j in range(dim))
                p = _sigmoid(z)
                err = (p - yi) * sw
                for j in range(dim):
                    grad_w[j] += err * xi[j]
                grad_b += err
                total_w += sw

            inv_n = 1.0 / max(1.0, total_w)
            for j in range(dim):
                self.weights[j] -= step_lr * (grad_w[j] * inv_n + self.l2_reg * self.weights[j])
            self.bias -= step_lr * (grad_b * inv_n)

        return self

    def predict_proba(self, rows: Sequence[Dict[str, Any]]) -> List[float]:
        X = self.scaler.transform(rows)
        dim = len(self.feature_names)
        out: List[float] = []
        for xi in X:
            z = self.bias + sum(self.weights[j] * xi[j] for j in range(dim))
            out.append(round(_sigmoid(z), 6))
        return out


# ---------------------------------------------------------------------------
# Unified Classification & Source Localization Metrics (Pure Python)
# ---------------------------------------------------------------------------


def _compute_roc_auc(y_true: Sequence[int], y_prob: Sequence[float]) -> Optional[float]:
    pos = sum(1 for y in y_true if y == 1)
    neg = len(y_true) - pos
    if pos == 0 or neg == 0:
        return None
    pairs = sorted(zip(y_prob, y_true), key=lambda kv: kv[0], reverse=True)
    tp = 0
    fp = 0
    prev_tpr = 0.0
    prev_fpr = 0.0
    auc = 0.0
    idx = 0
    n = len(pairs)
    while idx < n:
        score = pairs[idx][0]
        while idx < n and pairs[idx][0] == score:
            if pairs[idx][1] == 1:
                tp += 1
            else:
                fp += 1
            idx += 1
        tpr = tp / pos
        fpr = fp / neg
        auc += (fpr - prev_fpr) * (tpr + prev_tpr) * 0.5
        prev_tpr = tpr
        prev_fpr = fpr
    return round(auc, 4)


def _compute_pr_auc(y_true: Sequence[int], y_prob: Sequence[float]) -> Optional[float]:
    pos = sum(1 for y in y_true if y == 1)
    if pos == 0:
        return None
    pairs = sorted(zip(y_prob, y_true), key=lambda kv: kv[0], reverse=True)
    tp = 0
    fp = 0
    prev_rec = 0.0
    ap = 0.0
    idx = 0
    n = len(pairs)
    while idx < n:
        score = pairs[idx][0]
        while idx < n and pairs[idx][0] == score:
            if pairs[idx][1] == 1:
                tp += 1
            else:
                fp += 1
            idx += 1
        rec = tp / pos
        prec = tp / max(1, tp + fp)
        ap += (rec - prev_rec) * prec
        prev_rec = rec
    return round(ap, 4)


def compute_classification_metrics(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    threshold: float = 0.5,
    latencies_ms: Optional[Sequence[float]] = None,
) -> Dict[str, Any]:
    """Compute complete binary classification metrics + ROC/PR-AUC + latency stats."""
    if len(y_true) != len(y_prob):
        raise ValueError("y_true and y_prob must have identical lengths.")
    n = len(y_true)
    if n == 0:
        raise ValueError("Cannot compute metrics on zero samples.")

    tn = fp = fn = tp = 0
    for yt, yp in zip(y_true, y_prob):
        pred = 1 if yp >= threshold else 0
        if yt == 1 and pred == 1:
            tp += 1
        elif yt == 0 and pred == 1:
            fp += 1
        elif yt == 1 and pred == 0:
            fn += 1
        else:
            tn += 1

    acc = (tp + tn) / n
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fpr = fp / max(1, fp + tn)

    avg_lat = (sum(latencies_ms) / len(latencies_ms)) if latencies_ms else 0.0
    p95_lat = _percentile(latencies_ms, 0.95) if latencies_ms else 0.0

    return {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "roc_auc": _compute_roc_auc(y_true, y_prob),
        "pr_auc": _compute_pr_auc(y_true, y_prob),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "avg_latency_ms": round(avg_lat, 4),
        "p95_latency_ms": round(p95_lat, 4),
        "samples": n,
    }


def compute_source_localization_metrics(
    rows: Sequence[Dict[str, Any]],
    y_prob: Sequence[float],
    top_k: int = 3,
    threshold: float = 0.5,
) -> Dict[str, Any]:
    """
    Evaluate per-window Top-K source IP localization accuracy against ground-truth
    anomalous source IPs in each window.
    """
    by_window: Dict[int, List[Tuple[Dict[str, Any], float]]] = defaultdict(list)
    for row, prob in zip(rows, y_prob):
        by_window[int(row["window_id"])].append((row, float(prob)))

    attack_windows = 0
    hit_at_k = 0
    precision_sum = 0.0
    recall_sum = 0.0

    for items in by_window.values():
        gt_sources = {r["src_ip"] for r, _ in items if int(r["label"]) == 1}
        if not gt_sources:
            continue
        attack_windows += 1

        # Rank source IPs by maximum predicted anomaly probability in the window
        src_scores: Dict[str, float] = {}
        for r, p in items:
            ip = r["src_ip"]
            if ip not in src_scores or p > src_scores[ip]:
                src_scores[ip] = p

        ranked = sorted(src_scores.items(), key=lambda kv: kv[1], reverse=True)
        predicted_top_k = [ip for ip, score in ranked[:top_k] if score >= threshold]
        if not predicted_top_k and ranked:
            # Measure ranking quality even if calibrated below threshold
            top_ranked_ips = [ip for ip, _ in ranked[:top_k]]
        else:
            top_ranked_ips = predicted_top_k

        hits = set(top_ranked_ips) & gt_sources
        if hits:
            hit_at_k += 1
        precision_sum += len(hits) / max(1, len(top_ranked_ips))
        recall_sum += len(hits) / max(1, len(gt_sources))

    if attack_windows == 0:
        return {
            "evaluated_attack_windows": 0,
            "top_k": top_k,
            "hit_at_k": None,
            "precision_at_k": None,
            "recall_at_k": None,
        }

    return {
        "evaluated_attack_windows": attack_windows,
        "top_k": top_k,
        "hit_at_k": round(hit_at_k / attack_windows, 4),
        "precision_at_k": round(precision_sum / attack_windows, 4),
        "recall_at_k": round(recall_sum / attack_windows, 4),
    }


def timed_window_predictions(
    predict_fn: Callable[[Sequence[Dict[str, Any]]], Sequence[float]],
    rows: Sequence[Dict[str, Any]],
) -> Tuple[List[float], List[float]]:
    """Run predictions grouped by polling window and return aligned probabilities + per-window latencies (ms)."""
    by_window: Dict[int, List[Tuple[int, Dict[str, Any]]]] = defaultdict(list)
    for idx, r in enumerate(rows):
        by_window[int(r["window_id"])].append((idx, r))

    probs = [0.0] * len(rows)
    latencies: List[float] = []
    for wid in sorted(by_window.keys()):
        items = by_window[wid]
        win_rows = [r for _, r in items]
        t0 = time.perf_counter()
        win_probs = list(predict_fn(win_rows))
        latencies.append((time.perf_counter() - t0) * 1000.0)
        for (orig_idx, _), p in zip(items, win_probs):
            probs[orig_idx] = float(p)
    return probs, latencies
