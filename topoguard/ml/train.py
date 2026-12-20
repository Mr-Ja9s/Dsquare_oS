#!/usr/bin/env python3
"""
TopoGuard-SDN — Training & Chronological Evaluation Pipeline (Stage 3)
----------------------------------------------------------------------
Trains and evaluates:
  1. Random Forest baseline (tabular flows)
  2. Plain GCN edge classifier
  3. Proposed Robust Topology-Aware GATv2 edge classifier

All metrics are computed strictly from real model predictions on the held-out
future time window (and optional alternate-topology CSV via `--alt-csv`).
No metrics are hardcoded or faked.

Usage:
  python3 -m ml.train --csv data/flows_raw.csv --epochs 40
  python3 -m ml.train --csv data/flows_raw.csv --alt-csv data/flows_alt_topo.csv
"""

import argparse
import json
import time
from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from torch_geometric.data import Data

from ml.graph_builder import (
    EDGE_FEATURE_DIM,
    NODE_FEATURE_DIM,
    build_dataset_from_dataframe,
    load_topology_meta,
)
from ml.models import GCNEdgeClassifier, RandomForestBaseline, TopoGuardGAT
from ml.preprocess import (
    fit_and_save_scaler,
    load_and_clean_flows,
    summarize_splits,
    time_based_window_split,
    transform_edge_features,
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = PROJECT_ROOT / "data" / "artifacts"


def compute_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    threshold: float = 0.5,
    avg_latency_ms: float = 0.0,
) -> dict:
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / max(1, fp + tn)
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(float(fpr), 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "avg_detection_latency_ms": round(float(avg_latency_ms), 3),
        "samples": int(len(y_true)),
    }


def evaluate_gnn(
    model: nn.Module,
    graphs: List[Data],
    device: torch.device,
) -> Tuple[dict, np.ndarray, np.ndarray]:
    model.eval()
    all_true: List[np.ndarray] = []
    all_prob: List[np.ndarray] = []
    latencies: List[float] = []

    with torch.no_grad():
        for g in graphs:
            g = g.to(device)
            if not g.flow_mask.any():
                continue
            t0 = time.perf_counter()
            logits = model(g.x, g.edge_index, g.edge_attr, g.edge_trust)
            probs = torch.sigmoid(logits[g.flow_mask]).cpu().numpy()
            latencies.append((time.perf_counter() - t0) * 1000.0)

            all_prob.append(probs)
            all_true.append(g.edge_y[g.flow_mask].cpu().numpy())

    if not all_true:
        raise ValueError("Evaluation graph set contained zero active flow edges.")

    y_true = np.concatenate(all_true)
    y_prob = np.concatenate(all_prob)
    avg_lat = float(np.mean(latencies)) if latencies else 0.0
    return compute_metrics(y_true, y_prob, avg_latency_ms=avg_lat), y_true, y_prob


def train_gnn_model(
    model: nn.Module,
    train_graphs: List[Data],
    val_graphs: List[Data],
    epochs: int,
    lr: float,
    device: torch.device,
) -> Tuple[nn.Module, dict]:
    model = model.to(device)

    # Compute class weight from training flow edges to handle imbalanced normal/attack ratios
    pos_count = sum(int((g.edge_y[g.flow_mask] == 1).sum().item()) for g in train_graphs)
    neg_count = sum(int((g.edge_y[g.flow_mask] == 0).sum().item()) for g in train_graphs)
    pos_weight_val = max(1.0, neg_count / max(1, pos_count))
    criterion = nn.BCEWithLogitsLoss(
        pos_weight=torch.tensor([pos_weight_val], device=device)
    )
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)

    best_f1 = -1.0
    best_state = None
    best_val_metrics = {}

    has_val_flows = any(g.flow_mask.any().item() for g in val_graphs)
    eval_graphs = val_graphs if has_val_flows else train_graphs

    for epoch in range(1, epochs + 1):
        model.train()
        for g in train_graphs:
            g = g.to(device)
            if not g.flow_mask.any():
                continue
            optimizer.zero_grad()
            logits = model(g.x, g.edge_index, g.edge_attr, g.edge_trust)
            loss = criterion(logits[g.flow_mask], g.edge_y[g.flow_mask].float())
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            optimizer.step()

        val_metrics, _, _ = evaluate_gnn(model, eval_graphs, device)
        if val_metrics["f1"] >= best_f1:
            best_f1 = val_metrics["f1"]
            best_val_metrics = val_metrics
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

        if epoch % max(1, epochs // 5) == 0 or epoch == epochs:
            print(
                f"  [Epoch {epoch:02d}/{epochs}] val_acc={val_metrics['accuracy']:.4f} "
                f"val_f1={val_metrics['f1']:.4f} val_fpr={val_metrics['fpr']:.4f}"
            )

    if best_state is not None:
        model.load_state_dict(best_state)
    return model, best_val_metrics


def print_metrics_table(results: Dict[str, dict], heading: str) -> None:
    print(f"\n=== {heading} ===")
    header = f"{'Model':<28} {'Acc':>7} {'Prec':>7} {'Rec':>7} {'F1':>7} {'FPR':>7} {'Lat(ms)':>8}"
    print(header)
    print("-" * len(header))
    for name, m in results.items():
        print(
            f"{name:<28} {m['accuracy']:>7.4f} {m['precision']:>7.4f} "
            f"{m['recall']:>7.4f} {m['f1']:>7.4f} {m['fpr']:>7.4f} {m['avg_detection_latency_ms']:>8.3f}"
        )
        cm = m["confusion_matrix"]
        print(f"    Confusion Matrix: TN={cm['tn']} FP={cm['fp']} FN={cm['fn']} TP={cm['tp']}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train and evaluate TopoGuard-SDN models")
    parser.add_argument("--csv", default="data/flows_raw.csv", help="Primary training/test flow CSV.")
    parser.add_argument("--meta", default="data/topology_meta.json", help="Topology metadata JSON.")
    parser.add_argument("--alt-csv", default=None, help="Optional alternate-topology flow CSV for cross-topo eval.")
    parser.add_argument("--alt-meta", default=None, help="Optional alternate-topology metadata JSON.")
    parser.add_argument("--epochs", type=int, default=35, help="Training epochs for GNN models.")
    parser.add_argument("--lr", type=float, default=1e-3, help="Learning rate.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    csv_path = (PROJECT_ROOT / args.csv) if not Path(args.csv).is_absolute() else Path(args.csv)
    meta_path = (PROJECT_ROOT / args.meta) if not Path(args.meta).is_absolute() else Path(args.meta)

    print(f"Loading and cleaning flows from {csv_path}...")
    df = load_and_clean_flows(csv_path)
    train_df, val_df, test_df = time_based_window_split(df)
    split_summary = summarize_splits(train_df, val_df, test_df)
    print("Chronological Split:", json.dumps(split_summary, indent=2))

    scaler_path = ARTIFACTS_DIR / "scaler.joblib"
    scaler = fit_and_save_scaler(train_df, scaler_path)
    topo_meta = load_topology_meta(meta_path)

    train_graphs = build_dataset_from_dataframe(train_df, topo_meta, scaler)
    val_graphs = build_dataset_from_dataframe(val_df, topo_meta, scaler)
    test_graphs = build_dataset_from_dataframe(test_df, topo_meta, scaler)

    results: Dict[str, dict] = {}

    # (a) Random Forest Baseline
    print("\nTraining (a) Random Forest Baseline...")
    X_train = transform_edge_features(train_df, scaler)
    y_train = train_df["label"].to_numpy(dtype=int)
    X_test = transform_edge_features(test_df, scaler)
    y_test = test_df["label"].to_numpy(dtype=int)

    rf = RandomForestBaseline().fit(X_train, y_train)
    t0 = time.perf_counter()
    rf_probs = rf.predict_proba(X_test)
    rf_lat_ms = ((time.perf_counter() - t0) * 1000.0) / max(1, test_df["window_id"].nunique())
    results["Random Forest (Baseline)"] = compute_metrics(y_test, rf_probs, avg_latency_ms=rf_lat_ms)
    joblib.dump(rf, ARTIFACTS_DIR / "rf_baseline.joblib")

    # (b) Plain GCN
    print("\nTraining (b) Plain 2-Layer GCN...")
    gcn = GCNEdgeClassifier(NODE_FEATURE_DIM, EDGE_FEATURE_DIM)
    gcn, _ = train_gnn_model(gcn, train_graphs, val_graphs, args.epochs, args.lr, device)
    gcn_test_metrics, _, _ = evaluate_gnn(gcn, test_graphs, device)
    results["Plain GCN (2-Layer)"] = gcn_test_metrics
    torch.save(gcn.state_dict(), ARTIFACTS_DIR / "gcn_baseline.pt")

    # (c) Proposed Robust Topology-Aware GATv2
    print("\nTraining (c) Proposed Robust Topology-Aware GATv2...")
    gat = TopoGuardGAT(NODE_FEATURE_DIM, EDGE_FEATURE_DIM)
    gat, _ = train_gnn_model(gat, train_graphs, val_graphs, args.epochs, args.lr, device)
    gat_test_metrics, _, _ = evaluate_gnn(gat, test_graphs, device)
    results["Proposed TopoGuard-GAT"] = gat_test_metrics
    torch.save(
        {
            "state_dict": gat.state_dict(),
            "node_in_dim": NODE_FEATURE_DIM,
            "edge_in_dim": EDGE_FEATURE_DIM,
        },
        ARTIFACTS_DIR / "best_gnn.pt",
    )

    print_metrics_table(results, "Held-Out Future Time Window Evaluation")

    report = {
        "device": str(device),
        "splits": split_summary,
        "held_out_future_results": results,
    }

    # Optional Cross-Topology Generalization Evaluation
    if args.alt_csv:
        alt_csv_path = (PROJECT_ROOT / args.alt_csv) if not Path(args.alt_csv).is_absolute() else Path(args.alt_csv)
        alt_meta_path = (
            (PROJECT_ROOT / args.alt_meta)
            if args.alt_meta and not Path(args.alt_meta).is_absolute()
            else Path(args.alt_meta or meta_path)
        )
        alt_df = load_and_clean_flows(alt_csv_path)
        alt_meta = load_topology_meta(alt_meta_path)
        alt_graphs = build_dataset_from_dataframe(alt_df, alt_meta, scaler)

        alt_results = {
            "Random Forest (Baseline)": compute_metrics(
                alt_df["label"].to_numpy(dtype=int),
                rf.predict_proba(transform_edge_features(alt_df, scaler)),
            ),
            "Plain GCN (2-Layer)": evaluate_gnn(gcn, alt_graphs, device)[0],
            "Proposed TopoGuard-GAT": evaluate_gnn(gat, alt_graphs, device)[0],
        }
        print_metrics_table(alt_results, "Cross-Topology Generalization Evaluation")
        report["cross_topology_results"] = alt_results

    metrics_out = ARTIFACTS_DIR / "eval_metrics.json"
    with open(metrics_out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nSaved best model and real evaluation report to {ARTIFACTS_DIR}")


if __name__ == "__main__":
    main()
