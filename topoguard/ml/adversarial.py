#!/usr/bin/env python3
"""
TopoGuard-SDN — Defensive Adversarial Robustness Evaluation & Training (Stage 5)
--------------------------------------------------------------------------------
Operates purely on extracted PyTorch Geometric flow-graph feature tensors (offline
ML evaluation, no network packets). Evaluates and hardens the GNN classifier against:
  1. Bounded L-infinity PGD feature perturbation (timing/padding evasion)
  2. Traffic mimicry (blending anomalous edge features toward benign centroid)
  3. Low-and-slow feature profile (attenuated packet rate + extended duration)

Trains a robustly hardened TopoGuardGAT using min-max adversarial training and
prints REAL before-vs-after clean and adversarial accuracy on the held-out test split.

Usage:
  python3 -m ml.adversarial --csv data/flows_raw.csv --epsilon 0.25 --epochs 25
"""

import argparse
import json
from pathlib import Path
from typing import Dict, List

import joblib
import numpy as np
import torch
import torch.nn as nn
from torch_geometric.data import Data

from ml.graph_builder import (
    EDGE_FEATURE_DIM,
    NODE_FEATURE_DIM,
    build_dataset_from_dataframe,
    load_topology_meta,
)
from ml.models import GCNEdgeClassifier, TopoGuardGAT
from ml.preprocess import EDGE_FEATURE_COLS, load_and_clean_flows, time_based_window_split
from ml.train import evaluate_gnn


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ARTIFACTS_DIR = PROJECT_ROOT / "data" / "artifacts"


def pgd_perturb_flow_edges(
    model: nn.Module,
    graph: Data,
    epsilon: float = 0.25,
    steps: int = 5,
    alpha: float = 0.08,
) -> Data:
    """
    Generate L-infinity bounded PGD perturbations on positive (attack) flow edge
    features only, simulating an evasive actor trying to fool the GNN into predicting Normal.
    """
    g = graph.clone()
    pos_mask = g.flow_mask & (g.edge_y == 1)
    if not pos_mask.any():
        return g

    orig_attr = g.edge_attr.detach().clone()
    adv_attr = orig_attr.clone()
    criterion = nn.BCEWithLogitsLoss()

    for _ in range(steps):
        adv_attr.requires_grad_(True)
        logits = model(g.x, g.edge_index, adv_attr, g.edge_trust)
        # Maximize loss on positive flow edges (push prediction toward 0)
        loss = criterion(logits[pos_mask], g.edge_y[pos_mask].float())
        grad = torch.autograd.grad(loss, adv_attr)[0]

        with torch.no_grad():
            step_update = alpha * grad.sign()
            adv_attr[pos_mask] = adv_attr[pos_mask] + step_update[pos_mask]
            delta = torch.clamp(adv_attr - orig_attr, min=-epsilon, max=epsilon)
            adv_attr = (orig_attr + delta).detach()

    g.edge_attr = adv_attr
    return g


def mimicry_perturb_flow_edges(graph: Data, benign_centroid: torch.Tensor, blend: float = 0.35) -> Data:
    """Shift anomalous edge feature vectors partway toward the benign feature centroid."""
    g = graph.clone()
    pos_mask = g.flow_mask & (g.edge_y == 1)
    if pos_mask.any():
        centroid = benign_centroid.to(g.edge_attr.device)
        g.edge_attr = g.edge_attr.clone()
        g.edge_attr[pos_mask] = (1.0 - blend) * g.edge_attr[pos_mask] + blend * centroid
    return g


def low_and_slow_feature_shift(graph: Data) -> Data:
    """Simulate low-and-slow evasion on feature tensors (lower packet rate, longer duration)."""
    g = graph.clone()
    pos_mask = g.flow_mask & (g.edge_y == 1)
    if pos_mask.any():
        g.edge_attr = g.edge_attr.clone()
        pps_idx = EDGE_FEATURE_COLS.index("packets_per_sec")
        dur_idx = EDGE_FEATURE_COLS.index("duration_sec")
        iat_idx = EDGE_FEATURE_COLS.index("inter_arrival_ms")
        g.edge_attr[pos_mask, pps_idx] -= 0.45
        g.edge_attr[pos_mask, dur_idx] += 0.60
        g.edge_attr[pos_mask, iat_idx] += 0.40
    return g


def evaluate_robustness_suite(
    model: nn.Module,
    test_graphs: List[Data],
    benign_centroid: torch.Tensor,
    epsilon: float,
    device: torch.device,
) -> Dict[str, dict]:
    model = model.to(device)
    model.eval()

    clean_m, _, _ = evaluate_gnn(model, test_graphs, device)

    pgd_graphs = [pgd_perturb_flow_edges(model, g.to(device), epsilon=epsilon) for g in test_graphs]
    pgd_m, _, _ = evaluate_gnn(model, pgd_graphs, device)

    mim_graphs = [mimicry_perturb_flow_edges(g.to(device), benign_centroid) for g in test_graphs]
    mim_m, _, _ = evaluate_gnn(model, mim_graphs, device)

    slow_graphs = [low_and_slow_feature_shift(g.to(device)) for g in test_graphs]
    slow_m, _, _ = evaluate_gnn(model, slow_graphs, device)

    return {
        "clean": clean_m,
        "pgd_feature_perturbation": pgd_m,
        "traffic_mimicry": mim_m,
        "low_and_slow_shift": slow_m,
    }


def adversarial_train_gat(
    model: TopoGuardGAT,
    train_graphs: List[Data],
    val_graphs: List[Data],
    epochs: int,
    epsilon: float,
    lr: float,
    device: torch.device,
) -> TopoGuardGAT:
    """Min-max adversarial training mixing clean and PGD-perturbed graphs each epoch."""
    model = model.to(device)
    pos_count = sum(int((g.edge_y[g.flow_mask] == 1).sum().item()) for g in train_graphs)
    neg_count = sum(int((g.edge_y[g.flow_mask] == 0).sum().item()) for g in train_graphs)
    criterion = nn.BCEWithLogitsLoss(
        pos_weight=torch.tensor([max(1.0, neg_count / max(1, pos_count))], device=device)
    )
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=1e-4)

    for epoch in range(1, epochs + 1):
        model.train()
        for g in train_graphs:
            g = g.to(device)
            if not g.flow_mask.any():
                continue

            # Craft adversarial view under current weights
            model.eval()
            adv_g = pgd_perturb_flow_edges(model, g, epsilon=epsilon, steps=3, alpha=epsilon / 2.5)
            model.train()

            optimizer.zero_grad()
            clean_logits = model(g.x, g.edge_index, g.edge_attr, g.edge_trust)
            adv_logits = model(adv_g.x, adv_g.edge_index, adv_g.edge_attr, adv_g.edge_trust)
            loss_clean = criterion(clean_logits[g.flow_mask], g.edge_y[g.flow_mask].float())
            loss_adv = criterion(adv_logits[adv_g.flow_mask], adv_g.edge_y[adv_g.flow_mask].float())
            loss = 0.5 * loss_clean + 0.5 * loss_adv
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 2.0)
            optimizer.step()

        if epoch % max(1, epochs // 5) == 0 or epoch == epochs:
            val_m, _, _ = evaluate_gnn(model, val_graphs, device)
            print(f"  [AdvTrain Epoch {epoch:02d}/{epochs}] val_f1={val_m['f1']:.4f} val_acc={val_m['accuracy']:.4f}")

    return model


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="TopoGuard-SDN Adversarial Robustness Suite")
    parser.add_argument("--csv", default="data/flows_raw.csv", help="Flow CSV path.")
    parser.add_argument("--meta", default="data/topology_meta.json", help="Topology metadata JSON.")
    parser.add_argument("--epsilon", type=float, default=0.25, help="L-inf perturbation budget.")
    parser.add_argument("--epochs", type=int, default=20, help="Adversarial fine-tuning epochs.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    scaler_path = ARTIFACTS_DIR / "scaler.joblib"
    gnn_path = ARTIFACTS_DIR / "best_gnn.pt"
    gcn_path = ARTIFACTS_DIR / "gcn_baseline.pt"
    if not scaler_path.exists() or not gnn_path.exists():
        raise FileNotFoundError("Run `python3 -m ml.train` first to generate scaler and base models.")

    scaler = joblib.load(scaler_path)
    df = load_and_clean_flows(PROJECT_ROOT / args.csv)
    train_df, val_df, test_df = time_based_window_split(df)
    topo_meta = load_topology_meta(PROJECT_ROOT / args.meta)

    train_graphs = build_dataset_from_dataframe(train_df, topo_meta, scaler)
    val_graphs = build_dataset_from_dataframe(val_df, topo_meta, scaler)
    test_graphs = build_dataset_from_dataframe(test_df, topo_meta, scaler)

    # Benign centroid computed strictly from training split
    benign_edges = [
        g.edge_attr[g.flow_mask & (g.edge_y == 0)]
        for g in train_graphs
        if (g.flow_mask & (g.edge_y == 0)).any()
    ]
    benign_centroid = (
        torch.cat(benign_edges, dim=0).mean(dim=0)
        if benign_edges
        else torch.zeros(EDGE_FEATURE_DIM)
    )

    report = {}

    if gcn_path.exists():
        gcn = GCNEdgeClassifier(NODE_FEATURE_DIM, EDGE_FEATURE_DIM)
        gcn.load_state_dict(torch.load(gcn_path, map_location=device, weights_only=True))
        report["baseline_gcn"] = evaluate_robustness_suite(gcn, test_graphs, benign_centroid, args.epsilon, device)

    ckpt = torch.load(gnn_path, map_location=device, weights_only=True)
    gat = TopoGuardGAT(ckpt["node_in_dim"], ckpt["edge_in_dim"])
    gat.load_state_dict(ckpt["state_dict"])
    report["gat_before_adv_training"] = evaluate_robustness_suite(
        gat, test_graphs, benign_centroid, args.epsilon, device
    )

    print("\nRunning Adversarial Training on TopoGuard-GAT...")
    robust_gat = adversarial_train_gat(gat, train_graphs, val_graphs, args.epochs, args.epsilon, 5e-4, device)
    report["gat_after_adv_training"] = evaluate_robustness_suite(
        robust_gat, test_graphs, benign_centroid, args.epsilon, device
    )

    torch.save(
        {
            "state_dict": robust_gat.state_dict(),
            "node_in_dim": NODE_FEATURE_DIM,
            "edge_in_dim": EDGE_FEATURE_DIM,
        },
        ARTIFACTS_DIR / "best_gnn_robust.pt",
    )

    out_path = ARTIFACTS_DIR / "adversarial_eval.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print("\nReal Adversarial Evaluation Summary:")
    print(json.dumps(report, indent=2))
    print(f"Saved robustly trained model to {ARTIFACTS_DIR / 'best_gnn_robust.pt'}")


if __name__ == "__main__":
    main()
