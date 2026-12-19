#!/usr/bin/env python3
"""
TopoGuard-SDN — End-to-End Evaluation Script (Stage 5)
------------------------------------------------------
Runs a reproducible evaluation across:
  1. Chronological held-out future window (Random Forest, Plain GCN, Base GAT, Robust GAT)
  2. Optional cross-topology generalization CSV (--alt-csv)
  3. Trust & IP-MAC-port consistency report
  4. Fast GNN explanation + source localization sample + optional offline SHAP summary

All numbers are measured from actual saved artifacts and real data.

Usage:
  python3 -m ml.evaluate --csv data/flows_raw.csv
  python3 -m ml.evaluate --csv data/flows_raw.csv --alt-csv data/flows_alt_topo.csv --shap
"""

import argparse
import json
from pathlib import Path

import joblib
import torch

from ml.explain import compute_offline_shap_summary, explain_window_prediction
from ml.graph_builder import (
    EDGE_FEATURE_DIM,
    NODE_FEATURE_DIM,
    build_dataset_from_dataframe,
    load_topology_meta,
)
from ml.models import GCNEdgeClassifier, TopoGuardGAT
from ml.preprocess import load_and_clean_flows, time_based_window_split, transform_edge_features
from ml.train import compute_metrics, evaluate_gnn, print_metrics_table
from ml.trust import compute_trust_report, load_observed_bindings


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
ARTIFACTS_DIR = DATA_DIR / "artifacts"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="TopoGuard-SDN Full Evaluation Script")
    parser.add_argument("--csv", default="data/flows_raw.csv", help="Primary flow CSV.")
    parser.add_argument("--meta", default="data/topology_meta.json", help="Topology metadata JSON.")
    parser.add_argument("--alt-csv", default=None, help="Optional alternate topology CSV.")
    parser.add_argument("--alt-meta", default=None, help="Optional alternate topology metadata JSON.")
    parser.add_argument("--shap", action="store_true", help="Run optional offline SHAP summary on RF baseline.")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    scaler_path = ARTIFACTS_DIR / "scaler.joblib"
    if not scaler_path.exists():
        raise FileNotFoundError("Scaler not found. Run `python3 -m ml.train` first.")

    scaler = joblib.load(scaler_path)
    topo_meta = load_topology_meta(PROJECT_ROOT / args.meta)
    bindings = load_observed_bindings(DATA_DIR / "observed_bindings.json")
    trust_norm, trust_reports = compute_trust_report(topo_meta, bindings)

    df = load_and_clean_flows(PROJECT_ROOT / args.csv)
    _, _, test_df = time_based_window_split(df)
    test_graphs = build_dataset_from_dataframe(test_df, topo_meta, scaler, trust_scores=trust_norm)

    results = {}

    rf_path = ARTIFACTS_DIR / "rf_baseline.joblib"
    rf = None
    if rf_path.exists():
        rf = joblib.load(rf_path)
        X_test = transform_edge_features(test_df, scaler)
        results["Random Forest (Baseline)"] = compute_metrics(
            test_df["label"].to_numpy(dtype=int), rf.predict_proba(X_test)
        )

    gcn_path = ARTIFACTS_DIR / "gcn_baseline.pt"
    if gcn_path.exists():
        gcn = GCNEdgeClassifier(NODE_FEATURE_DIM, EDGE_FEATURE_DIM)
        gcn.load_state_dict(torch.load(gcn_path, map_location=device, weights_only=True))
        results["Plain GCN (2-Layer)"] = evaluate_gnn(gcn, test_graphs, device)[0]

    best_gat = None
    for label, fname in [
        ("TopoGuard-GAT (Clean)", "best_gnn.pt"),
        ("TopoGuard-GAT (Adversarially Robust)", "best_gnn_robust.pt"),
    ]:
        fpath = ARTIFACTS_DIR / fname
        if fpath.exists():
            ckpt = torch.load(fpath, map_location=device, weights_only=True)
            gat = TopoGuardGAT(ckpt["node_in_dim"], ckpt["edge_in_dim"])
            gat.load_state_dict(ckpt["state_dict"])
            results[label] = evaluate_gnn(gat, test_graphs, device)[0]
            best_gat = gat

    print_metrics_table(results, "Held-Out Future Window Benchmark")

    sample_explanation = None
    if best_gat is not None and test_graphs:
        # Pick highest-risk window (or last window) for sample source localization + XAI output
        sample_g = next((g for g in reversed(test_graphs) if int(g.y.item()) == 1), test_graphs[-1])
        sample_explanation = explain_window_prediction(best_gat, sample_g, trust_scores=trust_norm, device=device)
        print("\n=== Sample Online Explanation & Source Localization ===")
        print("Prediction:", sample_explanation["prediction"], f"(risk={sample_explanation['risk_score']}/100)")
        print("Target Host:", sample_explanation["target_host"])
        print("Top Sources:", json.dumps(sample_explanation["top_suspicious_sources"][:3], indent=2))
        print("Explanation:", sample_explanation["explanation"])

    shap_summary = None
    if args.shap and rf is not None:
        print("\n=== Offline SHAP Feature Importance (Random Forest) ===")
        shap_summary = compute_offline_shap_summary(rf, transform_edge_features(test_df, scaler))
        for feat, val in shap_summary:
            print(f"  {feat:<22}: {val:.5f}")

    summary = {
        "held_out_future_results": results,
        "spoofing_alerts_detected": sum(1 for r in trust_reports if r["spoofing_detected"]),
        "sample_explanation": sample_explanation,
        "offline_shap": shap_summary,
    }

    if args.alt_csv and best_gat is not None:
        alt_df = load_and_clean_flows(PROJECT_ROOT / args.alt_csv)
        alt_meta = load_topology_meta(PROJECT_ROOT / (args.alt_meta or args.meta))
        alt_graphs = build_dataset_from_dataframe(alt_df, alt_meta, scaler, trust_scores=trust_norm)
        alt_res = {"TopoGuard-GAT (Cross-Topo)": evaluate_gnn(best_gat, alt_graphs, device)[0]}
        print_metrics_table(alt_res, "Cross-Topology Generalization")
        summary["cross_topology"] = alt_res

    out_path = ARTIFACTS_DIR / "final_evaluation.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(f"\nFull evaluation written to {out_path}")


if __name__ == "__main__":
    main()
