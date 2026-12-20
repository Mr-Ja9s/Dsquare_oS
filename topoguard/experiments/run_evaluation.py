#!/usr/bin/env python3
"""
TopoGuard-SDN — Stage C: Multi-Seed Baseline, Ablation & Robustness Evaluator
-----------------------------------------------------------------------------
Evaluates rule-based, tabular ML, and topology-aware GNN models on the EXACT
same chronological time-based split (60/20/20) from any Stage B run directory
or canonical Stage A flow CSV.

Models evaluated:
  Always available (zero heavy dependencies):
    1. RuleBasedThreshold    — Benign-quantile SDN PPS / fan-in sensor baseline
    2. LogisticRegression    — L2-regularized tabular flow-only linear baseline
    3. TrustAwareLinear      — Trust-augmented linear ablation (adds IP-MAC-port trust)

  Executed automatically when `requirements-ml.txt` + PyTorch/PyG are installed
  (honestly recorded in `skipped_models` otherwise — NEVER fabricated):
    4. RandomForest          — Existing `ml.models.RandomForestBaseline`
    5. PlainGCN              — Existing `ml.models.GCNEdgeClassifier`
    6. TopoGuardGAT_NoTrust  — Ablation: `TopoGuardGAT(trust_alpha=0.0)`
    7. TopoGuardGAT_Full     — Proposed `TopoGuardGAT(trust_alpha=0.35)` with trust weights

Artifacts written to `<run_dir>/results/` (or `--out-dir`):
  - evaluation_summary.json
  - comparison_table.csv
  - comparison_report.md

Usage:
  python3 -m experiments.run_evaluation --run-dir data/runs/<run_id> --seeds 42 1042 2042
  python3 -m experiments.run_evaluation --csv data/synthetic/synthetic_suite.csv --out-dir data/eval_out
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ml.baselines import (
    EDGE_FEATURE_NAMES,
    LogisticRegressionBaseline,
    RuleBasedThresholdDetector,
    compute_classification_metrics,
    compute_source_localization_metrics,
    load_canonical_flow_rows,
    split_rows_chronologically,
    timed_window_predictions,
)
from ml.robustness_eval import (
    compute_benign_reference_stats,
    evaluate_robustness_perturbations,
)
from ml.trust import compute_trust_report, load_observed_bindings

# Optional heavy ML / PyG imports — never crash if absent on lightweight cloud hosts
try:
    import numpy as np  # type: ignore[import-untyped]
    import pandas as pd  # type: ignore[import-untyped]
    from sklearn.preprocessing import StandardScaler  # type: ignore[import-untyped]
    from ml.models import RandomForestBaseline  # type: ignore[import-untyped]

    SKLEARN_STACK_AVAILABLE = True
except ImportError:
    np = None  # type: ignore[assignment]
    pd = None  # type: ignore[assignment]
    StandardScaler = None  # type: ignore[assignment]
    RandomForestBaseline = None  # type: ignore[assignment]
    SKLEARN_STACK_AVAILABLE = False

try:
    import torch  # type: ignore[import-untyped]
    from ml.graph_builder import (  # type: ignore[import-untyped]
        EDGE_FEATURE_DIM,
        NODE_FEATURE_DIM,
        build_dataset_from_dataframe,
        load_topology_meta,
    )
    from ml.models import GCNEdgeClassifier, TopoGuardGAT  # type: ignore[import-untyped]
    from ml.train import evaluate_gnn, train_gnn_model  # type: ignore[import-untyped]

    PYG_STACK_AVAILABLE = SKLEARN_STACK_AVAILABLE and True
except ImportError:
    torch = None  # type: ignore[assignment]
    PYG_STACK_AVAILABLE = False


PROJECT_ROOT = Path(__file__).resolve().parent.parent

AGGREGATE_METRIC_KEYS: Tuple[str, ...] = (
    "accuracy",
    "precision",
    "recall",
    "f1",
    "fpr",
    "roc_auc",
    "pr_auc",
    "avg_latency_ms",
    "p95_latency_ms",
    "localization_hit_at_3",
    "localization_precision_at_3",
    "localization_recall_at_3",
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mean_std(values: Sequence[Optional[float]]) -> Dict[str, Optional[float]]:
    clean = [float(v) for v in values if v is not None]
    if not clean:
        return {"mean": None, "std": None, "n": 0}
    mean_v = sum(clean) / len(clean)
    if len(clean) == 1:
        std_v = 0.0
    else:
        var_v = sum((x - mean_v) ** 2 for x in clean) / (len(clean) - 1)
        std_v = math.sqrt(max(0.0, var_v))
    return {"mean": round(mean_v, 4), "std": round(std_v, 4), "n": len(clean)}


def _detect_provenance_summary(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    prov_counter = Counter(str(r.get("data_provenance", "unknown")) for r in rows)
    src_counter = Counter(str(r.get("source_dataset", "unknown")) for r in rows)
    return {
        "measured": prov_counter.get("real_telemetry", 0),
        "benchmark_derived": prov_counter.get("benchmark", 0),
        "synthetic": prov_counter.get("synthetic", 0),
        "simulated": 0,
        "source_datasets": dict(src_counter),
        "contains_synthetic": prov_counter.get("synthetic", 0) > 0,
    }


def _evaluate_one_model_across_seeds(
    model_name: str,
    model_family: str,
    seeds: Sequence[int],
    train_rows: Sequence[Dict[str, Any]],
    val_rows: Sequence[Dict[str, Any]],
    test_rows: Sequence[Dict[str, Any]],
    benign_stats: Dict[str, float],
    builder_fn: Callable[[int], Callable[[Sequence[Dict[str, Any]]], Sequence[float]]],
    run_robustness: bool = True,
) -> Dict[str, Any]:
    """Train & evaluate a model for each random seed and aggregate mean ± std."""
    y_test = [int(r["label"]) for r in test_rows]
    per_seed: List[Dict[str, Any]] = []
    robustness_per_seed: List[Dict[str, Any]] = []

    for seed in seeds:
        t0 = time.perf_counter()
        predict_fn = builder_fn(seed)
        train_time_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        probs, lats = timed_window_predictions(predict_fn, test_rows)
        cls_metrics = compute_classification_metrics(y_test, probs, latencies_ms=lats)
        loc_metrics = compute_source_localization_metrics(test_rows, probs, top_k=3)

        seed_entry = {
            "seed": seed,
            "train_time_ms": train_time_ms,
            **cls_metrics,
            "localization_hit_at_3": loc_metrics["hit_at_k"],
            "localization_precision_at_3": loc_metrics["precision_at_k"],
            "localization_recall_at_3": loc_metrics["recall_at_k"],
            "localization_attack_windows": loc_metrics["evaluated_attack_windows"],
        }
        per_seed.append(seed_entry)

        if run_robustness:
            rob = evaluate_robustness_perturbations(
                predict_fn=predict_fn,
                test_rows=test_rows,
                benign_stats=benign_stats,
                seed=seed,
            )
            robustness_per_seed.append(rob)

    aggregate: Dict[str, Dict[str, Optional[float]]] = {}
    for key in AGGREGATE_METRIC_KEYS:
        aggregate[key] = _mean_std([entry.get(key) for entry in per_seed])

    robustness_agg: Dict[str, Dict[str, Any]] = {}
    if robustness_per_seed:
        for scenario_name in ("clean", "feature_noise", "rate_camouflage", "low_rate_stretch"):
            robustness_agg[scenario_name] = {
                "f1": _mean_std([r[scenario_name]["f1"] for r in robustness_per_seed]),
                "accuracy": _mean_std([r[scenario_name]["accuracy"] for r in robustness_per_seed]),
                "recall": _mean_std([r[scenario_name]["recall"] for r in robustness_per_seed]),
                "f1_delta_vs_clean": _mean_std(
                    [r[scenario_name]["f1_delta_vs_clean"] for r in robustness_per_seed]
                ),
            }

    return {
        "model": model_name,
        "family": model_family,
        "status": "completed",
        "seeds_evaluated": list(seeds),
        "aggregate": aggregate,
        "robustness": robustness_agg,
        "per_seed": per_seed,
    }


def _rows_to_matrix_np(rows: Sequence[Dict[str, Any]]) -> Any:
    arr = np.array(
        [[float(r.get(col, 0.0)) for col in EDGE_FEATURE_NAMES] for r in rows],
        dtype=np.float32,
    )
    return np.log1p(np.clip(arr, 0.0, None))


def _evaluate_optional_ml_models(
    seeds: Sequence[int],
    train_rows: Sequence[Dict[str, Any]],
    val_rows: Sequence[Dict[str, Any]],
    test_rows: Sequence[Dict[str, Any]],
    benign_stats: Dict[str, float],
    topo_meta_path: Optional[Path],
    bindings_path: Optional[Path],
    gnn_epochs: int,
    run_robustness: bool,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    """
    Execute Random Forest, Plain GCN, TopoGuardGAT (NoTrust ablation), and
    TopoGuardGAT (Full Trust-Weighted) if optional ML/PyG packages exist.
    Never fabricates results when packages are missing.
    """
    executed: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []

    if not SKLEARN_STACK_AVAILABLE:
        skipped.append(
            {
                "model": "RandomForest",
                "reason": "Skipped: optional packages `numpy`, `pandas`, and `scikit-learn` (requirements-ml.txt) are not installed.",
            }
        )
    else:
        scaler = StandardScaler()
        X_train = scaler.fit_transform(_rows_to_matrix_np(train_rows))
        y_train = np.array([int(r["label"]) for r in train_rows], dtype=int)

        def _build_rf(seed: int) -> Callable[[Sequence[Dict[str, Any]]], Sequence[float]]:
            rf = RandomForestBaseline(n_estimators=120, random_state=seed).fit(X_train, y_train)
            return lambda batch: [float(p) for p in rf.predict_proba(scaler.transform(_rows_to_matrix_np(batch)))]

        executed.append(
            _evaluate_one_model_across_seeds(
                model_name="RandomForest",
                model_family="tabular_ml",
                seeds=seeds,
                train_rows=train_rows,
                val_rows=val_rows,
                test_rows=test_rows,
                benign_stats=benign_stats,
                builder_fn=_build_rf,
                run_robustness=run_robustness,
            )
        )

    if not PYG_STACK_AVAILABLE:
        for gnn_name in ("PlainGCN", "TopoGuardGAT_NoTrust", "TopoGuardGAT_Full"):
            skipped.append(
                {
                    "model": gnn_name,
                    "reason": "Skipped: optional packages `torch` and `torch-geometric` are not installed in this environment.",
                }
            )
        return executed, skipped

    # PyTorch + PyG are installed — reuse existing graph_builder + ml/models.py + ml/train.py
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    topo_meta = load_topology_meta(topo_meta_path or (PROJECT_ROOT / "data" / "topology_meta.json"))
    bindings = load_observed_bindings(bindings_path) if bindings_path else {}
    trust_norm, _ = compute_trust_report(topo_meta, bindings)

    train_df = pd.DataFrame(train_rows)
    val_df = pd.DataFrame(val_rows)
    scaler = StandardScaler()
    scaler.fit(_rows_to_matrix_np(train_rows))

    train_graphs_trust = build_dataset_from_dataframe(train_df, topo_meta, scaler, trust_scores=trust_norm)
    val_graphs_trust = build_dataset_from_dataframe(val_df, topo_meta, scaler, trust_scores=trust_norm)
    uniform_trust = {k: 1.0 for k in trust_norm}
    train_graphs_unif = build_dataset_from_dataframe(train_df, topo_meta, scaler, trust_scores=uniform_trust)
    val_graphs_unif = build_dataset_from_dataframe(val_df, topo_meta, scaler, trust_scores=uniform_trust)

    def _make_gnn_predict(model_obj: Any, use_trust_map: Dict[str, float]) -> Callable[[Sequence[Dict[str, Any]]], Sequence[float]]:
        def _pred(batch_rows: Sequence[Dict[str, Any]]) -> Sequence[float]:
            bdf = pd.DataFrame(batch_rows)
            graphs = build_dataset_from_dataframe(bdf, topo_meta, scaler, trust_scores=use_trust_map)
            _, _, probs_arr = evaluate_gnn(model_obj, graphs, device)
            return [float(p) for p in probs_arr]

        return _pred

    gnn_specs = [
        ("PlainGCN", "gnn_baseline", False, lambda: GCNEdgeClassifier(NODE_FEATURE_DIM, EDGE_FEATURE_DIM)),
        ("TopoGuardGAT_NoTrust", "gnn_ablation", False, lambda: TopoGuardGAT(NODE_FEATURE_DIM, EDGE_FEATURE_DIM, trust_alpha=0.0)),
        ("TopoGuardGAT_Full", "gnn_proposed", True, lambda: TopoGuardGAT(NODE_FEATURE_DIM, EDGE_FEATURE_DIM, trust_alpha=0.35)),
    ]

    for m_name, m_fam, use_trust, ctor in gnn_specs:
        tr_g = train_graphs_trust if use_trust else train_graphs_unif
        va_g = val_graphs_trust if use_trust else val_graphs_unif
        t_map = trust_norm if use_trust else uniform_trust

        def _build_gnn(seed: int, _ctor=ctor, _tr=tr_g, _va=va_g, _tmap=t_map) -> Callable[[Sequence[Dict[str, Any]]], Sequence[float]]:
            torch.manual_seed(seed)
            model = _ctor()
            trained, _ = train_gnn_model(model, _tr, _va, epochs=gnn_epochs, lr=1e-3, device=device)
            return _make_gnn_predict(trained, _tmap)

        executed.append(
            _evaluate_one_model_across_seeds(
                model_name=m_name,
                model_family=m_fam,
                seeds=seeds,
                train_rows=train_rows,
                val_rows=val_rows,
                test_rows=test_rows,
                benign_stats=benign_stats,
                builder_fn=_build_gnn,
                run_robustness=run_robustness,
            )
        )

    return executed, skipped


# ---------------------------------------------------------------------------
# Report Writers (JSON, CSV, Markdown)
# ---------------------------------------------------------------------------


def write_comparison_csv(models: Sequence[Dict[str, Any]], csv_path: Path) -> None:
    headers = [
        "model",
        "family",
        "seeds_n",
        "accuracy_mean",
        "accuracy_std",
        "precision_mean",
        "precision_std",
        "recall_mean",
        "recall_std",
        "f1_mean",
        "f1_std",
        "fpr_mean",
        "fpr_std",
        "roc_auc_mean",
        "pr_auc_mean",
        "avg_latency_ms_mean",
        "localization_hit_at_3_mean",
        "robust_noise_f1_mean",
        "robust_camouflage_f1_mean",
        "robust_low_rate_f1_mean",
    ]
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        for m in models:
            agg = m["aggregate"]
            rob = m.get("robustness", {})
            writer.writerow(
                {
                    "model": m["model"],
                    "family": m["family"],
                    "seeds_n": len(m["seeds_evaluated"]),
                    "accuracy_mean": agg["accuracy"]["mean"],
                    "accuracy_std": agg["accuracy"]["std"],
                    "precision_mean": agg["precision"]["mean"],
                    "precision_std": agg["precision"]["std"],
                    "recall_mean": agg["recall"]["mean"],
                    "recall_std": agg["recall"]["std"],
                    "f1_mean": agg["f1"]["mean"],
                    "f1_std": agg["f1"]["std"],
                    "fpr_mean": agg["fpr"]["mean"],
                    "fpr_std": agg["fpr"]["std"],
                    "roc_auc_mean": agg["roc_auc"]["mean"],
                    "pr_auc_mean": agg["pr_auc"]["mean"],
                    "avg_latency_ms_mean": agg["avg_latency_ms"]["mean"],
                    "localization_hit_at_3_mean": agg["localization_hit_at_3"]["mean"],
                    "robust_noise_f1_mean": rob.get("feature_noise", {}).get("f1", {}).get("mean"),
                    "robust_camouflage_f1_mean": rob.get("rate_camouflage", {}).get("f1", {}).get("mean"),
                    "robust_low_rate_f1_mean": rob.get("low_rate_stretch", {}).get("f1", {}).get("mean"),
                }
            )


def render_comparison_markdown(summary: Dict[str, Any]) -> str:
    prov = summary["data_provenance"]
    lines: List[str] = [
        "# TopoGuard-SDN Stage C — Reproducible Evaluation Report",
        "",
        f"- **Evaluated At (UTC):** `{summary['evaluated_at_utc']}`",
        f"- **Source CSV:** `{summary['input_csv']}`",
        f"- **Seeds Evaluated:** `{summary['seeds']}`",
        f"- **Split Policy:** Chronological time-based (`{summary['split_ratios']}` — zero random shuffling across time)",
        f"- **Data Provenance:** measured=`{prov['measured']}`, benchmark_derived=`{prov['benchmark_derived']}`, synthetic=`{prov['synthetic']}`, simulated=`{prov['simulated']}`",
        "",
    ]

    if prov.get("contains_synthetic"):
        lines += [
            "> **Provenance Notice:** This evaluation includes **synthetic feature-level experimental data**. "
            "Results measure controlled offline behavior and must NOT be presented as live hardware measurements.",
            "",
        ]

    def _fmt(ms: Optional[Dict[str, Optional[float]]]) -> str:
        if not ms or ms.get("mean") is None:
            return "N/A"
        return f"{ms['mean']:.4f} ± {ms['std']:.4f}"

    lines += [
        "## 1. Held-Out Future Window Model Comparison (Mean ± Std across Seeds)",
        "",
        "| Model | Family | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | Hit@3 | Latency (ms) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in summary["models"]:
        a = m["aggregate"]
        lines.append(
            f"| `{m['model']}` | {m['family']} | {_fmt(a['accuracy'])} | {_fmt(a['precision'])} | "
            f"{_fmt(a['recall'])} | {_fmt(a['f1'])} | {_fmt(a['fpr'])} | {_fmt(a['roc_auc'])} | "
            f"{_fmt(a['localization_hit_at_3'])} | {_fmt(a['avg_latency_ms'])} |"
        )

    lines += [
        "",
        "## 2. Controlled Offline Feature Robustness (F1 Retention under Perturbation)",
        "",
        "| Model | Clean F1 | Feature Noise F1 | Rate Camouflage F1 | Low-Rate Stretch F1 |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for m in summary["models"]:
        rob = m.get("robustness", {})
        if not rob:
            continue
        lines.append(
            f"| `{m['model']}` | {_fmt(rob.get('clean', {}).get('f1'))} | "
            f"{_fmt(rob.get('feature_noise', {}).get('f1'))} | "
            f"{_fmt(rob.get('rate_camouflage', {}).get('f1'))} | "
            f"{_fmt(rob.get('low_rate_stretch', {}).get('f1'))} |"
        )

    if summary["skipped_models"]:
        lines += [
            "",
            "## 3. Skipped Models (Missing Optional Local ML Dependencies)",
            "",
        ]
        for s in summary["skipped_models"]:
            lines.append(f"- **`{s['model']}`**: {s['reason']}")

    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Main Stage C Orchestrator
# ---------------------------------------------------------------------------


def _locate_run_dataset(run_dir: Path) -> Tuple[Path, Optional[Path], Optional[Path]]:
    """Locate canonical dataset CSV, topology.json, and bindings snapshot inside a Stage B run directory."""
    results_dir = run_dir / "results"
    candidates = [
        results_dir / "benchmark_canonical.csv",
        results_dir / "synthetic_features.csv",
        results_dir / "live_benign_canonical.csv",
    ]
    csv_path = next((p for p in candidates if p.exists()), None)
    if csv_path is None:
        raise FileNotFoundError(
            f"No canonical dataset CSV found in {results_dir}. Run Stage B (`experiments/run_experiments.py`) first."
        )
    topo_path = (run_dir / "topology.json") if (run_dir / "topology.json").exists() else None
    bindings_candidates = [
        results_dir / "live_observed_bindings.json",
        results_dir / "synthetic_features_observed_bindings.json",
    ]
    bindings_path = next((p for p in bindings_candidates if p.exists()), None)
    return csv_path, topo_path, bindings_path


def run_stage_c_evaluation(
    *,
    run_dir: Optional[Path] = None,
    csv_path: Optional[Path] = None,
    out_dir: Optional[Path] = None,
    topo_meta_path: Optional[Path] = None,
    bindings_path: Optional[Path] = None,
    seeds: Sequence[int] = (42, 1042, 2042),
    train_ratio: float = 0.60,
    val_ratio: float = 0.20,
    gnn_epochs: int = 20,
    run_robustness: bool = True,
) -> Dict[str, Any]:
    """Execute reproducible Stage C baseline, ablation, localization, and robustness evaluation."""
    if run_dir is not None:
        resolved_csv, detected_topo, detected_bindings = _locate_run_dataset(run_dir)
        csv_path = csv_path or resolved_csv
        topo_meta_path = topo_meta_path or detected_topo
        bindings_path = bindings_path or detected_bindings
        out_dir = out_dir or (run_dir / "results")
    elif csv_path is not None:
        out_dir = out_dir or csv_path.parent
    else:
        raise ValueError("Provide either `run_dir` or `csv_path`.")

    if not seeds:
        raise ValueError("At least one random seed must be provided.")

    rows = load_canonical_flow_rows(csv_path)
    provenance = _detect_provenance_summary(rows)
    train_rows, val_rows, test_rows = split_rows_chronologically(
        rows, train_ratio=train_ratio, val_ratio=val_ratio
    )
    benign_stats = compute_benign_reference_stats(train_rows)

    models_results: List[Dict[str, Any]] = []

    # 1. Rule-Based SDN Threshold Detector (deterministic, zero external deps)
    models_results.append(
        _evaluate_one_model_across_seeds(
            model_name="RuleBasedThreshold",
            model_family="rule_based_sdn",
            seeds=seeds,
            train_rows=train_rows,
            val_rows=val_rows,
            test_rows=test_rows,
            benign_stats=benign_stats,
            builder_fn=lambda _s: RuleBasedThresholdDetector().fit(train_rows).predict_proba,
            run_robustness=run_robustness,
        )
    )

    # 2. Tabular Logistic Regression Baseline (no trust feature)
    models_results.append(
        _evaluate_one_model_across_seeds(
            model_name="LogisticRegression",
            model_family="tabular_linear",
            seeds=seeds,
            train_rows=train_rows,
            val_rows=val_rows,
            test_rows=test_rows,
            benign_stats=benign_stats,
            builder_fn=lambda s: LogisticRegressionBaseline(include_trust=False, seed=s).fit(train_rows).predict_proba,
            run_robustness=run_robustness,
        )
    )

    # 3. Trust-Aware Linear Ablation (adds IP-MAC-port trust score)
    models_results.append(
        _evaluate_one_model_across_seeds(
            model_name="TrustAwareLinear",
            model_family="trust_ablation_linear",
            seeds=seeds,
            train_rows=train_rows,
            val_rows=val_rows,
            test_rows=test_rows,
            benign_stats=benign_stats,
            builder_fn=lambda s: LogisticRegressionBaseline(include_trust=True, seed=s).fit(train_rows).predict_proba,
            run_robustness=run_robustness,
        )
    )

    # 4..7. Optional RandomForest, PlainGCN, TopoGuardGAT_NoTrust, TopoGuardGAT_Full
    opt_executed, opt_skipped = _evaluate_optional_ml_models(
        seeds=seeds,
        train_rows=train_rows,
        val_rows=val_rows,
        test_rows=test_rows,
        benign_stats=benign_stats,
        topo_meta_path=topo_meta_path,
        bindings_path=bindings_path,
        gnn_epochs=gnn_epochs,
        run_robustness=run_robustness,
    )
    models_results.extend(opt_executed)

    split_info = {
        "train_rows": len(train_rows),
        "val_rows": len(val_rows),
        "test_rows": len(test_rows),
        "train_positive": sum(1 for r in train_rows if r["label"] == 1),
        "val_positive": sum(1 for r in val_rows if r["label"] == 1),
        "test_positive": sum(1 for r in test_rows if r["label"] == 1),
        "train_windows": len({r["window_id"] for r in train_rows}),
        "val_windows": len({r["window_id"] for r in val_rows}),
        "test_windows": len({r["window_id"] for r in test_rows}),
    }

    summary: Dict[str, Any] = {
        "stage": "stage_c",
        "evaluated_at_utc": _utc_now_iso(),
        "run_dir": str(run_dir) if run_dir else None,
        "input_csv": str(csv_path),
        "seeds": [int(s) for s in seeds],
        "split_ratios": {
            "train": train_ratio,
            "val": val_ratio,
            "test": round(1.0 - train_ratio - val_ratio, 4),
        },
        "split_summary": split_info,
        "data_provenance": provenance,
        "ml_stack_available": {
            "sklearn_pandas_numpy": SKLEARN_STACK_AVAILABLE,
            "torch_pyg": PYG_STACK_AVAILABLE,
        },
        "models": models_results,
        "skipped_models": opt_skipped,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    summary_json_path = out_dir / "evaluation_summary.json"
    comp_csv_path = out_dir / "comparison_table.csv"
    comp_md_path = out_dir / "comparison_report.md"

    summary["artifacts"] = {
        "evaluation_summary_json": str(summary_json_path),
        "comparison_table_csv": str(comp_csv_path),
        "comparison_report_md": str(comp_md_path),
    }

    summary_json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    write_comparison_csv(models_results, comp_csv_path)
    comp_md_path.write_text(render_comparison_markdown(summary), encoding="utf-8")
    return summary


def _resolve_cli_path(path_str: str) -> Path:
    p = Path(path_str)
    if p.is_absolute() or p.exists():
        return p.resolve()
    return PROJECT_ROOT / p


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="TopoGuard-SDN Stage C — Multi-Seed Baseline, Ablation & Robustness Evaluator"
    )
    parser.add_argument("--run-dir", default=None, help="Path to a Stage B run directory (data/runs/<run_id>).")
    parser.add_argument("--csv", default=None, help="Direct path to a canonical Stage A/B flow CSV.")
    parser.add_argument("--out-dir", default=None, help="Output directory for Stage C reports.")
    parser.add_argument("--meta", default=None, help="Optional topology.json path.")
    parser.add_argument("--seeds", nargs="+", type=int, default=[42, 1042, 2042], help="Random seeds to evaluate.")
    parser.add_argument("--gnn-epochs", type=int, default=20, help="Training epochs for PyG models when installed.")
    parser.add_argument("--skip-robustness", action="store_true", help="Skip controlled perturbation robustness checks.")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if not args.run_dir and not args.csv:
        print("ERROR: Provide either --run-dir or --csv.", file=sys.stderr)
        return 2

    summary = run_stage_c_evaluation(
        run_dir=_resolve_cli_path(args.run_dir) if args.run_dir else None,
        csv_path=_resolve_cli_path(args.csv) if args.csv else None,
        out_dir=_resolve_cli_path(args.out_dir) if args.out_dir else None,
        topo_meta_path=_resolve_cli_path(args.meta) if args.meta else None,
        seeds=args.seeds,
        gnn_epochs=args.gnn_epochs,
        run_robustness=not args.skip_robustness,
    )

    print(
        json.dumps(
            {
                "evaluated_at_utc": summary["evaluated_at_utc"],
                "data_provenance": summary["data_provenance"],
                "models_evaluated": [
                    {
                        "model": m["model"],
                        "f1": m["aggregate"]["f1"],
                        "accuracy": m["aggregate"]["accuracy"],
                        "fpr": m["aggregate"]["fpr"],
                        "hit_at_3": m["aggregate"]["localization_hit_at_3"],
                    }
                    for m in summary["models"]
                ],
                "skipped_models": summary["skipped_models"],
                "artifacts": summary["artifacts"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
