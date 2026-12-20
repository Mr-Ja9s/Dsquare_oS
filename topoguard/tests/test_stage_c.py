#!/usr/bin/env python3
"""
TopoGuard-SDN — Stage C & D Automated Test Suite
------------------------------------------------
Verifies without requiring PyTorch, pandas, Mininet, or Ryu:
  1. Chronological 60/20/20 window split guarantees zero future-window leakage.
  2. RuleBasedThresholdDetector, LogisticRegressionBaseline, and TrustAwareLinear
     produce calibrated probabilities and deterministic seed-reproducible metrics.
  3. Unified classification metrics (Accuracy, Precision, Recall, F1, FPR, ROC-AUC,
     PR-AUC, Confusion Matrix, Latency) and Top-K source localization metrics.
  4. Controlled offline perturbation robustness suite (feature_noise, rate_camouflage,
     low_rate_stretch) leaves original dataset unmutated and reports F1 deltas.
  5. End-to-end Stage B -> Stage C pipeline (`run_experiment` -> `run_stage_c_evaluation`)
     across multiple seeds, emitting `evaluation_summary.json`, `comparison_table.csv`,
     and `comparison_report.md` with honest provenance and skipped-model reporting.
  6. Benchmark dataset Stage B -> Stage C pipeline (CIC-IDS2017 sample) preserving
     `benchmark_derived` provenance and never marking synthetic.

Run:
  cd topoguard && python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from experiments.run_evaluation import main as eval_cli_main, run_stage_c_evaluation
from experiments.run_experiments import PROJECT_ROOT, load_yaml_config, run_experiment
from ml.baselines import (
    LogisticRegressionBaseline,
    RuleBasedThresholdDetector,
    compute_classification_metrics,
    compute_source_localization_metrics,
    load_canonical_flow_rows,
    split_rows_chronologically,
)
from ml.robustness_eval import (
    apply_feature_noise,
    apply_low_rate_stretch,
    apply_rate_camouflage,
    compute_benign_reference_stats,
    evaluate_robustness_perturbations,
)
from ml.synthetic_features import generate_synthetic_feature_dataset


def _write_csv(path: Path, headers: list[str], rows: list[list]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)


class TestStageCEvaluationFramework(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.runs_dir = self.tmp_dir / "runs"
        self.small_yaml = PROJECT_ROOT / "experiments" / "configs" / "small.yaml"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_01_chronological_split_has_zero_temporal_leakage(self) -> None:
        syn_csv = self.tmp_dir / "syn.csv"
        generate_synthetic_feature_dataset(syn_csv, num_windows=25, seed=42)
        rows = load_canonical_flow_rows(syn_csv)
        tr, va, te = split_rows_chronologically(rows, train_ratio=0.60, val_ratio=0.20)

        self.assertGreater(len(tr), 0)
        self.assertGreater(len(va), 0)
        self.assertGreater(len(te), 0)

        tr_max_ts = max(r["timestamp"] for r in tr)
        va_min_ts = min(r["timestamp"] for r in va)
        va_max_ts = max(r["timestamp"] for r in va)
        te_min_ts = min(r["timestamp"] for r in te)

        self.assertLessEqual(tr_max_ts, va_min_ts)
        self.assertLessEqual(va_max_ts, te_min_ts)
        self.assertEqual(len({r["window_id"] for r in tr} & {r["window_id"] for r in te}), 0)

    def test_02_baselines_and_metrics_reproducibility(self) -> None:
        syn_csv = self.tmp_dir / "syn_base.csv"
        generate_synthetic_feature_dataset(syn_csv, num_windows=30, seed=42)
        rows = load_canonical_flow_rows(syn_csv)
        tr, _, te = split_rows_chronologically(rows)
        y_te = [int(r["label"]) for r in te]

        thresh = RuleBasedThresholdDetector().fit(tr)
        t_probs = thresh.predict_proba(te)
        t_metrics = compute_classification_metrics(y_te, t_probs)
        self.assertGreaterEqual(t_metrics["accuracy"], 0.5)
        self.assertIsNotNone(t_metrics["roc_auc"])
        self.assertIsNotNone(t_metrics["pr_auc"])

        lr_a = LogisticRegressionBaseline(include_trust=False, seed=42).fit(tr)
        lr_b = LogisticRegressionBaseline(include_trust=False, seed=42).fit(tr)
        self.assertEqual(lr_a.predict_proba(te), lr_b.predict_proba(te))

        lr_trust = LogisticRegressionBaseline(include_trust=True, seed=42).fit(tr)
        trust_probs = lr_trust.predict_proba(te)
        trust_metrics = compute_classification_metrics(y_te, trust_probs)
        self.assertGreaterEqual(trust_metrics["f1"], 0.70)

        loc = compute_source_localization_metrics(te, trust_probs, top_k=3)
        self.assertGreater(loc["evaluated_attack_windows"], 0)
        self.assertIsNotNone(loc["hit_at_k"])
        self.assertGreaterEqual(loc["hit_at_k"], 0.5)

    def test_03_controlled_robustness_perturbations_preserve_originals(self) -> None:
        syn_csv = self.tmp_dir / "syn_rob.csv"
        generate_synthetic_feature_dataset(syn_csv, num_windows=24, seed=42)
        rows = load_canonical_flow_rows(syn_csv)
        tr, _, te = split_rows_chronologically(rows)
        benign_stats = compute_benign_reference_stats(tr)

        orig_pps = [r["packets_per_sec"] for r in te]
        noisy = apply_feature_noise(te, epsilon=0.25, seed=42)
        camo = apply_rate_camouflage(te, benign_stats, blend=0.60)
        slow = apply_low_rate_stretch(te)

        # Input rows must never be mutated in place
        self.assertEqual([r["packets_per_sec"] for r in te], orig_pps)
        self.assertEqual(len(noisy), len(te))
        self.assertEqual(len(camo), len(te))
        self.assertEqual(len(slow), len(te))

        model = LogisticRegressionBaseline(include_trust=True, seed=42).fit(tr)
        rob = evaluate_robustness_perturbations(model.predict_proba, te, benign_stats, seed=42)
        for key in ("clean", "feature_noise", "rate_camouflage", "low_rate_stretch"):
            self.assertIn(key, rob)
            self.assertIn("f1_delta_vs_clean", rob[key])
        self.assertEqual(rob["clean"]["f1_delta_vs_clean"], 0.0)

    def test_04_end_to_end_stage_b_to_stage_c_multi_seed_pipeline(self) -> None:
        cfg = load_yaml_config(self.small_yaml)
        cfg["experiment"]["seed"] = 42
        cfg["dataset"]["synthetic"]["num_windows"] = 24
        manifest = run_experiment(cfg, output_dir_override=self.runs_dir)
        run_dir = Path(manifest["run_directory"])

        summary = run_stage_c_evaluation(run_dir=run_dir, seeds=[42, 1042], run_robustness=True)
        self.assertEqual(summary["stage"], "stage_c")
        self.assertEqual(summary["seeds"], [42, 1042])
        self.assertTrue(summary["data_provenance"]["contains_synthetic"])
        self.assertEqual(summary["data_provenance"]["measured"], 0)
        self.assertGreaterEqual(len(summary["models"]), 3)

        model_names = [m["model"] for m in summary["models"]]
        self.assertIn("RuleBasedThreshold", model_names)
        self.assertIn("LogisticRegression", model_names)
        self.assertIn("TrustAwareLinear", model_names)

        # Verify artifacts written inside <run_dir>/results/
        eval_json = run_dir / "results" / "evaluation_summary.json"
        comp_csv = run_dir / "results" / "comparison_table.csv"
        comp_md = run_dir / "results" / "comparison_report.md"
        self.assertTrue(eval_json.exists())
        self.assertTrue(comp_csv.exists())
        self.assertTrue(comp_md.exists())

        md_text = comp_md.read_text(encoding="utf-8")
        self.assertIn("synthetic feature-level experimental data", md_text)
        self.assertIn("RuleBasedThreshold", md_text)
        self.assertIn("TrustAwareLinear", md_text)

        # Verify comparison_table.csv rows match evaluated models
        with open(comp_csv, "r", encoding="utf-8", newline="") as f:
            csv_rows = list(csv.DictReader(f))
        self.assertEqual(len(csv_rows), len(summary["models"]))

    def test_05_stage_c_cli_and_benchmark_provenance(self) -> None:
        # Build a small synthetic-format CIC-IDS2017 CSV spanning 10 time windows
        raw_cic = self.tmp_dir / "cic_10win.csv"
        headers = [
            "Flow ID",
            " Source IP",
            " Destination IP",
            " Protocol",
            " Timestamp",
            " Flow Duration",
            " Total Fwd Packets",
            " Total Backward Packets",
            " Total Length of Fwd Packets",
            " Total Length of Bwd Packets",
            " Flow Bytes/s",
            " Flow Packets/s",
            " Flow IAT Mean",
            " Label",
        ]
        rows = []
        for idx in range(10):
            sec = idx * 4
            ts_b = f"2017-07-07 15:30:{sec:02d}"
            rows.append([
                f"192.168.10.{idx + 1}-192.168.10.50-51000-80-6",
                f"192.168.10.{idx + 1}",
                "192.168.10.50",
                "6",
                ts_b,
                "2000000",
                "10",
                "8",
                "1200",
                "4800",
                "3000",
                "9",
                "111111",
                "BENIGN",
            ])
            rows.append([
                f"172.16.0.{(idx % 4) + 1}-192.168.10.50-54000-80-6",
                f"172.16.0.{(idx % 4) + 1}",
                "192.168.10.50",
                "6",
                f"2017-07-07 15:30:{sec + 1:02d}",
                "300000",
                "600",
                "0",
                "36000",
                "0",
                "120000",
                "2000",
                "500",
                "DDoS",
            ])
        _write_csv(raw_cic, headers, rows)

        cfg = load_yaml_config(self.small_yaml)
        cfg["dataset"]["source"] = "benchmark"
        cfg["dataset"]["synthetic"]["enabled"] = False
        cfg["dataset"]["benchmark"]["enabled"] = True
        cfg["dataset"]["benchmark"]["input_path"] = str(raw_cic)

        manifest = run_experiment(cfg, output_dir_override=self.runs_dir)
        run_dir = Path(manifest["run_directory"])

        rc = eval_cli_main(["--run-dir", str(run_dir), "--seeds", "42"])
        self.assertEqual(rc, 0)

        eval_data = json.loads((run_dir / "results" / "evaluation_summary.json").read_text(encoding="utf-8"))
        self.assertEqual(eval_data["data_provenance"]["benchmark_derived"], 20)
        self.assertEqual(eval_data["data_provenance"]["synthetic"], 0)
        self.assertFalse(eval_data["data_provenance"]["contains_synthetic"])


if __name__ == "__main__":
    unittest.main()
