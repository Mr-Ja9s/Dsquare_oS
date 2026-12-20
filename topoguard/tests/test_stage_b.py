#!/usr/bin/env python3
"""
TopoGuard-SDN — Stage B Automated Test Suite
--------------------------------------------
Verifies all Stage B requirements without requiring Mininet or a running Ryu controller:
  1. YAML configuration loading (`small.yaml`, `medium.yaml`).
  2. Invalid configuration handling (schema, types, safety subnet enforcement).
  3. Random seed reproducibility.
  4. Unique run directory creation.
  5. Benchmark ingestion integration (CIC-IDS2017, UNSW-NB15, InSDN).
  6. Synthetic feature generation integration (small 3-switch & medium 4-switch).
  7. Strict provenance preservation (measured / benchmark_derived / synthetic / simulated).
  8. Manifest CSV generation and schema integrity.
  9. Validation report generation (reusing Stage A `ml/dataset_validator.py`).
 10. Graceful handling when Mininet or Ryu is unavailable (no silent synthetic fallback).
 11. Error logging and incomplete/failed experiment handling.
 12. CLI entrypoint behavior (`--config`, `--source`, `--benchmark-input`, `--strict`).

Run:
  cd topoguard && python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import copy
import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from experiments.run_experiments import (
    MANIFEST_CSV_COLUMNS,
    PROJECT_ROOT,
    ConfigValidationError,
    load_yaml_config,
    main as cli_main,
    run_experiment,
    validate_experiment_config,
)
from ml.synthetic_features import SYNTHETIC_PATTERNS


def _write_csv(path: Path, headers: list[str], rows: list[list]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)


def _read_csv_dicts(path: Path) -> list[dict]:
    with open(path, "r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


class TestStageBExperimentRunner(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.runs_dir = self.tmp_dir / "runs"
        self.small_yaml = PROJECT_ROOT / "experiments" / "configs" / "small.yaml"
        self.medium_yaml = PROJECT_ROOT / "experiments" / "configs" / "medium.yaml"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _create_sample_cic2017(self, path: Path) -> Path:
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
        rows = [
            ["192.168.10.5-192.168.10.50-51234-80-6", "192.168.10.5", "192.168.10.50", "6", "7/7/2017 3:30:01 PM", "2000000", "10", "8", "1200", "4800", "3000", "9", "111111", "BENIGN"],
            ["172.16.0.1-192.168.10.50-54321-80-6", "172.16.0.1", "192.168.10.50", "6", "7/7/2017 3:30:05 PM", "500000", "500", "0", "30000", "0", "60000", "1000", "1000", "DDoS"],
            ["172.16.0.1-192.168.10.50-54322-80-6", "172.16.0.1", "192.168.10.50", "6", "7/7/2017 3:30:09 PM", "400000", "400", "0", "24000", "0", "60000", "1000", "1000", "DDoS"],
            ["192.168.10.8-192.168.10.50-51235-443-6", "192.168.10.8", "192.168.10.50", "6", "7/7/2017 3:30:13 PM", "1500000", "12", "10", "1500", "5500", "4666.6", "14.6", "68000", "BENIGN"],
            ["192.168.10.9-192.168.10.50-51236-443-6", "192.168.10.9", "192.168.10.50", "6", "7/7/2017 3:30:18 PM", "1200000", "6", "6", "600", "2400", "2500", "10", "100000", "BENIGN"],
        ]
        _write_csv(path, headers, rows)
        return path

    def test_01_yaml_configuration_loading(self) -> None:
        small_cfg = load_yaml_config(self.small_yaml)
        medium_cfg = load_yaml_config(self.medium_yaml)

        self.assertEqual(small_cfg["topology"]["id"], "small")
        self.assertEqual(small_cfg["topology"]["mininet_topo"], "standard")
        self.assertEqual(small_cfg["experiment"]["seed"], 42)
        self.assertEqual(small_cfg["dataset"]["source"], "synthetic")

        self.assertEqual(medium_cfg["topology"]["id"], "medium")
        self.assertEqual(medium_cfg["topology"]["mininet_topo"], "alt")
        self.assertEqual(medium_cfg["experiment"]["seed"], 1042)
        self.assertEqual(medium_cfg["dataset"]["synthetic"]["num_windows"], 36)

    def test_02_invalid_configuration_handling(self) -> None:
        base_cfg = load_yaml_config(self.small_yaml)

        # Missing required top-level section
        bad_missing = copy.deepcopy(base_cfg)
        del bad_missing["topology"]
        with self.assertRaises(ConfigValidationError):
            validate_experiment_config(bad_missing)

        # Negative seed
        bad_seed = copy.deepcopy(base_cfg)
        bad_seed["experiment"]["seed"] = -5
        with self.assertRaises(ConfigValidationError):
            validate_experiment_config(bad_seed)

        # Mismatched topology id vs mininet_topo
        bad_topo = copy.deepcopy(base_cfg)
        bad_topo["topology"]["id"] = "small"
        bad_topo["topology"]["mininet_topo"] = "alt"
        with self.assertRaises(ConfigValidationError):
            validate_experiment_config(bad_topo)

        # SAFETY CHECK: target IP outside isolated Mininet 10.0.0.0/24 subnet
        bad_target = copy.deepcopy(base_cfg)
        bad_target["traffic_collection"]["target_ip"] = "8.8.8.8"
        with self.assertRaises(ConfigValidationError) as ctx:
            validate_experiment_config(bad_target)
        self.assertIn("SAFETY VIOLATION", str(ctx.exception))

        # Split ratios not summing to 1.0
        bad_splits = copy.deepcopy(base_cfg)
        bad_splits["feature_processing"]["train_ratio"] = 0.80
        with self.assertRaises(ConfigValidationError):
            validate_experiment_config(bad_splits)

        # Unknown synthetic pattern
        bad_pat = copy.deepcopy(base_cfg)
        bad_pat["dataset"]["synthetic"]["patterns"] = ["normal", "not_a_real_pattern"]
        with self.assertRaises(ConfigValidationError):
            validate_experiment_config(bad_pat)

        # Missing file raises FileNotFoundError
        with self.assertRaises(FileNotFoundError):
            load_yaml_config(self.tmp_dir / "nonexistent.yaml")

    def test_03_random_seed_reproducibility(self) -> None:
        cfg_a = load_yaml_config(self.small_yaml)
        cfg_a["experiment"]["seed"] = 777
        cfg_b = copy.deepcopy(cfg_a)

        res_a = run_experiment(cfg_a, output_dir_override=self.runs_dir)
        res_b = run_experiment(cfg_b, output_dir_override=self.runs_dir)

        csv_a = Path(res_a["run_directory"]) / "results" / "synthetic_features.csv"
        csv_b = Path(res_b["run_directory"]) / "results" / "synthetic_features.csv"
        self.assertEqual(csv_a.read_text(encoding="utf-8"), csv_b.read_text(encoding="utf-8"))
        self.assertEqual(res_a["original_labels"], res_b["original_labels"])

        # Different seed produces different values
        cfg_c = copy.deepcopy(cfg_a)
        cfg_c["experiment"]["seed"] = 999
        res_c = run_experiment(cfg_c, output_dir_override=self.runs_dir)
        csv_c = Path(res_c["run_directory"]) / "results" / "synthetic_features.csv"
        self.assertNotEqual(csv_a.read_text(encoding="utf-8"), csv_c.read_text(encoding="utf-8"))

    def test_04_unique_run_directory_creation(self) -> None:
        cfg = load_yaml_config(self.small_yaml)
        res1 = run_experiment(cfg, output_dir_override=self.runs_dir, run_id_override="fixed_id_test")
        res2 = run_experiment(cfg, output_dir_override=self.runs_dir, run_id_override="fixed_id_test")

        self.assertNotEqual(res1["run_id"], res2["run_id"])
        self.assertNotEqual(res1["run_directory"], res2["run_directory"])
        self.assertTrue(Path(res1["run_directory"]).is_dir())
        self.assertTrue(Path(res2["run_directory"]).is_dir())

    def test_05_benchmark_ingestion_integration(self) -> None:
        raw_cic = self._create_sample_cic2017(self.tmp_dir / "cic2017.csv")
        cfg = load_yaml_config(self.small_yaml)
        cfg["dataset"]["source"] = "benchmark"
        cfg["dataset"]["synthetic"]["enabled"] = False
        cfg["dataset"]["benchmark"]["enabled"] = True
        cfg["dataset"]["benchmark"]["format"] = "auto"
        cfg["dataset"]["benchmark"]["input_path"] = str(raw_cic)

        manifest = run_experiment(cfg, output_dir_override=self.runs_dir)
        run_dir = Path(manifest["run_directory"])

        self.assertEqual(manifest["validation_status"], "PASS")
        self.assertEqual(manifest["data_provenance"]["benchmark_derived"], 5)
        self.assertEqual(manifest["data_provenance"]["synthetic"], 0)
        self.assertEqual(manifest["data_provenance"]["measured"], 0)
        self.assertEqual(manifest["original_labels"].get("BENIGN"), 3)
        self.assertEqual(manifest["original_labels"].get("DDoS"), 2)

        # Verify original timestamps and labels preserved in manifest.csv
        m_rows = _read_csv_dicts(run_dir / "manifest.csv")
        self.assertEqual(len(m_rows), 5)
        self.assertEqual(m_rows[0]["original_timestamp"], "7/7/2017 3:30:01 PM")
        self.assertEqual(m_rows[1]["original_label"], "DDoS")
        self.assertEqual(m_rows[1]["data_provenance"], "benchmark")
        self.assertEqual(m_rows[1]["is_synthetic"], "0")
        self.assertEqual(m_rows[1]["source_dataset"], "cic_ids2017")

        # Dataset metadata includes SHA-256 checksum
        ds_meta = json.loads((run_dir / "dataset_metadata.json").read_text(encoding="utf-8"))
        self.assertEqual(len(ds_meta["sources"]["benchmark"]["input_sha256"]), 64)

        # collection_metadata.json was NOT requested, so it must NOT exist and must be listed unavailable
        self.assertFalse((run_dir / "collection_metadata.json").exists())
        self.assertIn("collection_metadata.json", manifest["unavailable_artifacts"])

    def test_06_synthetic_feature_generation_small_and_medium(self) -> None:
        for yaml_path, expected_switches in ((self.small_yaml, 3), (self.medium_yaml, 4)):
            cfg = load_yaml_config(yaml_path)
            manifest = run_experiment(cfg, output_dir_override=self.runs_dir)
            run_dir = Path(manifest["run_directory"])

            self.assertEqual(manifest["status"], "completed")
            self.assertEqual(manifest["validation_status"], "PASS")
            self.assertGreater(manifest["data_provenance"]["synthetic"], 0)
            self.assertEqual(manifest["data_provenance"]["measured"], 0)
            self.assertEqual(manifest["data_provenance"]["benchmark_derived"], 0)

            topo = json.loads((run_dir / "topology.json").read_text(encoding="utf-8"))
            self.assertEqual(topo["switch_count"], expected_switches)
            self.assertFalse(topo["live_mininet_verified"])

            # Verify all 5 synthetic patterns generated & trust report executed
            ds_meta = json.loads((run_dir / "dataset_metadata.json").read_text(encoding="utf-8"))
            pat_counts = ds_meta["sources"]["synthetic"]["generation_summary"]["pattern_counts"]
            for pat in SYNTHETIC_PATTERNS:
                self.assertGreater(pat_counts[pat], 0)

            trust_path = run_dir / "results" / "trust_report.json"
            self.assertTrue(trust_path.exists())
            trust = json.loads(trust_path.read_text(encoding="utf-8"))
            self.assertTrue(trust["is_synthetic_bindings"])
            self.assertGreaterEqual(trust["spoofing_anomalies_flagged"], 2)

    def test_07_provenance_preservation_and_manifest_csv_multi_source(self) -> None:
        raw_cic = self._create_sample_cic2017(self.tmp_dir / "cic_multi.csv")
        cfg = load_yaml_config(self.small_yaml)
        cfg["dataset"]["source"] = "multi"
        cfg["dataset"]["benchmark"]["enabled"] = True
        cfg["dataset"]["benchmark"]["input_path"] = str(raw_cic)
        cfg["dataset"]["synthetic"]["enabled"] = True
        cfg["dataset"]["synthetic"]["num_windows"] = 12

        manifest = run_experiment(cfg, output_dir_override=self.runs_dir)
        run_dir = Path(manifest["run_directory"])

        self.assertEqual(manifest["validation_status"], "PASS")
        self.assertEqual(manifest["data_provenance"]["benchmark_derived"], 5)
        self.assertGreater(manifest["data_provenance"]["synthetic"], 40)
        self.assertEqual(manifest["data_provenance"]["measured"], 0)
        self.assertEqual(manifest["data_provenance"]["simulated"], 0)

        # Verify manifest.csv headers, strict separation via source_file, and provenance consistency
        m_path = run_dir / "manifest.csv"
        rows = _read_csv_dicts(m_path)
        self.assertEqual(list(rows[0].keys()), MANIFEST_CSV_COLUMNS)
        self.assertEqual(len(rows), manifest["total_records"])

        bench_rows = [r for r in rows if r["data_provenance"] == "benchmark"]
        syn_rows = [r for r in rows if r["data_provenance"] == "synthetic"]
        self.assertEqual(len(bench_rows), 5)
        self.assertGreater(len(syn_rows), 40)
        self.assertTrue(all(r["is_synthetic"] == "0" and r["source_file"] == "results/benchmark_canonical.csv" for r in bench_rows))
        self.assertTrue(all(r["is_synthetic"] == "1" and r["source_file"] == "results/synthetic_features.csv" for r in syn_rows))

    def test_08_validation_report_generation(self) -> None:
        cfg = load_yaml_config(self.small_yaml)
        manifest = run_experiment(cfg, output_dir_override=self.runs_dir)
        run_dir = Path(manifest["run_directory"])

        val_path = run_dir / "validation_report.json"
        self.assertTrue(val_path.exists())
        val = json.loads(val_path.read_text(encoding="utf-8"))

        self.assertEqual(val["status"], "PASS")
        self.assertEqual(val["checks"]["config_completeness"]["status"], "PASS")
        self.assertEqual(val["checks"]["random_seed_recording"]["status"], "PASS")
        self.assertEqual(val["checks"]["random_seed_recording"]["seed"], 42)
        self.assertEqual(val["checks"]["manifest_csv"]["status"], "PASS")
        self.assertEqual(val["checks"]["datasets"]["synthetic"]["status"], "PASS")
        self.assertTrue((run_dir / "results" / "synthetic_features_validation.md").exists())

    def test_09_graceful_handling_when_mininet_or_ryu_unavailable(self) -> None:
        cfg = load_yaml_config(self.small_yaml)
        cfg["dataset"]["source"] = "live_benign"
        cfg["dataset"]["synthetic"]["enabled"] = False
        cfg["dataset"]["benchmark"]["enabled"] = False
        cfg["traffic_collection"]["enabled"] = True

        fake_prereqs = {
            "ready": False,
            "is_linux": True,
            "is_root": False,
            "mininet_available": False,
            "ryu_manager_path": None,
            "controller_probe": {
                "reachable": False,
                "rest_url": "http://127.0.0.1:8080/stats/switches",
                "http_status": None,
                "connected_dpids": [],
                "error": "Connection refused",
            },
            "missing_prerequisites": [
                "Mininet Python package ('mininet') is not installed",
                "Ryu controller not reachable at http://127.0.0.1:8080/stats/switches",
            ],
        }
        with mock.patch("experiments.run_experiments.check_live_sdn_prerequisites", return_value=fake_prereqs):
            manifest = run_experiment(cfg, output_dir_override=self.runs_dir)

        run_dir = Path(manifest["run_directory"])
        # Must report incomplete/skipped honestly, NEVER silently generate synthetic data
        self.assertEqual(manifest["status"], "incomplete")
        self.assertEqual(manifest["processing_status"]["live_collection"], "skipped")
        self.assertEqual(manifest["data_provenance"]["measured"], 0)
        self.assertEqual(manifest["data_provenance"]["synthetic"], 0)
        self.assertEqual(manifest["total_records"], 0)
        self.assertFalse((run_dir / "manifest.csv").exists())
        self.assertIn("manifest.csv", manifest["unavailable_artifacts"])

        coll = json.loads((run_dir / "collection_metadata.json").read_text(encoding="utf-8"))
        self.assertEqual(coll["status"], "skipped")
        self.assertFalse(coll["synthetic_substitution_used"])
        self.assertGreaterEqual(len(coll["prerequisites"]["missing"]), 2)

    def test_10_error_logging_and_incomplete_experiment_handling(self) -> None:
        cfg = load_yaml_config(self.small_yaml)
        cfg["dataset"]["source"] = "benchmark"
        cfg["dataset"]["synthetic"]["enabled"] = False
        cfg["dataset"]["benchmark"]["enabled"] = True
        cfg["dataset"]["benchmark"]["input_path"] = str(self.tmp_dir / "does_not_exist.csv")

        manifest = run_experiment(cfg, output_dir_override=self.runs_dir)
        run_dir = Path(manifest["run_directory"])

        self.assertEqual(manifest["status"], "failed")
        self.assertEqual(manifest["processing_status"]["benchmark_ingestion"], "failed")
        self.assertGreaterEqual(len(manifest["errors"]), 1)
        self.assertEqual(manifest["errors"][0]["error_type"], "FileNotFoundError")

        log_text = (run_dir / "logs" / "experiment.log").read_text(encoding="utf-8")
        self.assertIn("Benchmark ingestion failed", log_text)
        self.assertTrue((run_dir / "manifest.json").exists())
        self.assertTrue((run_dir / "validation_report.json").exists())

    def test_11_cli_entrypoint_and_strict_mode(self) -> None:
        exit_ok = cli_main(
            [
                "--config",
                str(self.small_yaml),
                "--seed",
                "123",
                "--output-dir",
                str(self.runs_dir),
                "--strict",
            ]
        )
        self.assertEqual(exit_ok, 0)

        exit_fail = cli_main(
            [
                "--config",
                str(self.small_yaml),
                "--source",
                "benchmark",
                "--benchmark-input",
                str(self.tmp_dir / "missing.csv"),
                "--output-dir",
                str(self.runs_dir),
                "--strict",
            ]
        )
        self.assertEqual(exit_fail, 1)


if __name__ == "__main__":
    unittest.main()
