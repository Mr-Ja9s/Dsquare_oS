#!/usr/bin/env python3
"""
TopoGuard-SDN — Stage A Automated Test Suite
--------------------------------------------
Verifies:
  1. Benchmark ingestion (CIC-IDS2017, CIC-DDoS2019, UNSW-NB15, InSDN) & Ryu telemetry.
  2. Preservation of original timestamps and ground-truth labels.
  3. Common feature-mapping layer compatibility with `ml/preprocess.py`.
  4. Synthetic flow-feature generation across all 5 patterns with strict synthetic marking
     and offline `ml/trust.py` spoofing-detection integration.
  5. Dataset validation checks (missing values, duplicates, types, label contradictions,
     provenance mismatches) and JSON + Markdown report generation.

Run:
  cd topoguard && python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from ml.dataset_ingestion import detect_dataset_format, ingest_dataset
from ml.dataset_validator import validate_canonical_csv, write_validation_reports
from ml.feature_mapping import CANONICAL_FLOW_COLUMNS, RYU_BASE_COLUMNS, parse_protocol, parse_timestamp_to_epoch
from ml.synthetic_features import SYNTHETIC_PATTERNS, generate_synthetic_feature_dataset
from ml.trust import compute_trust_report


def _write_csv(path: Path, headers: list[str], rows: list[list]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)


def _read_csv_dicts(path: Path) -> list[dict]:
    with open(path, "r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


class TestStageADatasetFoundation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_cic_ids2017_ingestion_and_timestamp_label_preservation(self) -> None:
        raw_csv = self.tmp_dir / "cic2017_sample.csv"
        out_csv = self.tmp_dir / "cic2017_canonical.csv"

        # CIC-IDS2017 famously contains leading spaces in column headers and occasional Infinity/NaN rates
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
            ["172.16.0.1-192.168.10.50-54321-80-6", "172.16.0.1", "192.168.10.50", "6", "7/7/2017 3:30:05 PM", "500000", "500", "0", "30000", "0", "Infinity", "NaN", "1000", "DDoS"],
            ["172.16.0.1-192.168.10.50-54322-80-6", "172.16.0.1", "192.168.10.50", "6", "7/7/2017 3:30:09 PM", "400000", "400", "0", "24000", "0", "60000", "1000", "1000", "DDoS"],
            ["192.168.10.8-192.168.10.50-51235-443-6", "192.168.10.8", "192.168.10.50", "6", "7/7/2017 3:30:13 PM", "1500000", "12", "10", "1500", "5500", "4666.6", "14.6", "68000", "BENIGN"],
            ["192.168.10.9-192.168.10.50-51236-443-6", "192.168.10.9", "192.168.10.50", "6", "7/7/2017 3:30:18 PM", "1200000", "6", "6", "600", "2400", "2500", "10", "100000", "BENIGN"],
        ]
        _write_csv(raw_csv, headers, rows)

        self.assertEqual(detect_dataset_format(headers), "cic_ids2017")
        summary = ingest_dataset(raw_csv, out_csv)
        self.assertEqual(summary["detected_format"], "cic_ids2017")
        self.assertEqual(summary["ingested_rows"], 5)
        self.assertEqual(summary["benign_rows"], 3)
        self.assertEqual(summary["attack_rows"], 2)

        parsed = _read_csv_dicts(out_csv)
        self.assertEqual(list(parsed[0].keys()), CANONICAL_FLOW_COLUMNS)
        # Verify microseconds -> seconds and ms conversion, plus fallback rate derivation on Inf/NaN
        self.assertAlmostEqual(float(parsed[0]["duration_sec"]), 2.0, places=4)
        self.assertAlmostEqual(float(parsed[0]["inter_arrival_ms"]), 111.111, places=2)
        self.assertEqual(parsed[1]["original_label"], "DDoS")
        self.assertEqual(parsed[1]["label"], "1")
        self.assertAlmostEqual(float(parsed[1]["packets_per_sec"]), 1000.0, places=2)
        self.assertEqual(parsed[1]["original_timestamp"], "7/7/2017 3:30:05 PM")
        self.assertEqual(parsed[1]["data_provenance"], "benchmark")
        self.assertEqual(parsed[1]["is_synthetic"], "0")

        val = validate_canonical_csv(out_csv)
        self.assertEqual(val["status"], "PASS")

    def test_cic_ddos2019_ingestion(self) -> None:
        raw_csv = self.tmp_dir / "cic2019_sample.csv"
        out_csv = self.tmp_dir / "cic2019_canonical.csv"

        headers = [
            "Unnamed: 0",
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
            " Inbound",
            " Label",
        ]
        rows = [
            ["0", "172.16.0.5-192.168.50.1-1234-80-6", "172.16.0.5", "192.168.50.1", "6", "2018-12-01 10:51:39.813448", "100000", "200", "0", "12000", "0", "120000", "2000", "500", "1", "DrDoS_SYN"],
            ["1", "192.168.50.6-192.168.50.1-45100-443-6", "192.168.50.6", "192.168.50.1", "6", "2018-12-01 10:51:44.100000", "1000000", "10", "10", "1400", "4200", "5600", "20", "50000", "0", "BENIGN"],
        ]
        _write_csv(raw_csv, headers, rows)

        summary = ingest_dataset(raw_csv, out_csv)
        self.assertEqual(summary["detected_format"], "cic_ddos2019")
        parsed = _read_csv_dicts(out_csv)
        self.assertEqual(parsed[0]["original_label"], "DrDoS_SYN")
        self.assertEqual(parsed[0]["label"], "1")
        self.assertEqual(parsed[1]["original_label"], "BENIGN")
        self.assertEqual(parsed[1]["label"], "0")

    def test_unsw_nb15_ingestion(self) -> None:
        raw_csv = self.tmp_dir / "unsw_sample.csv"
        out_csv = self.tmp_dir / "unsw_canonical.csv"

        headers = ["srcip", "dstip", "proto", "dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sload", "dload", "sinpkt", "Stime", "attack_cat", "label"]
        rows = [
            ["59.166.0.0", "149.171.126.6", "tcp", "0.5", "12", "10", "1500", "3500", "44.0", "24000", "56000", "22.5", "1421927414", "Normal", "0"],
            ["175.45.176.1", "149.171.126.18", "udp", "0.2", "300", "0", "19200", "0", "1500.0", "768000", "0", "0.66", "1421927420", "DoS", "1"],
            ["59.166.0.4", "149.171.126.9", "icmp", "1.0", "4", "4", "256", "256", "8.0", "2048", "2048", "125.0", "1421927425", "Normal", "0"],
        ]
        _write_csv(raw_csv, headers, rows)

        summary = ingest_dataset(raw_csv, out_csv)
        self.assertEqual(summary["detected_format"], "unsw_nb15")
        parsed = _read_csv_dicts(out_csv)
        self.assertEqual(int(parsed[0]["protocol"]), 6)
        self.assertEqual(int(parsed[1]["protocol"]), 17)
        self.assertEqual(int(parsed[2]["protocol"]), 1)
        self.assertEqual(parsed[1]["original_label"], "DoS")
        self.assertEqual(parsed[1]["original_timestamp"], "1421927420")

    def test_insdn_ingestion(self) -> None:
        raw_csv = self.tmp_dir / "insdn_sample.csv"
        out_csv = self.tmp_dir / "insdn_canonical.csv"

        headers = [
            "Flow ID",
            "Src IP",
            "Dst IP",
            "Protocol",
            "Timestamp",
            "Flow Duration",
            "Tot Fwd Pkts",
            "Tot Bwd Pkts",
            "TotLen Fwd Pkts",
            "TotLen Bwd Pkts",
            "Flow Byts/s",
            "Flow Pkts/s",
            "Flow IAT Mean",
            "Label",
        ]
        rows = [
            ["192.168.20.131-192.168.20.134-44100-80-6", "192.168.20.131", "192.168.20.134", "6", "04/02/2020 04:45:10 PM", "3000000", "15", "12", "1800", "6400", "2733.3", "9.0", "111000", "Normal"],
            ["172.17.0.2-192.168.20.134-55001-80-6", "172.17.0.2", "192.168.20.134", "6", "04/02/2020 04:45:15 PM", "250000", "450", "0", "27000", "0", "108000", "1800.0", "555", "DDoS"],
        ]
        _write_csv(raw_csv, headers, rows)

        summary = ingest_dataset(raw_csv, out_csv)
        self.assertEqual(summary["detected_format"], "insdn")
        parsed = _read_csv_dicts(out_csv)
        self.assertEqual(parsed[0]["label"], "0")
        self.assertEqual(parsed[1]["label"], "1")
        self.assertEqual(parsed[1]["source_dataset"], "insdn")

    def test_ryu_monitor_telemetry_ingestion(self) -> None:
        raw_csv = self.tmp_dir / "flows_raw.csv"
        out_csv = self.tmp_dir / "ryu_canonical.csv"

        rows = [
            [1735689600.0, 1, 2, 2, "00:00:00:00:00:01", "00:00:00:00:00:09", "10.0.0.1", "10.0.0.9", 6, 40, 28000, 3.0, 13.33, 9333.3, 75.0, 0],
            [1735689603.0, 2, 2, 3, "00:00:00:00:00:02", "00:00:00:00:00:09", "10.0.0.2", "10.0.0.9", 1, 6, 588, 3.0, 2.0, 196.0, 500.0, 0],
        ]
        _write_csv(raw_csv, RYU_BASE_COLUMNS, rows)

        summary = ingest_dataset(raw_csv, out_csv)
        self.assertEqual(summary["detected_format"], "ryu_monitor")
        self.assertEqual(summary["data_provenance"], "real_telemetry")
        self.assertEqual(summary["derived_openflow_fields"], [])
        parsed = _read_csv_dicts(out_csv)
        self.assertEqual(parsed[0]["is_synthetic"], "0")
        self.assertEqual(parsed[0]["dpid"], "2")

    def test_synthetic_features_all_patterns_and_trust_integration(self) -> None:
        out_csv = self.tmp_dir / "synthetic_suite.csv"
        manifest = generate_synthetic_feature_dataset(output_path=out_csv, num_windows=24, seed=123)

        self.assertTrue(manifest["is_synthetic"])
        self.assertEqual(manifest["data_provenance"], "synthetic")
        for pat in SYNTHETIC_PATTERNS:
            self.assertGreater(manifest["pattern_counts"][pat], 0, f"Pattern {pat} had 0 rows")

        rows = _read_csv_dicts(out_csv)
        self.assertGreater(len(rows), 80)
        for r in rows:
            self.assertEqual(r["data_provenance"], "synthetic")
            self.assertEqual(r["is_synthetic"], "1")
            self.assertTrue(r["original_label"].startswith("SYNTHETIC_"))

        # Validate generated synthetic dataset and report generation
        val = validate_canonical_csv(out_csv)
        self.assertEqual(val["status"], "PASS")
        json_p, md_p = write_validation_reports(val, self.tmp_dir, "synthetic_suite")
        self.assertTrue(json_p.exists())
        self.assertTrue(md_p.exists())
        self.assertIn("`PASS`", md_p.read_text(encoding="utf-8"))

        # Verify synthetic observed bindings integrate cleanly with existing ml/trust.py
        bindings = json.loads(Path(manifest["synthetic_bindings_path"]).read_text(encoding="utf-8"))
        topo_meta = {
            "switches": [{"id": "s1"}, {"id": "s2"}, {"id": "s3"}],
            "hosts": [
                {"id": f"h{i}", "ip": f"10.0.0.{i}", "mac": f"00:00:00:00:00:{i:02x}", "switch_id": "s2" if i <= 5 else "s3", "switch_port": (i + 1) if i <= 5 else (i - 4)}
                for i in range(1, 10)
            ],
        }
        _, host_reports = compute_trust_report(topo_meta, bindings)
        spoofed = [r for r in host_reports if r["spoofing_detected"]]
        self.assertGreaterEqual(len(spoofed), 2, "Expected suspicious_identity bindings to trigger trust warnings")

    def test_validator_detects_missing_duplicates_contradictions_and_provenance_errors(self) -> None:
        bad_csv = self.tmp_dir / "bad_dataset.csv"
        base_row = [
            1735689600.0, 1, 2, 2, "00:00:00:00:00:01", "00:00:00:00:00:09",
            "10.0.0.1", "10.0.0.9", 6, 50, 5000, 2.0, 25.0, 2500.0, 40.0, 0,
            "1735689600.0", "BENIGN", "normal", "benchmark", "cic_ids2017", 0, 1.0,
        ]
        # Duplicate of base_row
        dup_row = list(base_row)
        # Contradictory label (BENIGN with binary label=1) + negative duration + invalid protocol + provenance mismatch
        broken_row = [
            1735689590.0, 2, 2, 2, "00:00:00:00:00:02", "00:00:00:00:00:09",
            "10.0.0.2", "10.0.0.9", 999, "", 1000, -5.0, 10.0, 1000.0, 100.0, 1,
            "1735689590.0", "BENIGN", "normal", "synthetic", "synthetic_feature_suite_v1", 0, 1.0,
        ]
        _write_csv(bad_csv, CANONICAL_FLOW_COLUMNS, [base_row, dup_row, broken_row])

        report = validate_canonical_csv(bad_csv)
        self.assertEqual(report["status"], "FAIL")
        qc = report["quality_checks"]
        self.assertEqual(qc["exact_duplicate_rows"], 1)
        self.assertEqual(qc["label_contradictions"], 1)
        self.assertEqual(qc["provenance_mismatches"], 1)
        self.assertEqual(qc["invalid_protocol_rows"], 1)
        self.assertEqual(qc["negative_values_per_column"].get("duration_sec"), 1)
        self.assertEqual(qc["missing_values_per_column"].get("packet_count"), 1)
        self.assertFalse(report["chronologically_sorted"])

    def test_protocol_and_timestamp_parsers(self) -> None:
        self.assertEqual(parse_protocol("TCP"), 6)
        self.assertEqual(parse_protocol("udp"), 17)
        self.assertEqual(parse_protocol("icmp"), 1)
        self.assertEqual(parse_protocol("47"), 47)
        self.assertIsNotNone(parse_timestamp_to_epoch("04/02/2020 04:45:10 PM"))
        self.assertIsNotNone(parse_timestamp_to_epoch("2018-12-01 10:51:39.813448"))
        self.assertIsNotNone(parse_timestamp_to_epoch(1735689600))


if __name__ == "__main__":
    unittest.main()
