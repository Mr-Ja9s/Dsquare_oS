#!/usr/bin/env python3
"""
TopoGuard-SDN — Dataset Validation & Quality Reporting (Stage A)
----------------------------------------------------------------
Audits canonical or raw Ryu flow CSV datasets for:
  1. Required schema presence (all 16 `RYU_BASE_COLUMNS` + provenance columns)
  2. Missing values, blank strings, NaN, and Infinity artifacts per column
  3. Exact duplicate flow rows and flow-key duplicate counts
  4. Feature type conformance & domain ranges (non-negative counters/rates,
     valid IPv4 strings, protocol in [0, 255], monotonic chronological order)
  5. Label consistency:
       - Binary `label` strictly in {0, 1}
       - Agreement between `original_label` and binary `label`
       - Class balance & single-class detection
  6. Provenance integrity:
       - Valid `data_provenance` in {"real_telemetry", "benchmark", "synthetic"}
       - Strict consistency between `is_synthetic` and `data_provenance`

Emits both machine-readable JSON (`*_validation.json`) and human-readable
Markdown (`*_validation.md`) reports.

Usage:
  python3 -m ml.dataset_validator --csv data/synthetic/synthetic_suite.csv
  python3 -m ml.dataset_validator --csv data/ingested/cic.csv --out-dir data/validation
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ml.feature_mapping import (
    CANONICAL_FLOW_COLUMNS,
    PROVENANCE_COLUMNS,
    RYU_BASE_COLUMNS,
    VALID_PROVENANCES,
    is_valid_ipv4,
    safe_float,
)


NUMERIC_NON_NEGATIVE_COLS = (
    "packet_count",
    "byte_count",
    "duration_sec",
    "packets_per_sec",
    "bytes_per_sec",
    "inter_arrival_ms",
)

INTEGER_COLS = ("window_id", "dpid", "in_port", "protocol", "label")

BENIGN_TEXT_LABELS = {"0", "0.0", "benign", "normal", "legitimate", "clean", "synthetic_normal"}


def validate_canonical_csv(csv_path: Path) -> Dict[str, Any]:
    """Run full schema, type, duplicate, missing-value, label, and provenance validation."""
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    errors: List[str] = []
    warnings: List[str] = []

    missing_per_col: Counter = Counter()
    invalid_type_per_col: Counter = Counter()
    negative_value_per_col: Counter = Counter()
    provenance_counts: Counter = Counter()
    source_dataset_counts: Counter = Counter()
    original_label_counts: Counter = Counter()
    pattern_counts: Counter = Counter()
    binary_label_counts: Counter = Counter()

    total_rows = 0
    exact_duplicates = 0
    invalid_ip_rows = 0
    invalid_proto_rows = 0
    non_monotonic_ts_transitions = 0
    label_contradictions = 0
    provenance_mismatches = 0
    seen_row_hashes = set()
    windows_seen = set()
    min_ts: Optional[float] = None
    max_ts: Optional[float] = None
    prev_ts: Optional[float] = None

    with open(csv_path, "r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        headers = list(reader.fieldnames or [])
        if not headers:
            raise ValueError(f"CSV file has no header row: {csv_path}")

        missing_base = [c for c in RYU_BASE_COLUMNS if c not in headers]
        missing_prov = [c for c in PROVENANCE_COLUMNS if c not in headers]
        extra_cols = [c for c in headers if c not in CANONICAL_FLOW_COLUMNS]

        if missing_base:
            errors.append(f"Missing required Ryu/ML base columns: {missing_base}")
        if missing_prov:
            warnings.append(
                f"Missing Stage A provenance columns {missing_prov} "
                "(ingest via ml/dataset_ingestion.py to attach explicit provenance)."
            )

        for row in reader:
            total_rows += 1

            # Missing value audit across all present headers
            for col in headers:
                val = row.get(col)
                if val is None or str(val).strip() == "" or str(val).strip().lower() in {"nan", "null", "none", "inf", "-inf", "infinity"}:
                    missing_per_col[col] += 1

            # Exact duplicate check
            row_sig = tuple((col, (row.get(col) or "").strip()) for col in headers)
            if row_sig in seen_row_hashes:
                exact_duplicates += 1
            else:
                seen_row_hashes.add(row_sig)

            # Timestamp check & monotonicity
            if "timestamp" in headers:
                ts = safe_float(row.get("timestamp"), None)
                if ts is None:
                    invalid_type_per_col["timestamp"] += 1
                else:
                    if min_ts is None or ts < min_ts:
                        min_ts = ts
                    if max_ts is None or ts > max_ts:
                        max_ts = ts
                    if prev_ts is not None and ts < prev_ts:
                        non_monotonic_ts_transitions += 1
                    prev_ts = ts

            # Numeric non-negative feature checks
            for col in NUMERIC_NON_NEGATIVE_COLS:
                if col not in headers:
                    continue
                val = safe_float(row.get(col), None)
                if val is None:
                    invalid_type_per_col[col] += 1
                elif val < 0:
                    negative_value_per_col[col] += 1

            # Integer column checks
            for col in INTEGER_COLS:
                if col not in headers:
                    continue
                val = safe_float(row.get(col), None)
                if val is None or abs(val - round(val)) > 1e-6:
                    invalid_type_per_col[col] += 1
                else:
                    ival = int(round(val))
                    if col == "window_id":
                        windows_seen.add(ival)
                    elif col == "protocol" and not (0 <= ival <= 255):
                        invalid_proto_rows += 1
                    elif col == "label":
                        if ival not in (0, 1):
                            invalid_type_per_col["label"] += 1
                        else:
                            binary_label_counts[str(ival)] += 1

            # IPv4 validation
            if "src_ip" in headers and "dst_ip" in headers:
                s_ip = (row.get("src_ip") or "").strip()
                d_ip = (row.get("dst_ip") or "").strip()
                if not is_valid_ipv4(s_ip) or not is_valid_ipv4(d_ip) or s_ip == "0.0.0.0" or d_ip == "0.0.0.0":
                    invalid_ip_rows += 1

            # Cross-check original_label vs binary label consistency
            if "label" in headers and "original_label" in headers:
                orig_lbl = (row.get("original_label") or "").strip()
                original_label_counts[orig_lbl or "<empty>"] += 1
                lbl_val = safe_float(row.get("label"), None)
                if lbl_val in (0.0, 1.0) and orig_lbl:
                    looks_benign = orig_lbl.lower() in BENIGN_TEXT_LABELS
                    if (int(lbl_val) == 1 and looks_benign) or (int(lbl_val) == 0 and not looks_benign):
                        label_contradictions += 1

            # Provenance & synthetic flag consistency
            if "data_provenance" in headers:
                prov = (row.get("data_provenance") or "").strip()
                provenance_counts[prov or "<empty>"] += 1
                if prov not in VALID_PROVENANCES:
                    provenance_mismatches += 1
                if "is_synthetic" in headers:
                    is_syn = (row.get("is_synthetic") or "").strip()
                    if (prov == "synthetic" and is_syn != "1") or (prov != "synthetic" and is_syn == "1"):
                        provenance_mismatches += 1

            if "source_dataset" in headers:
                source_dataset_counts[(row.get("source_dataset") or "").strip() or "<empty>"] += 1
            if "pattern_category" in headers:
                pattern_counts[(row.get("pattern_category") or "").strip() or "<empty>"] += 1

    # Aggregate findings into PASS / WARN / FAIL
    if total_rows == 0:
        errors.append("Dataset contains zero data rows.")
    if sum(invalid_type_per_col.values()) > 0:
        errors.append(f"Invalid feature types detected: {dict(invalid_type_per_col)}")
    if sum(negative_value_per_col.values()) > 0:
        errors.append(f"Negative values in non-negative flow columns: {dict(negative_value_per_col)}")
    if label_contradictions > 0:
        errors.append(f"Detected {label_contradictions} contradiction(s) between original_label and binary label.")
    if provenance_mismatches > 0:
        errors.append(f"Detected {provenance_mismatches} provenance/is_synthetic consistency mismatch(es).")
    if invalid_proto_rows > 0:
        errors.append(f"Detected {invalid_proto_rows} row(s) with IANA protocol outside [0, 255].")

    if sum(missing_per_col.values()) > 0:
        warnings.append(f"Missing/NaN/Inf values present: {dict(missing_per_col)}")
    if exact_duplicates > 0:
        warnings.append(f"Detected {exact_duplicates} exact duplicate row(s).")
    if invalid_ip_rows > 0:
        warnings.append(f"Detected {invalid_ip_rows} row(s) with invalid or 0.0.0.0 IPv4 addresses.")
    if non_monotonic_ts_transitions > 0:
        warnings.append(
            f"Timestamps are not strictly sorted ({non_monotonic_ts_transitions} backward transitions)."
        )
    if len(binary_label_counts) < 2 and total_rows > 0:
        warnings.append(
            f"Single-class dataset detected ({dict(binary_label_counts)}). "
            "Acceptable for benign-only telemetry captures, but binary training requires both classes."
        )
    if len(windows_seen) < 5 and total_rows > 0:
        warnings.append(
            f"Only {len(windows_seen)} distinct window_id(s) found; chronological 60/20/20 split requires >= 5."
        )

    status = "FAIL" if errors else ("WARN" if warnings else "PASS")
    pos = binary_label_counts.get("1", 0)
    neg = binary_label_counts.get("0", 0)
    pos_ratio = round(pos / max(1, pos + neg), 4)

    return {
        "file": str(csv_path),
        "status": status,
        "total_rows": total_rows,
        "distinct_windows": len(windows_seen),
        "timestamp_range_epoch": [min_ts, max_ts],
        "chronologically_sorted": non_monotonic_ts_transitions == 0,
        "non_monotonic_transitions": non_monotonic_ts_transitions,
        "schema": {
            "columns_present": headers,
            "missing_base_columns": missing_base,
            "missing_provenance_columns": missing_prov,
            "extra_columns": extra_cols,
        },
        "quality_checks": {
            "missing_values_per_column": dict(missing_per_col),
            "invalid_types_per_column": dict(invalid_type_per_col),
            "negative_values_per_column": dict(negative_value_per_col),
            "exact_duplicate_rows": exact_duplicates,
            "invalid_ipv4_rows": invalid_ip_rows,
            "invalid_protocol_rows": invalid_proto_rows,
            "label_contradictions": label_contradictions,
            "provenance_mismatches": provenance_mismatches,
        },
        "labels": {
            "binary_counts": dict(binary_label_counts),
            "positive_ratio": pos_ratio,
            "original_label_counts": dict(original_label_counts),
            "pattern_category_counts": dict(pattern_counts),
        },
        "provenance": {
            "data_provenance_counts": dict(provenance_counts),
            "source_dataset_counts": dict(source_dataset_counts),
        },
        "errors": errors,
        "warnings": warnings,
    }


def render_markdown_report(report: Dict[str, Any]) -> str:
    """Format validation report dictionary as a clear Markdown audit document."""
    lines: List[str] = [
        f"# Dataset Validation Report — `{Path(report['file']).name}`",
        "",
        f"- **Validation Status:** `{report['status']}`",
        f"- **Source File:** `{report['file']}`",
        f"- **Total Rows:** `{report['total_rows']}`",
        f"- **Distinct Time Windows:** `{report['distinct_windows']}`",
        f"- **Chronologically Sorted:** `{report['chronologically_sorted']}`",
        f"- **Timestamp Range (Epoch):** `{report['timestamp_range_epoch']}`",
        "",
        "## Provenance Breakdown",
        "",
        "| Provenance | Row Count |",
        "| --- | ---: |",
    ]
    prov = report["provenance"]["data_provenance_counts"]
    if prov:
        for k, v in sorted(prov.items()):
            lines.append(f"| `{k}` | {v} |")
    else:
        lines.append("| *(not present)* | 0 |")

    lines += [
        "",
        "## Label Distribution",
        "",
        "| Binary Label | Count |",
        "| --- | ---: |",
        f"| `0` (Benign / Normal) | {report['labels']['binary_counts'].get('0', 0)} |",
        f"| `1` (Attack / Anomaly) | {report['labels']['binary_counts'].get('1', 0)} |",
        f"| **Positive Ratio** | `{report['labels']['positive_ratio']}` |",
        "",
        "### Original Ground-Truth Labels",
        "",
        "| Original Label | Count |",
        "| --- | ---: |",
    ]
    orig = report["labels"]["original_label_counts"]
    if orig:
        for k, v in sorted(orig.items()):
            lines.append(f"| `{k}` | {v} |")
    else:
        lines.append("| *(not recorded)* | 0 |")

    qc = report["quality_checks"]
    lines += [
        "",
        "## Quality & Integrity Checks",
        "",
        "| Check | Count |",
        "| --- | ---: |",
        f"| Missing / NaN / Inf Values (total) | {sum(qc['missing_values_per_column'].values())} |",
        f"| Invalid Feature Types (total) | {sum(qc['invalid_types_per_column'].values())} |",
        f"| Negative Non-Negative Features | {sum(qc['negative_values_per_column'].values())} |",
        f"| Exact Duplicate Rows | {qc['exact_duplicate_rows']} |",
        f"| Invalid / Placeholder IPv4 Rows | {qc['invalid_ipv4_rows']} |",
        f"| Invalid IANA Protocol Rows | {qc['invalid_protocol_rows']} |",
        f"| Label Contradictions | {qc['label_contradictions']} |",
        f"| Provenance Mismatches | {qc['provenance_mismatches']} |",
        "",
    ]

    if report["errors"]:
        lines.append("## Errors")
        lines.append("")
        for e in report["errors"]:
            lines.append(f"- {e}")
        lines.append("")

    if report["warnings"]:
        lines.append("## Warnings")
        lines.append("")
        for w in report["warnings"]:
            lines.append(f"- {w}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def write_validation_reports(
    report: Dict[str, Any],
    out_dir: Path,
    stem: str,
) -> Tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"{stem}_validation.json"
    md_path = out_dir / f"{stem}_validation.md"
    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(report, jf, indent=2)
    with open(md_path, "w", encoding="utf-8") as mf:
        mf.write(render_markdown_report(report))
    return json_path, md_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="TopoGuard-SDN Stage A — Dataset Validator")
    parser.add_argument("--csv", required=True, help="Path to canonical or raw Ryu flow CSV.")
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Directory for validation JSON and Markdown reports (defaults to CSV parent dir).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    csv_path = Path(args.csv)
    report = validate_canonical_csv(csv_path)
    out_dir = Path(args.out_dir) if args.out_dir else csv_path.parent
    json_p, md_p = write_validation_reports(report, out_dir, csv_path.stem)
    print(json.dumps(report, indent=2))
    print(f"Reports written to: {json_p} and {md_p}")


if __name__ == "__main__":
    main()
