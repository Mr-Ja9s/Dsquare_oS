#!/usr/bin/env python3
"""
TopoGuard-SDN — Authorized Benchmark & Telemetry Dataset Ingestion (Stage A)
----------------------------------------------------------------------------
Ingests raw CSV files from:
  - CIC-IDS2017
  - CIC-DDoS2019
  - UNSW-NB15
  - InSDN
  - Ryu OpenFlow 1.3 monitor (`data/flows_raw.csv`)

Guarantees:
  - Preserves original timestamps (`original_timestamp`) and original multi-class
    ground-truth labels (`original_label`) alongside canonical binary labels.
  - Never fabricates real network measurements; explicitly tags provenance
    (`real_telemetry` vs `benchmark`) and logs every dropped/unparseable row
    in an ingestion summary.
  - Pure Python standard-library execution (no heavy runtime dependency required),
    producing canonical CSVs directly consumable by `ml/preprocess.py` and
    `ml/graph_builder.py`.

Usage:
  python3 -m ml.dataset_ingestion --input path/to/dataset.csv --output data/ingested/cic.csv
  python3 -m ml.dataset_ingestion --input path/to/insdn.csv --format insdn --output data/ingested/insdn.csv --report
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ml.feature_mapping import (
    CANONICAL_FLOW_COLUMNS,
    FEATURE_MAPPING_SPEC,
    assign_chronological_windows,
    canonical_label_from_raw,
    derive_rate_metrics,
    deterministic_virtual_switch_binding,
    is_valid_ipv4,
    parse_flow_id_ips,
    parse_protocol,
    parse_timestamp_to_epoch,
    safe_float,
)


SUPPORTED_FORMATS = ("auto", "ryu_monitor", "cic_ids2017", "cic_ddos2019", "unsw_nb15", "insdn")


def _norm_col(name: str) -> str:
    """Normalize header names by stripping BOM, outer whitespace, and collapsing spaces."""
    return " ".join(name.lstrip("\ufeff").strip().lower().split())


def detect_dataset_format(headers: Iterable[str]) -> str:
    """Infer benchmark or Ryu dataset format from CSV column names."""
    norm_set = {_norm_col(h) for h in headers}

    # 1. Ryu monitor native CSV
    if {"dpid", "in_port", "eth_src", "src_ip", "dst_ip", "packets_per_sec", "window_id"}.issubset(norm_set):
        return "ryu_monitor"

    # 2. UNSW-NB15 (raw 49-col or train/test split CSV)
    if {"dur", "spkts", "dpkts", "sbytes", "dbytes"}.issubset(norm_set) or (
        "attack_cat" in norm_set and "proto" in norm_set
    ):
        return "unsw_nb15"

    # 3. InSDN (uses abbreviated CICFlowMeter headers: Tot Fwd Pkts, Flow Pkts/s, Flow Byts/s)
    if {"tot fwd pkts", "tot bwd pkts", "flow pkts/s"}.issubset(norm_set) or (
        "totlen fwd pkts" in norm_set and "label" in norm_set
    ):
        return "insdn"

    # 4. CIC-DDoS2019 (contains 'inbound' or 'simillarhttp' alongside CICFlowMeter columns)
    if {"flow duration", "total fwd packets"}.issubset(norm_set) and (
        "inbound" in norm_set or "simillarhttp" in norm_set
    ):
        return "cic_ddos2019"

    # 5. CIC-IDS2017 (standard CICFlowMeter headers)
    if {"flow duration", "total fwd packets", "label"}.issubset(norm_set):
        return "cic_ids2017"

    raise ValueError(
        "Unable to auto-detect dataset format from CSV headers. "
        f"Supported formats: {SUPPORTED_FORMATS[1:]}. "
        f"Observed sample headers: {sorted(list(norm_set))[:12]}"
    )


def _get_first(row: Dict[str, str], candidates: Tuple[str, ...]) -> Optional[str]:
    for key in candidates:
        if key in row and row[key] is not None and str(row[key]).strip() != "":
            return row[key]
    return None


def _map_ryu_row(row: Dict[str, str], row_idx: int) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    ts_raw = _get_first(row, ("timestamp",))
    ts_epoch = parse_timestamp_to_epoch(ts_raw)
    if ts_epoch is None:
        return None, "missing_or_invalid_timestamp"

    src_ip = (_get_first(row, ("src_ip",)) or "").strip()
    dst_ip = (_get_first(row, ("dst_ip",)) or "").strip()
    if not is_valid_ipv4(src_ip) or not is_valid_ipv4(dst_ip) or src_ip == "0.0.0.0" or dst_ip == "0.0.0.0":
        return None, "invalid_or_placeholder_ip"

    raw_label = _get_first(row, ("label",))
    try:
        bin_label, orig_label = canonical_label_from_raw(raw_label)
    except ValueError:
        return None, "missing_label"

    pkt_cnt = max(0.0, safe_float(_get_first(row, ("packet_count",)), 0.0) or 0.0)
    byte_cnt = max(0.0, safe_float(_get_first(row, ("byte_count",)), 0.0) or 0.0)
    dur_sec = max(0.0, safe_float(_get_first(row, ("duration_sec",)), 0.0) or 0.0)
    pps, bps, iat_ms = derive_rate_metrics(
        pkt_cnt,
        byte_cnt,
        dur_sec,
        raw_pps=safe_float(_get_first(row, ("packets_per_sec",))),
        raw_bps=safe_float(_get_first(row, ("bytes_per_sec",))),
        raw_iat_ms=safe_float(_get_first(row, ("inter_arrival_ms",))),
    )

    return (
        {
            "timestamp": round(ts_epoch, 6),
            "window_id": int(safe_float(_get_first(row, ("window_id",)), 0) or 0),
            "dpid": int(safe_float(_get_first(row, ("dpid",)), 1) or 1),
            "in_port": int(safe_float(_get_first(row, ("in_port",)), 1) or 1),
            "eth_src": (_get_first(row, ("eth_src",)) or "00:00:00:00:00:00").strip().lower(),
            "eth_dst": (_get_first(row, ("eth_dst",)) or "00:00:00:00:00:00").strip().lower(),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": parse_protocol(_get_first(row, ("protocol",))),
            "packet_count": round(pkt_cnt, 4),
            "byte_count": round(byte_cnt, 4),
            "duration_sec": round(dur_sec, 6),
            "packets_per_sec": pps,
            "bytes_per_sec": bps,
            "inter_arrival_ms": iat_ms,
            "label": bin_label,
            "original_timestamp": str(ts_raw),
            "original_label": orig_label,
            "pattern_category": "normal" if bin_label == 0 else "observed_anomaly",
            "data_provenance": "real_telemetry",
            "source_dataset": "ryu_mininet",
            "is_synthetic": 0,
            "trust_hint": 1.0,
        },
        None,
    )


def _map_cic_family_row(
    row: Dict[str, str],
    row_idx: int,
    dataset_name: str,
    fallback_epoch_base: float,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Shared mapper for CIC-IDS2017, CIC-DDoS2019, and InSDN (CICFlowMeter family)."""
    raw_label = _get_first(row, ("label",))
    try:
        bin_label, orig_label = canonical_label_from_raw(raw_label)
    except ValueError:
        return None, "missing_label"

    ts_raw = _get_first(row, ("timestamp",))
    ts_epoch = parse_timestamp_to_epoch(ts_raw)
    if ts_epoch is None:
        # Preserve strict row ordering if anonymized CIC-IDS2017 CSV omitted Timestamp column
        if ts_raw is None:
            ts_epoch = fallback_epoch_base + (row_idx * 0.5)
            ts_raw = f"row_seq_{row_idx}"
        else:
            return None, "invalid_timestamp"

    flow_id = _get_first(row, ("flow id",)) or ""
    fid_src, fid_dst = parse_flow_id_ips(flow_id)
    src_ip = (_get_first(row, ("source ip", "src ip")) or fid_src or "").strip()
    dst_ip = (_get_first(row, ("destination ip", "dst ip")) or fid_dst or "").strip()

    if not is_valid_ipv4(src_ip):
        # Anonymized CIC-IDS2017 files drop IPs; derive deterministic RFC-5737 test IP per flow port
        sport = int(safe_float(_get_first(row, ("source port", "src port")), row_idx % 200) or 1)
        src_ip = f"198.51.100.{(sport % 250) + 1}"
    if not is_valid_ipv4(dst_ip):
        dport = int(safe_float(_get_first(row, ("destination port", "dst port")), 80) or 80)
        dst_ip = f"203.0.113.{(dport % 250) + 1}"

    fwd_pkts = safe_float(_get_first(row, ("total fwd packets", "tot fwd pkts")), 0.0) or 0.0
    bwd_pkts = safe_float(_get_first(row, ("total backward packets", "tot bwd pkts")), 0.0) or 0.0
    pkt_cnt = max(0.0, fwd_pkts + bwd_pkts)

    fwd_bytes = safe_float(
        _get_first(row, ("total length of fwd packets", "totlen fwd pkts")), 0.0
    ) or 0.0
    bwd_bytes = safe_float(
        _get_first(row, ("total length of bwd packets", "totlen bwd pkts")), 0.0
    ) or 0.0
    byte_cnt = max(0.0, fwd_bytes + bwd_bytes)

    # CICFlowMeter exports Flow Duration and Flow IAT Mean in microseconds
    dur_us = safe_float(_get_first(row, ("flow duration",)), None)
    if dur_us is None or dur_us < 0:
        return None, "invalid_flow_duration"
    dur_sec = dur_us / 1_000_000.0

    raw_pps = safe_float(_get_first(row, ("flow packets/s", "flow pkts/s")), None)
    raw_bps = safe_float(_get_first(row, ("flow bytes/s", "flow byts/s")), None)
    iat_us = safe_float(_get_first(row, ("flow iat mean",)), None)
    raw_iat_ms = (iat_us / 1000.0) if (iat_us is not None and iat_us >= 0) else None

    pps, bps, iat_ms = derive_rate_metrics(
        pkt_cnt, byte_cnt, dur_sec, raw_pps=raw_pps, raw_bps=raw_bps, raw_iat_ms=raw_iat_ms
    )

    dpid, in_port, eth_src = deterministic_virtual_switch_binding(src_ip)
    _, _, eth_dst = deterministic_virtual_switch_binding(dst_ip)
    proto = parse_protocol(_get_first(row, ("protocol",)))

    return (
        {
            "timestamp": round(ts_epoch, 6),
            "window_id": 0,  # Assigned chronologically after ingestion
            "dpid": dpid,
            "in_port": in_port,
            "eth_src": eth_src,
            "eth_dst": eth_dst,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": proto,
            "packet_count": round(pkt_cnt, 4),
            "byte_count": round(byte_cnt, 4),
            "duration_sec": round(dur_sec, 6),
            "packets_per_sec": pps,
            "bytes_per_sec": bps,
            "inter_arrival_ms": iat_ms,
            "label": bin_label,
            "original_timestamp": str(ts_raw),
            "original_label": orig_label,
            "pattern_category": "normal" if bin_label == 0 else orig_label.lower().replace(" ", "_"),
            "data_provenance": "benchmark",
            "source_dataset": dataset_name,
            "is_synthetic": 0,
            "trust_hint": 1.0,
        },
        None,
    )


def _map_unsw_row(
    row: Dict[str, str],
    row_idx: int,
    fallback_epoch_base: float,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Mapper for UNSW-NB15 raw (49-column) and train/test split CSV formats."""
    raw_label = _get_first(row, ("label",))
    attack_cat = (_get_first(row, ("attack_cat",)) or "").strip()
    if raw_label is None and attack_cat:
        raw_label = "Normal" if attack_cat.lower() in {"normal", "benign", ""} else attack_cat
    try:
        bin_label, orig_bin = canonical_label_from_raw(raw_label)
    except ValueError:
        return None, "missing_label"

    orig_label = attack_cat if attack_cat else ("Normal" if bin_label == 0 else orig_bin)

    ts_raw = _get_first(row, ("stime", "ltime", "timestamp"))
    ts_epoch = parse_timestamp_to_epoch(ts_raw)
    if ts_epoch is None:
        if ts_raw is None:
            ts_epoch = fallback_epoch_base + (row_idx * 0.5)
            ts_raw = f"row_seq_{row_idx}"
        else:
            return None, "invalid_timestamp"

    src_ip = (_get_first(row, ("srcip", "src_ip")) or "").strip()
    dst_ip = (_get_first(row, ("dstip", "dst_ip")) or "").strip()
    if not is_valid_ipv4(src_ip):
        rec_id = int(safe_float(_get_first(row, ("id",)), row_idx) or row_idx)
        src_ip = f"198.51.100.{(rec_id % 250) + 1}"
    if not is_valid_ipv4(dst_ip):
        svc = (_get_first(row, ("service",)) or "svc").strip()
        dst_ip = f"203.0.113.{(sum(ord(c) for c in svc) % 250) + 1}"

    spkts = safe_float(_get_first(row, ("spkts",)), 0.0) or 0.0
    dpkts = safe_float(_get_first(row, ("dpkts",)), 0.0) or 0.0
    pkt_cnt = max(0.0, spkts + dpkts)

    sbytes = safe_float(_get_first(row, ("sbytes",)), 0.0) or 0.0
    dbytes = safe_float(_get_first(row, ("dbytes",)), 0.0) or 0.0
    byte_cnt = max(0.0, sbytes + dbytes)

    dur_sec = safe_float(_get_first(row, ("dur",)), None)
    if dur_sec is None or dur_sec < 0:
        return None, "invalid_flow_duration"

    raw_pps = safe_float(_get_first(row, ("rate",)), None)
    sload = safe_float(_get_first(row, ("sload",)), None)
    dload = safe_float(_get_first(row, ("dload",)), None)
    # UNSW sload/dload are bits per second -> divide by 8 for bytes/sec
    raw_bps = ((sload or 0.0) + (dload or 0.0)) / 8.0 if (sload is not None or dload is not None) else None
    raw_iat_ms = safe_float(_get_first(row, ("sinpkt", "sintpkt")), None)

    pps, bps, iat_ms = derive_rate_metrics(
        pkt_cnt, byte_cnt, dur_sec, raw_pps=raw_pps, raw_bps=raw_bps, raw_iat_ms=raw_iat_ms
    )

    dpid, in_port, eth_src = deterministic_virtual_switch_binding(src_ip)
    _, _, eth_dst = deterministic_virtual_switch_binding(dst_ip)
    proto = parse_protocol(_get_first(row, ("proto", "protocol")))

    return (
        {
            "timestamp": round(ts_epoch, 6),
            "window_id": 0,
            "dpid": dpid,
            "in_port": in_port,
            "eth_src": eth_src,
            "eth_dst": eth_dst,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": proto,
            "packet_count": round(pkt_cnt, 4),
            "byte_count": round(byte_cnt, 4),
            "duration_sec": round(dur_sec, 6),
            "packets_per_sec": pps,
            "bytes_per_sec": bps,
            "inter_arrival_ms": iat_ms,
            "label": bin_label,
            "original_timestamp": str(ts_raw),
            "original_label": orig_label,
            "pattern_category": "normal" if bin_label == 0 else orig_label.lower().replace(" ", "_"),
            "data_provenance": "benchmark",
            "source_dataset": "unsw_nb15",
            "is_synthetic": 0,
            "trust_hint": 1.0,
        },
        None,
    )


def ingest_dataset(
    input_path: Path,
    output_path: Path,
    dataset_format: str = "auto",
    window_sec: float = 3.0,
    max_rows: Optional[int] = None,
    deduplicate: bool = False,
) -> Dict[str, Any]:
    """
    Ingest a raw benchmark or Ryu CSV into the canonical TopoGuard SDN schema.
    Returns a detailed ingestion summary dictionary.
    """
    if not input_path.exists():
        raise FileNotFoundError(f"Input dataset not found: {input_path}")
    if dataset_format not in SUPPORTED_FORMATS:
        raise ValueError(f"Unsupported format '{dataset_format}'. Choose from {SUPPORTED_FORMATS}.")

    fallback_epoch_base = 1700000000.0
    records: List[Dict[str, Any]] = []
    dropped_reasons: Dict[str, int] = {}
    seen_keys = set()
    duplicates_removed = 0
    total_raw_rows = 0

    with open(input_path, "r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError(f"Input CSV has no header row: {input_path}")

        detected_format = (
            detect_dataset_format(reader.fieldnames) if dataset_format == "auto" else dataset_format
        )
        norm_field_map = {orig: _norm_col(orig) for orig in reader.fieldnames}

        for idx, raw_row in enumerate(reader, start=1):
            if max_rows is not None and total_raw_rows >= max_rows:
                break
            total_raw_rows += 1
            norm_row = {norm_field_map[k]: (v if v is not None else "") for k, v in raw_row.items() if k is not None}

            if detected_format == "ryu_monitor":
                mapped, err = _map_ryu_row(norm_row, idx)
            elif detected_format == "unsw_nb15":
                mapped, err = _map_unsw_row(norm_row, idx, fallback_epoch_base)
            else:
                mapped, err = _map_cic_family_row(norm_row, idx, detected_format, fallback_epoch_base)

            if err is not None or mapped is None:
                reason = err or "unknown_error"
                dropped_reasons[reason] = dropped_reasons.get(reason, 0) + 1
                continue

            if deduplicate:
                dedup_key = (
                    mapped["timestamp"],
                    mapped["src_ip"],
                    mapped["dst_ip"],
                    mapped["protocol"],
                    mapped["packet_count"],
                    mapped["byte_count"],
                    mapped["duration_sec"],
                    mapped["label"],
                )
                if dedup_key in seen_keys:
                    duplicates_removed += 1
                    continue
                seen_keys.add(dedup_key)

            records.append(mapped)

    if not records:
        raise ValueError(
            f"No valid records remained after ingesting {input_path} (dropped={dropped_reasons})."
        )

    records = assign_chronological_windows(records, window_sec=window_sec)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8", newline="") as out_f:
        writer = csv.DictWriter(out_f, fieldnames=CANONICAL_FLOW_COLUMNS)
        writer.writeheader()
        writer.writerows(records)

    benign_count = sum(1 for r in records if r["label"] == 0)
    attack_count = sum(1 for r in records if r["label"] == 1)
    distinct_windows = len({r["window_id"] for r in records})

    summary = {
        "input_file": str(input_path),
        "output_file": str(output_path),
        "detected_format": detected_format,
        "data_provenance": records[0]["data_provenance"],
        "source_dataset": records[0]["source_dataset"],
        "total_raw_rows": total_raw_rows,
        "ingested_rows": len(records),
        "dropped_rows": sum(dropped_reasons.values()),
        "dropped_reasons": dropped_reasons,
        "duplicates_removed": duplicates_removed,
        "benign_rows": benign_count,
        "attack_rows": attack_count,
        "distinct_windows": distinct_windows,
        "window_sec": window_sec,
        "timestamp_range_epoch": [records[0]["timestamp"], records[-1]["timestamp"]],
        "feature_mapping_spec": FEATURE_MAPPING_SPEC.get(detected_format, {}),
        "derived_openflow_fields": (
            [] if detected_format == "ryu_monitor" else ["dpid", "in_port", "eth_src", "eth_dst", "window_id"]
        ),
    }

    meta_out = output_path.with_suffix(".ingestion_meta.json")
    with open(meta_out, "w", encoding="utf-8") as mf:
        json.dump(summary, mf, indent=2)

    return summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="TopoGuard-SDN Stage A — Benchmark & Ryu Dataset Ingestion"
    )
    parser.add_argument("--input", required=True, help="Path to raw benchmark or Ryu CSV file.")
    parser.add_argument("--output", required=True, help="Output path for canonical flow CSV.")
    parser.add_argument(
        "--format",
        choices=SUPPORTED_FORMATS,
        default="auto",
        help="Input dataset format (default: auto-detect from headers).",
    )
    parser.add_argument(
        "--window-sec",
        type=float,
        default=3.0,
        help="Chronological window bucket width in seconds (matches Ryu poll_interval_sec=3.0).",
    )
    parser.add_argument(
        "--max-rows",
        type=int,
        default=None,
        help="Optional cap on raw rows ingested (useful for rapid smoke tests).",
    )
    parser.add_argument(
        "--deduplicate",
        action="store_true",
        help="Remove exact duplicate flow rows during ingestion.",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Run dataset_validator immediately after ingestion and write JSON + Markdown reports.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    summary = ingest_dataset(
        input_path=Path(args.input),
        output_path=Path(args.output),
        dataset_format=args.format,
        window_sec=args.window_sec,
        max_rows=args.max_rows,
        deduplicate=args.deduplicate,
    )
    print(json.dumps(summary, indent=2))

    if args.report:
        from ml.dataset_validator import validate_canonical_csv, write_validation_reports

        val = validate_canonical_csv(Path(args.output))
        json_p, md_p = write_validation_reports(val, Path(args.output).parent, Path(args.output).stem)
        print(f"Validation status: {val['status']} -> {json_p}, {md_p}")


if __name__ == "__main__":
    main()
