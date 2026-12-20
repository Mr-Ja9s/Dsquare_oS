#!/usr/bin/env python3
"""
TopoGuard-SDN — Controlled Synthetic Flow-Feature Generator (Stage A)
---------------------------------------------------------------------
Generates purely tabular flow-feature CSV records (and an optional synthetic
binding file for offline Trust Module evaluation) for controlled defensive ML
robustness experiments.

MANDATORY SAFETY & SCIENTIFIC HONESTY:
  - Generates ZERO network packets, ZERO sockets, and ZERO live traffic.
  - Strictly tabular feature-level experimental data; NEVER represented as real
    Mininet/Ryu measurements.
  - Every generated row is explicitly tagged with:
      data_provenance = "synthetic"
      source_dataset  = "synthetic_feature_suite_v1"
      is_synthetic    = 1
      original_label  = "SYNTHETIC_<PATTERN>"

Supported feature patterns:
  1. normal               (label=0): benign baseline HTTP/ICMP/transfer-like feature rows
  2. high_volume          (label=1): high-rate, short-IAT burst feature rows toward victim
  3. low_rate_distributed (label=1): multi-source low per-flow pps with elevated fan-in & duration
  4. suspicious_identity  (label=1): MAC/port mismatch or unregistered subnet IP feature rows
  5. unusual_traffic      (label=1): atypical protocol numbers, asymmetric byte/packet ratios, high jitter

Usage:
  python3 -m ml.synthetic_features --output data/synthetic/synthetic_suite.csv --windows 40 --seed 42 --report
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ml.feature_mapping import CANONICAL_FLOW_COLUMNS


SYNTHETIC_PATTERNS = (
    "normal",
    "high_volume",
    "low_rate_distributed",
    "suspicious_identity",
    "unusual_traffic",
)

DEFAULT_TOPOLOGY_HOSTS = [
    {"id": f"h{i}", "ip": f"10.0.0.{i}", "mac": f"00:00:00:00:00:{i:02x}", "dpid": 2 if i <= 5 else 3, "port": (i + 1) if i <= 5 else (i - 4)}
    for i in range(1, 10)
]


def _load_hosts_from_meta(meta_path: Optional[Path]) -> Tuple[List[dict], str]:
    if meta_path and meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            hosts = []
            for h in meta.get("hosts", []):
                sw_id = str(h.get("switch_id", "s2"))
                dpid = int(sw_id.replace("s", "")) if sw_id.startswith("s") and sw_id[1:].isdigit() else 2
                hosts.append(
                    {
                        "id": h["id"],
                        "ip": h["ip"],
                        "mac": h["mac"],
                        "dpid": dpid,
                        "port": int(h.get("switch_port", 2)),
                    }
                )
            if hosts:
                return hosts, str(meta.get("victim_ip", "10.0.0.9"))
        except (OSError, json.JSONDecodeError, ValueError):
            pass
    return list(DEFAULT_TOPOLOGY_HOSTS), "10.0.0.9"


def _make_row(
    *,
    timestamp: float,
    window_id: int,
    dpid: int,
    in_port: int,
    eth_src: str,
    eth_dst: str,
    src_ip: str,
    dst_ip: str,
    protocol: int,
    duration_sec: float,
    pps: float,
    avg_pkt_bytes: float,
    iat_ms: float,
    label: int,
    pattern: str,
    trust_hint: float,
) -> Dict[str, Any]:
    pkt_count = max(1.0, round(pps * duration_sec, 2))
    byte_count = max(40.0, round(pkt_count * avg_pkt_bytes, 2))
    bps = round(byte_count / max(duration_sec, 0.001), 4)
    return {
        "timestamp": round(timestamp, 3),
        "window_id": int(window_id),
        "dpid": int(dpid),
        "in_port": int(in_port),
        "eth_src": eth_src,
        "eth_dst": eth_dst,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": int(protocol),
        "packet_count": pkt_count,
        "byte_count": byte_count,
        "duration_sec": round(duration_sec, 4),
        "packets_per_sec": round(pps, 4),
        "bytes_per_sec": bps,
        "inter_arrival_ms": round(iat_ms, 4),
        "label": int(label),
        "original_timestamp": f"{timestamp:.3f}",
        "original_label": f"SYNTHETIC_{pattern.upper()}",
        "pattern_category": pattern,
        "data_provenance": "synthetic",
        "source_dataset": "synthetic_feature_suite_v1",
        "is_synthetic": 1,
        "trust_hint": round(trust_hint, 4),
    }


def generate_synthetic_feature_dataset(
    output_path: Path,
    num_windows: int = 40,
    window_sec: float = 3.0,
    seed: int = 42,
    patterns: Tuple[str, ...] = SYNTHETIC_PATTERNS,
    topology_meta_path: Optional[Path] = None,
    base_epoch: float = 1735689600.0,
) -> Dict[str, Any]:
    """
    Generate deterministic, chronologically ordered synthetic flow-feature rows
    spanning all requested patterns. Every window includes background normal rows
    so graph fan-in and chronological splits remain realistic for offline GNN tests.
    """
    for p in patterns:
        if p not in SYNTHETIC_PATTERNS:
            raise ValueError(f"Unknown synthetic pattern '{p}'. Allowed: {SYNTHETIC_PATTERNS}")
    if num_windows < 5:
        raise ValueError("num_windows must be >= 5 to support chronological train/val/test splitting.")

    rng = random.Random(seed)
    hosts, victim_ip = _load_hosts_from_meta(topology_meta_path)
    victim_host = next((h for h in hosts if h["ip"] == victim_ip), hosts[-1])
    non_victim_hosts = [h for h in hosts if h["ip"] != victim_ip]

    anomaly_patterns = [p for p in patterns if p != "normal"]
    rows: List[Dict[str, Any]] = []
    synthetic_bindings: Dict[str, dict] = {}
    pattern_counts: Dict[str, int] = {p: 0 for p in patterns}

    # Build a repeating chronological schedule across windows so train/val/test
    # splits each contain both normal and anomalous patterns without shuffling.
    for w_idx in range(1, num_windows + 1):
        win_ts = base_epoch + (w_idx - 1) * window_sec

        # 1. Background normal flows in every window
        normal_hosts = rng.sample(non_victim_hosts, k=min(4, len(non_victim_hosts)))
        for offset, h in enumerate(normal_hosts):
            dst = victim_host if rng.random() < 0.65 else rng.choice(non_victim_hosts)
            if dst["ip"] == h["ip"]:
                dst = victim_host
            proto = rng.choices([6, 17, 1], weights=[0.55, 0.25, 0.20])[0]
            dur = rng.uniform(2.0, 22.0)
            pps = rng.uniform(8.0, 85.0)
            avg_bytes = rng.uniform(64.0, 920.0) if proto != 1 else rng.uniform(64.0, 98.0)
            iat_ms = max(5.0, (1000.0 / max(pps, 1.0)) * rng.uniform(0.85, 1.2))

            rows.append(
                _make_row(
                    timestamp=win_ts + offset * 0.05,
                    window_id=w_idx,
                    dpid=h["dpid"],
                    in_port=h["port"],
                    eth_src=h["mac"],
                    eth_dst=dst["mac"],
                    src_ip=h["ip"],
                    dst_ip=dst["ip"],
                    protocol=proto,
                    duration_sec=dur,
                    pps=pps,
                    avg_pkt_bytes=avg_bytes,
                    iat_ms=iat_ms,
                    label=0,
                    pattern="normal",
                    trust_hint=1.0,
                )
            )
            pattern_counts["normal"] = pattern_counts.get("normal", 0) + 1
            synthetic_bindings.setdefault(
                h["ip"],
                {
                    "ip": h["ip"],
                    "mac": h["mac"],
                    "dpid": h["dpid"],
                    "switch_id": f"s{h['dpid']}",
                    "in_port": h["port"],
                    "last_seen": round(win_ts, 3),
                    "is_synthetic": True,
                },
            )

        # 2. Inject controlled synthetic anomaly feature pattern on alternating windows
        if anomaly_patterns and (w_idx % 2 == 0):
            active_pattern = anomaly_patterns[((w_idx // 2) - 1) % len(anomaly_patterns)]

            if active_pattern == "high_volume":
                sources = rng.sample(non_victim_hosts, k=min(3, len(non_victim_hosts)))
                for idx_s, h in enumerate(sources):
                    dur = rng.uniform(1.5, 8.0)
                    pps = rng.uniform(1200.0, 6500.0)
                    proto = rng.choice([6, 17, 1])
                    avg_bytes = rng.uniform(54.0, 140.0)
                    iat_ms = max(0.08, 1000.0 / pps)
                    rows.append(
                        _make_row(
                            timestamp=win_ts + 0.3 + idx_s * 0.04,
                            window_id=w_idx,
                            dpid=h["dpid"],
                            in_port=h["port"],
                            eth_src=h["mac"],
                            eth_dst=victim_host["mac"],
                            src_ip=h["ip"],
                            dst_ip=victim_host["ip"],
                            protocol=proto,
                            duration_sec=dur,
                            pps=pps,
                            avg_pkt_bytes=avg_bytes,
                            iat_ms=iat_ms,
                            label=1,
                            pattern="high_volume",
                            trust_hint=0.72,
                        )
                    )
                    pattern_counts["high_volume"] += 1

            elif active_pattern == "low_rate_distributed":
                # Many sources, each below naive rate thresholds (22..68 pps), long duration, high fan-in
                sources = rng.sample(non_victim_hosts, k=min(6, len(non_victim_hosts)))
                for idx_s, h in enumerate(sources):
                    dur = rng.uniform(25.0, 95.0)
                    pps = rng.uniform(22.0, 68.0)
                    avg_bytes = rng.uniform(58.0, 128.0)
                    iat_ms = rng.uniform(15.0, 48.0)
                    rows.append(
                        _make_row(
                            timestamp=win_ts + 0.4 + idx_s * 0.03,
                            window_id=w_idx,
                            dpid=h["dpid"],
                            in_port=h["port"],
                            eth_src=h["mac"],
                            eth_dst=victim_host["mac"],
                            src_ip=h["ip"],
                            dst_ip=victim_host["ip"],
                            protocol=6,
                            duration_sec=dur,
                            pps=pps,
                            avg_pkt_bytes=avg_bytes,
                            iat_ms=iat_ms,
                            label=1,
                            pattern="low_rate_distributed",
                            trust_hint=0.80,
                        )
                    )
                    pattern_counts["low_rate_distributed"] += 1

            elif active_pattern == "suspicious_identity":
                # Feature-level identity mismatch (mismatched MAC/port or unregistered IP)
                base_h = non_victim_hosts[min(3, len(non_victim_hosts) - 1)]
                forged_mac = "de:ad:be:ef:00:99"
                wrong_port = base_h["port"] + 3
                rows.append(
                    _make_row(
                        timestamp=win_ts + 0.5,
                        window_id=w_idx,
                        dpid=base_h["dpid"],
                        in_port=wrong_port,
                        eth_src=forged_mac,
                        eth_dst=victim_host["mac"],
                        src_ip=base_h["ip"],
                        dst_ip=victim_host["ip"],
                        protocol=6,
                        duration_sec=rng.uniform(2.0, 10.0),
                        pps=rng.uniform(450.0, 1800.0),
                        avg_pkt_bytes=rng.uniform(60.0, 110.0),
                        iat_ms=rng.uniform(0.5, 2.5),
                        label=1,
                        pattern="suspicious_identity",
                        trust_hint=0.20,
                    )
                )
                pattern_counts["suspicious_identity"] += 1

                # Record mismatched synthetic binding for offline ml/trust.py validation
                synthetic_bindings[base_h["ip"]] = {
                    "ip": base_h["ip"],
                    "mac": forged_mac,
                    "dpid": base_h["dpid"],
                    "switch_id": f"s{base_h['dpid']}",
                    "in_port": wrong_port,
                    "last_seen": round(win_ts + 0.5, 3),
                    "is_synthetic": True,
                }

                unreg_ip = f"10.0.0.{50 + (w_idx % 20)}"
                rows.append(
                    _make_row(
                        timestamp=win_ts + 0.55,
                        window_id=w_idx,
                        dpid=2,
                        in_port=9,
                        eth_src="02:fe:ed:00:00:01",
                        eth_dst=victim_host["mac"],
                        src_ip=unreg_ip,
                        dst_ip=victim_host["ip"],
                        protocol=17,
                        duration_sec=rng.uniform(1.0, 6.0),
                        pps=rng.uniform(300.0, 1400.0),
                        avg_pkt_bytes=rng.uniform(64.0, 220.0),
                        iat_ms=rng.uniform(0.7, 3.3),
                        label=1,
                        pattern="suspicious_identity",
                        trust_hint=0.15,
                    )
                )
                pattern_counts["suspicious_identity"] += 1
                synthetic_bindings[unreg_ip] = {
                    "ip": unreg_ip,
                    "mac": "02:fe:ed:00:00:01",
                    "dpid": 2,
                    "switch_id": "s2",
                    "in_port": 9,
                    "last_seen": round(win_ts + 0.55, 3),
                    "is_synthetic": True,
                }

            elif active_pattern == "unusual_traffic":
                # Unusual protocol numbers (e.g., GRE 47 / SCTP 132), erratic IAT and oversized/tiny payloads
                sources = rng.sample(non_victim_hosts, k=min(2, len(non_victim_hosts)))
                for idx_s, h in enumerate(sources):
                    proto = rng.choice([47, 89, 132])
                    dur = rng.uniform(0.5, 45.0)
                    pps = rng.uniform(180.0, 950.0)
                    avg_bytes = rng.choice([42.0, 1460.0])
                    iat_ms = rng.uniform(0.8, 120.0)
                    rows.append(
                        _make_row(
                            timestamp=win_ts + 0.6 + idx_s * 0.05,
                            window_id=w_idx,
                            dpid=h["dpid"],
                            in_port=h["port"],
                            eth_src=h["mac"],
                            eth_dst=victim_host["mac"],
                            src_ip=h["ip"],
                            dst_ip=victim_host["ip"],
                            protocol=proto,
                            duration_sec=dur,
                            pps=pps,
                            avg_pkt_bytes=avg_bytes,
                            iat_ms=iat_ms,
                            label=1,
                            pattern="unusual_traffic",
                            trust_hint=0.60,
                        )
                    )
                    pattern_counts["unusual_traffic"] += 1

    rows.sort(key=lambda r: (r["timestamp"], r["window_id"]))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=CANONICAL_FLOW_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    bindings_path = output_path.with_name(f"{output_path.stem}_observed_bindings.json")
    with open(bindings_path, "w", encoding="utf-8") as bf:
        json.dump(synthetic_bindings, bf, indent=2)

    manifest = {
        "disclaimer": (
            "SYNTHETIC FEATURE-LEVEL EXPERIMENTAL DATA ONLY. "
            "Generated offline for defensive ML robustness testing; NOT real network telemetry."
        ),
        "data_provenance": "synthetic",
        "source_dataset": "synthetic_feature_suite_v1",
        "is_synthetic": True,
        "seed": seed,
        "num_windows": num_windows,
        "window_sec": window_sec,
        "total_rows": len(rows),
        "benign_rows": sum(1 for r in rows if r["label"] == 0),
        "anomaly_rows": sum(1 for r in rows if r["label"] == 1),
        "pattern_counts": pattern_counts,
        "csv_path": str(output_path),
        "synthetic_bindings_path": str(bindings_path),
    }
    manifest_path = output_path.with_name(f"{output_path.stem}_manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as mf:
        json.dump(manifest, mf, indent=2)

    return manifest


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="TopoGuard-SDN Stage A — Synthetic Flow-Feature Dataset Generator"
    )
    parser.add_argument(
        "--output",
        default="data/synthetic/synthetic_suite.csv",
        help="Output CSV path for synthetic flow-feature records.",
    )
    parser.add_argument("--windows", type=int, default=40, help="Number of 3-second polling windows.")
    parser.add_argument("--window-sec", type=float, default=3.0, help="Seconds per polling window.")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed.")
    parser.add_argument(
        "--patterns",
        nargs="+",
        default=list(SYNTHETIC_PATTERNS),
        choices=list(SYNTHETIC_PATTERNS),
        help="Subset of synthetic feature patterns to include.",
    )
    parser.add_argument(
        "--meta",
        default="data/topology_meta.json",
        help="Optional topology_meta.json path for host alignment.",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Run dataset_validator immediately and emit JSON + Markdown validation reports.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    project_root = Path(__file__).resolve().parent.parent
    out_path = Path(args.output) if Path(args.output).is_absolute() else (project_root / args.output)
    meta_path = Path(args.meta) if Path(args.meta).is_absolute() else (project_root / args.meta)

    manifest = generate_synthetic_feature_dataset(
        output_path=out_path,
        num_windows=args.windows,
        window_sec=args.window_sec,
        seed=args.seed,
        patterns=tuple(args.patterns),
        topology_meta_path=meta_path,
    )
    print(json.dumps(manifest, indent=2))

    if args.report:
        from ml.dataset_validator import validate_canonical_csv, write_validation_reports

        val = validate_canonical_csv(out_path)
        json_p, md_p = write_validation_reports(val, out_path.parent, out_path.stem)
        print(f"Validation status: {val['status']} -> {json_p}, {md_p}")


if __name__ == "__main__":
    main()
