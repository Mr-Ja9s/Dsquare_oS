#!/usr/bin/env python3
"""
TopoGuard-SDN — Common Feature-Mapping Layer (Stage A)
------------------------------------------------------
Bridges authorized network-security benchmark datasets (CIC-IDS2017, CIC-DDoS2019,
UNSW-NB15, InSDN) and synthetic experimental feature records into the canonical
TopoGuard SDN flow schema consumed by `ryu_app/monitor.py`, `ml/preprocess.py`,
and `ml/graph_builder.py`.

Design principles:
  1. Strict backward compatibility: every canonical row includes all 16 columns
     required by `ml/preprocess.py` (`REQUIRED_RAW_COLS`) so existing training
     and graph-building pipelines work without modification.
  2. Explicit provenance: every row carries `data_provenance`
     ("real_telemetry" | "benchmark" | "synthetic"), `source_dataset`,
     `is_synthetic` (0 or 1), `original_timestamp`, `original_label`, and
     `pattern_category`.
  3. Zero fabrication of real hardware measurements: when a benchmark dataset
     does not contain OpenFlow switch fields (`dpid`, `in_port`, `eth_src`,
     `eth_dst`), deterministic placeholder mappings are applied and explicitly
     documented in `FEATURE_MAPPING_SPEC` and per-run provenance metadata.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


# Matches `ryu_app/monitor.py` CSV_HEADERS and `ml/preprocess.py` REQUIRED_RAW_COLS
RYU_BASE_COLUMNS: List[str] = [
    "timestamp",
    "window_id",
    "dpid",
    "in_port",
    "eth_src",
    "eth_dst",
    "src_ip",
    "dst_ip",
    "protocol",
    "packet_count",
    "byte_count",
    "duration_sec",
    "packets_per_sec",
    "bytes_per_sec",
    "inter_arrival_ms",
    "label",
]

PROVENANCE_COLUMNS: List[str] = [
    "original_timestamp",
    "original_label",
    "pattern_category",
    "data_provenance",
    "source_dataset",
    "is_synthetic",
    "trust_hint",
]

CANONICAL_FLOW_COLUMNS: List[str] = RYU_BASE_COLUMNS + PROVENANCE_COLUMNS

VALID_PROVENANCES = {"real_telemetry", "benchmark", "synthetic"}

# Standard IANA IP protocol number mapping for datasets using string names (e.g. UNSW-NB15)
PROTOCOL_STR_TO_INT: Dict[str, int] = {
    "icmp": 1,
    "igmp": 2,
    "tcp": 6,
    "udp": 17,
    "ipv6": 41,
    "gre": 47,
    "esp": 50,
    "ah": 51,
    "icmpv6": 58,
    "ospf": 89,
    "sctp": 132,
    "arp": 0,
    "any": 0,
    "unas": 0,
}

# Explicit, auditable feature mapping specification across all supported formats
FEATURE_MAPPING_SPEC: Dict[str, Dict[str, Dict[str, str]]] = {
    "ryu_monitor": {
        "timestamp": {"source": "timestamp", "transform": "direct_epoch_sec"},
        "src_ip": {"source": "src_ip", "transform": "direct"},
        "dst_ip": {"source": "dst_ip", "transform": "direct"},
        "protocol": {"source": "protocol", "transform": "direct_iana_int"},
        "packet_count": {"source": "packet_count", "transform": "direct"},
        "byte_count": {"source": "byte_count", "transform": "direct"},
        "duration_sec": {"source": "duration_sec", "transform": "direct_sec"},
        "packets_per_sec": {"source": "packets_per_sec", "transform": "direct"},
        "bytes_per_sec": {"source": "bytes_per_sec", "transform": "direct"},
        "inter_arrival_ms": {"source": "inter_arrival_ms", "transform": "direct_ms"},
        "dpid": {"source": "dpid", "transform": "direct_openflow_dpid"},
        "in_port": {"source": "in_port", "transform": "direct_openflow_port"},
        "eth_src": {"source": "eth_src", "transform": "direct_mac"},
        "eth_dst": {"source": "eth_dst", "transform": "direct_mac"},
        "label": {"source": "label", "transform": "binary_0_1"},
    },
    "cic_ids2017": {
        "timestamp": {"source": "Timestamp", "transform": "parse_datetime_to_epoch_sec"},
        "src_ip": {"source": "Source IP (or Flow ID)", "transform": "direct_or_flow_id_extract"},
        "dst_ip": {"source": "Destination IP (or Flow ID)", "transform": "direct_or_flow_id_extract"},
        "protocol": {"source": "Protocol", "transform": "iana_int"},
        "packet_count": {"source": "Total Fwd Packets + Total Backward Packets", "transform": "sum_counts"},
        "byte_count": {"source": "Total Length of Fwd Packets + Total Length of Bwd Packets", "transform": "sum_bytes"},
        "duration_sec": {"source": "Flow Duration", "transform": "microseconds_to_seconds"},
        "packets_per_sec": {"source": "Flow Packets/s", "transform": "direct_or_derived_from_count_dur"},
        "bytes_per_sec": {"source": "Flow Bytes/s", "transform": "direct_or_derived_from_bytes_dur"},
        "inter_arrival_ms": {"source": "Flow IAT Mean", "transform": "microseconds_to_milliseconds"},
        "dpid": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_dpid_from_src_ip"},
        "in_port": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_port_from_src_ip"},
        "eth_src": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_mac_from_src_ip"},
        "eth_dst": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_mac_from_dst_ip"},
        "label": {"source": "Label", "transform": "0_if_BENIGN_else_1"},
    },
    "cic_ddos2019": {
        "timestamp": {"source": "Timestamp", "transform": "parse_datetime_to_epoch_sec"},
        "src_ip": {"source": "Source IP (or Flow ID)", "transform": "direct_or_flow_id_extract"},
        "dst_ip": {"source": "Destination IP (or Flow ID)", "transform": "direct_or_flow_id_extract"},
        "protocol": {"source": "Protocol", "transform": "iana_int"},
        "packet_count": {"source": "Total Fwd Packets + Total Backward Packets", "transform": "sum_counts"},
        "byte_count": {"source": "Total Length of Fwd Packets + Total Length of Bwd Packets", "transform": "sum_bytes"},
        "duration_sec": {"source": "Flow Duration", "transform": "microseconds_to_seconds"},
        "packets_per_sec": {"source": "Flow Packets/s", "transform": "direct_or_derived_from_count_dur"},
        "bytes_per_sec": {"source": "Flow Bytes/s", "transform": "direct_or_derived_from_bytes_dur"},
        "inter_arrival_ms": {"source": "Flow IAT Mean", "transform": "microseconds_to_milliseconds"},
        "dpid": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_dpid_from_src_ip"},
        "in_port": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_port_from_src_ip"},
        "eth_src": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_mac_from_src_ip"},
        "eth_dst": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_mac_from_dst_ip"},
        "label": {"source": "Label", "transform": "0_if_BENIGN_else_1"},
    },
    "unsw_nb15": {
        "timestamp": {"source": "Stime (or Ltime)", "transform": "direct_epoch_sec_or_sequential_index"},
        "src_ip": {"source": "srcip", "transform": "direct_or_deterministic_placeholder_if_csv_split"},
        "dst_ip": {"source": "dstip", "transform": "direct_or_deterministic_placeholder_if_csv_split"},
        "protocol": {"source": "proto", "transform": "protocol_string_to_iana_int"},
        "packet_count": {"source": "spkts + dpkts (or Spkts + Dpkts)", "transform": "sum_counts"},
        "byte_count": {"source": "sbytes + dbytes", "transform": "sum_bytes"},
        "duration_sec": {"source": "dur", "transform": "direct_sec"},
        "packets_per_sec": {"source": "rate (or packet_count / dur)", "transform": "direct_or_derived"},
        "bytes_per_sec": {"source": "(sload + dload)/8 or byte_count / dur", "transform": "derived_bytes_per_sec"},
        "inter_arrival_ms": {"source": "sinpkt / Sintpkt (ms)", "transform": "direct_ms_or_derived"},
        "dpid": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_dpid_from_src_ip"},
        "in_port": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_port_from_src_ip"},
        "eth_src": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_mac_from_src_ip"},
        "eth_dst": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_mac_from_dst_ip"},
        "label": {"source": "label (with attack_cat preserved)", "transform": "binary_0_1"},
    },
    "insdn": {
        "timestamp": {"source": "Timestamp", "transform": "parse_datetime_to_epoch_sec"},
        "src_ip": {"source": "Src IP (or Flow ID)", "transform": "direct_or_flow_id_extract"},
        "dst_ip": {"source": "Dst IP (or Flow ID)", "transform": "direct_or_flow_id_extract"},
        "protocol": {"source": "Protocol", "transform": "iana_int"},
        "packet_count": {"source": "Tot Fwd Pkts + Tot Bwd Pkts", "transform": "sum_counts"},
        "byte_count": {"source": "TotLen Fwd Pkts + TotLen Bwd Pkts", "transform": "sum_bytes"},
        "duration_sec": {"source": "Flow Duration", "transform": "microseconds_to_seconds"},
        "packets_per_sec": {"source": "Flow Pkts/s", "transform": "direct_or_derived_from_count_dur"},
        "bytes_per_sec": {"source": "Flow Byts/s", "transform": "direct_or_derived_from_bytes_dur"},
        "inter_arrival_ms": {"source": "Flow IAT Mean", "transform": "microseconds_to_milliseconds"},
        "dpid": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_dpid_from_src_ip"},
        "in_port": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_port_from_src_ip"},
        "eth_src": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_mac_from_src_ip"},
        "eth_dst": {"source": "unavailable_in_benchmark", "transform": "deterministic_virtual_mac_from_dst_ip"},
        "label": {"source": "Label", "transform": "0_if_Normal_else_1"},
    },
}


def safe_float(value: Any, default: Optional[float] = None) -> Optional[float]:
    """Parse finite float; return `default` on blank, NaN, Inf, or unparseable input."""
    if value is None:
        return default
    if isinstance(value, (int, float)):
        fval = float(value)
        return fval if math.isfinite(fval) else default
    text = str(value).strip()
    if not text or text.lower() in {"nan", "inf", "+inf", "-inf", "infinity", "-infinity", "null", "none", "na", "n/a"}:
        return default
    try:
        fval = float(text)
        return fval if math.isfinite(fval) else default
    except ValueError:
        return default


def parse_protocol(value: Any) -> int:
    """Convert numeric or string protocol representation to an IANA IP protocol number."""
    if value is None:
        return 0
    text = str(value).strip().lower()
    if not text:
        return 0
    if text in PROTOCOL_STR_TO_INT:
        return PROTOCOL_STR_TO_INT[text]
    fval = safe_float(text, None)
    if fval is not None:
        ival = int(round(fval))
        return ival if 0 <= ival <= 255 else 0
    return 0


def parse_timestamp_to_epoch(value: Any) -> Optional[float]:
    """
    Parse benchmark timestamps (Unix epoch seconds/ms, ISO-8601, CICFlowMeter
    DD/MM/YYYY HH:MM:SS(.ffffff), MM/DD/YYYY HH:MM, or InSDN AM/PM timestamps)
    into UTC epoch seconds. Returns None if unparseable.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None

    # 1. Numeric epoch seconds or milliseconds
    num = safe_float(text, None)
    if num is not None and num > 0:
        # Epoch milliseconds (> year 2286 in seconds)
        if num > 1e11:
            return round(num / 1000.0, 6)
        return round(num, 6)

    # 2. ISO-8601
    try:
        iso_text = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return round(dt.timestamp(), 6)
    except ValueError:
        pass

    # 3. Common CIC-IDS2017 / CIC-DDoS2019 / InSDN date formats
    formats = [
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%d/%m/%Y %H:%M:%S.%f",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%d/%m/%Y %I:%M:%S %p",
        "%d/%m/%Y %I:%M %p",
        "%m/%d/%Y %H:%M:%S.%f",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %I:%M %p",
        "%Y/%m/%d %H:%M:%S",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return round(dt.timestamp(), 6)
        except ValueError:
            continue

    return None


def is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except (ValueError, AttributeError):
        return False


def parse_flow_id_ips(flow_id: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract (src_ip, dst_ip) from CICFlowMeter Flow ID format `src_ip-dst_ip-sport-dport-proto`."""
    if not flow_id:
        return None, None
    parts = [p.strip() for p in str(flow_id).split("-")]
    if len(parts) >= 2 and is_valid_ipv4(parts[0]) and is_valid_ipv4(parts[1]):
        return parts[0], parts[1]
    return None, None


def deterministic_virtual_switch_binding(ip_str: str, num_switches: int = 3) -> Tuple[int, int, str]:
    """
    Derive deterministic virtual (dpid, in_port, mac) for benchmark datasets that
    do not contain physical OpenFlow switch telemetry.
    Clearly logged as benchmark-derived metadata (never real OpenFlow state).
    """
    digest = hashlib.sha256(ip_str.encode("utf-8")).digest()
    # Map onto edge switches (dpid 2..num_switches) so dpid 1 remains core switch
    edge_count = max(1, num_switches - 1)
    dpid = 2 + (digest[0] % edge_count)
    in_port = 2 + (digest[1] % 24)
    # Locally administered unicast MAC prefix 02:xx:xx:xx:xx:xx
    mac = f"02:{digest[2]:02x}:{digest[3]:02x}:{digest[4]:02x}:{digest[5]:02x}:{digest[6]:02x}"
    return dpid, in_port, mac


def canonical_label_from_raw(raw_label: Any) -> Tuple[int, str]:
    """
    Convert a benchmark ground-truth label into (binary_label, cleaned_original_label).
    Benign labels (`0`, `benign`, `normal`) map to 0; all other non-empty attack labels map to 1.
    """
    text = str(raw_label).strip() if raw_label is not None else ""
    low = text.lower()
    if low in {"0", "0.0", "benign", "normal", "legitimate", "clean"}:
        return 0, text or "BENIGN"
    if low in {"1", "1.0"}:
        return 1, text
    if not text:
        raise ValueError("Empty ground-truth label encountered; refusing to guess label.")
    return 1, text


def derive_rate_metrics(
    packet_count: float,
    byte_count: float,
    duration_sec: float,
    raw_pps: Optional[float] = None,
    raw_bps: Optional[float] = None,
    raw_iat_ms: Optional[float] = None,
) -> Tuple[float, float, float]:
    """Compute safe non-negative (packets_per_sec, bytes_per_sec, inter_arrival_ms)."""
    dur_safe = max(duration_sec, 0.001)
    pps = raw_pps if (raw_pps is not None and raw_pps >= 0.0) else (packet_count / dur_safe)
    bps = raw_bps if (raw_bps is not None and raw_bps >= 0.0) else (byte_count / dur_safe)
    if raw_iat_ms is not None and raw_iat_ms >= 0.0:
        iat_ms = raw_iat_ms
    else:
        iat_ms = (dur_safe * 1000.0 / packet_count) if packet_count > 0 else 1000.0
    return (
        round(max(0.0, pps), 4),
        round(max(0.0, bps), 4),
        round(max(0.0, iat_ms), 4),
    )


def assign_chronological_windows(
    rows: List[Dict[str, Any]],
    window_sec: float = 3.0,
) -> List[Dict[str, Any]]:
    """
    Sort rows strictly by `timestamp` and assign contiguous `window_id` integers
    matching Ryu's `poll_interval_sec` (default 3.0 s) without altering timestamps.
    """
    if not rows:
        return []
    ordered = sorted(rows, key=lambda r: float(r["timestamp"]))
    base_ts = float(ordered[0]["timestamp"])
    bucket_sec = max(0.1, float(window_sec))
    for row in ordered:
        # Preserve authentic Ryu window_id if already positive and provenance is real_telemetry
        if row.get("data_provenance") == "real_telemetry" and int(row.get("window_id", 0)) > 0:
            continue
        delta = max(0.0, float(row["timestamp"]) - base_ts)
        row["window_id"] = int(delta // bucket_sec) + 1
    return ordered
