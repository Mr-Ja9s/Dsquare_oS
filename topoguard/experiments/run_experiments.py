#!/usr/bin/env python3
"""
TopoGuard-SDN — Stage B: Reproducible Experiment Runner & Labelling Framework
------------------------------------------------------------------------------
Coordinates existing Stage A and SDN modules without duplicating their logic:
  - Stage A ingestion:   `ml/dataset_ingestion.py` (CIC-IDS2017, CIC-DDoS2019,
                         UNSW-NB15, InSDN, and Ryu OpenFlow monitor CSVs)
  - Stage A synthetic:   `ml/synthetic_features.py` (5 controlled tabular patterns)
  - Stage A validation:  `ml/dataset_validator.py` (schema, types, labels, provenance)
  - Stage A schema:      `ml/feature_mapping.py` (CANONICAL_FLOW_COLUMNS)
  - Trust verification:  `ml/trust.py` (IP-MAC-switch-port binding checks)
  - Benign telemetry:    `mininet/topology.py`, `mininet/traffic_normal.py`,
                         `ryu_app/monitor.py` (isolated 10.0.0.0/24 lab only)

MANDATORY SAFETY & SCIENTIFIC HONESTY GUARANTEES:
  1. Never generates operational DDoS, flooding, spoofing, or Slowloris traffic.
  2. Live Mininet collection ONLY runs genuine benign traffic (`traffic_normal.py`)
     inside the isolated 10.0.0.0/24 virtual subnet.
  3. If Mininet or Ryu is unavailable, live collection is honestly reported as
     skipped — NEVER fabricated or silently replaced with synthetic data.
  4. Strictly separates and labels `measured` (real_telemetry), `benchmark_derived`
     (benchmark), `synthetic`, and `simulated` provenance across all artifacts.

Usage:
  python3 -m experiments.run_experiments --config experiments/configs/small.yaml
  python3 -m experiments.run_experiments --config experiments/configs/medium.yaml --seed 7
  python3 -m experiments.run_experiments --config experiments/configs/small.yaml \\
      --source benchmark --benchmark-input path/to/cic.csv --benchmark-format cic_ids2017
"""

from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import importlib.metadata
import importlib.util
import ipaddress
import json
import logging
import os
import platform
import random
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ml.dataset_ingestion import SUPPORTED_FORMATS, ingest_dataset
from ml.dataset_validator import (
    render_markdown_report,
    validate_canonical_csv,
)
from ml.feature_mapping import (
    CANONICAL_FLOW_COLUMNS,
    VALID_PROVENANCES,
    is_valid_ipv4,
    safe_float,
)
from ml.synthetic_features import SYNTHETIC_PATTERNS, generate_synthetic_feature_dataset
from ml.trust import compute_trust_report, load_observed_bindings

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:
    yaml = None  # type: ignore[assignment]


PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALLOWED_MININET_SUBNET = ipaddress.IPv4Network("10.0.0.0/24")

VALID_TOPOLOGY_MAP: Dict[str, str] = {
    "small": "standard",
    "medium": "alt",
}
VALID_DATASET_SOURCES = {"live_benign", "benchmark", "synthetic", "multi"}

MANIFEST_CSV_COLUMNS: List[str] = [
    "record_id",
    "run_id",
    "original_timestamp",
    "timestamp",
    "window_id",
    "original_label",
    "label",
    "pattern_category",
    "source_dataset",
    "data_provenance",
    "is_synthetic",
    "topology_id",
    "source_file",
]

TRACKED_DEPENDENCIES: Tuple[str, ...] = (
    "fastapi",
    "uvicorn",
    "pydantic",
    "PyYAML",
    "requests",
    "numpy",
    "pandas",
    "scikit-learn",
    "networkx",
    "scipy",
    "joblib",
    "torch",
    "torch-geometric",
    "ryu",
    "mininet",
)


class ConfigValidationError(ValueError):
    """Raised when an experiment YAML configuration is malformed or incomplete."""

    def __init__(self, errors: List[str]):
        self.errors = errors
        super().__init__("Invalid experiment configuration:\n  - " + "\n  - ".join(errors))


# ---------------------------------------------------------------------------
# YAML Load / Dump (PyYAML primary, strict stdlib subset fallback)
# ---------------------------------------------------------------------------


def _parse_yaml_scalar(raw: str) -> Any:
    """Parse a YAML scalar value (quoted string, bool, null, int, float, or inline list)."""
    text = raw.strip()
    if text == "":
        return ""
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        if len(text) >= 2:
            return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    low = text.lower()
    if low in ("null", "~", "none"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"[+-]?\d+", text):
        return int(text)
    if re.fullmatch(r"[+-]?(\d+\.\d*|\.\d+)([eE][+-]?\d+)?", text):
        return float(text)
    return text


def _strip_yaml_comment(line: str) -> str:
    """Strip inline `# ...` comments outside single/double quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _stdlib_safe_load_yaml(content: str) -> Any:
    """Minimal indentation-based YAML subset parser used only when PyYAML is not installed."""
    raw_lines: List[Tuple[int, str]] = []
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        if "\t" in raw_line.split("#")[0]:
            raise ConfigValidationError([f"Tab indentation is not valid YAML (line {line_no})."])
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        raw_lines.append((indent, cleaned.lstrip(" ")))

    if not raw_lines:
        return {}

    def _parse_block(start_idx: int, expected_indent: int) -> Tuple[Any, int]:
        idx = start_idx
        is_list = raw_lines[idx][1].startswith("- ") or raw_lines[idx][1] == "-"
        if is_list:
            items: List[Any] = []
            while idx < len(raw_lines):
                indent, text = raw_lines[idx]
                if indent < expected_indent:
                    break
                if indent > expected_indent:
                    raise ConfigValidationError([f"Unexpected YAML list indentation near '{text}'."])
                if not (text.startswith("- ") or text == "-"):
                    break
                remainder = text[2:].strip() if text.startswith("- ") else ""
                idx += 1
                if remainder:
                    items.append(_parse_yaml_scalar(remainder))
                elif idx < len(raw_lines) and raw_lines[idx][0] > expected_indent:
                    nested, idx = _parse_block(idx, raw_lines[idx][0])
                    items.append(nested)
                else:
                    items.append(None)
            return items, idx

        mapping: Dict[str, Any] = {}
        while idx < len(raw_lines):
            indent, text = raw_lines[idx]
            if indent < expected_indent:
                break
            if indent > expected_indent:
                raise ConfigValidationError([f"Unexpected YAML mapping indentation near '{text}'."])
            if ":" not in text:
                raise ConfigValidationError([f"Invalid YAML line (missing ':'): '{text}'."])
            key_part, val_part = text.split(":", 1)
            key = key_part.strip().strip('"').strip("'")
            val_str = val_part.strip()
            idx += 1
            if val_str != "":
                mapping[key] = _parse_yaml_scalar(val_str)
            elif idx < len(raw_lines) and raw_lines[idx][0] > expected_indent:
                nested, idx = _parse_block(idx, raw_lines[idx][0])
                mapping[key] = nested
            else:
                mapping[key] = None
        return mapping, idx

    parsed, final_idx = _parse_block(0, raw_lines[0][0])
    if final_idx != len(raw_lines):
        raise ConfigValidationError(["Trailing unparsed YAML content detected."])
    return parsed


def _stdlib_safe_dump_yaml(data: Any, indent: int = 0) -> str:
    """Clean YAML serializer fallback when PyYAML is not installed."""
    prefix = " " * indent
    if isinstance(data, dict):
        lines: List[str] = []
        for k, v in data.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{prefix}{k}:")
                lines.append(_stdlib_safe_dump_yaml(v, indent + 2))
            elif isinstance(v, list):
                lines.append(f"{prefix}{k}: []")
            elif isinstance(v, dict):
                lines.append(f"{prefix}{k}: {{}}")
            else:
                lines.append(f"{prefix}{k}: {_format_yaml_scalar(v)}")
        return "\n".join(lines)
    if isinstance(data, list):
        lines = []
        for item in data:
            if isinstance(item, (dict, list)) and item:
                lines.append(f"{prefix}-")
                lines.append(_stdlib_safe_dump_yaml(item, indent + 2))
            else:
                lines.append(f"{prefix}- {_format_yaml_scalar(item)}")
        return "\n".join(lines)
    return f"{prefix}{_format_yaml_scalar(data)}"


def _format_yaml_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    return json.dumps(str(val))


def load_yaml_config(config_path: Path) -> Dict[str, Any]:
    """Load an experiment YAML configuration file into a validated Python dictionary."""
    if not config_path.exists():
        raise FileNotFoundError(f"Experiment config file not found: {config_path}")

    raw_text = config_path.read_text(encoding="utf-8")
    if yaml is not None:
        try:
            loaded = yaml.safe_load(raw_text)
        except Exception as exc:
            raise ConfigValidationError([f"YAML parse error in {config_path}: {exc}"]) from exc
    else:
        loaded = _stdlib_safe_load_yaml(raw_text)

    if not isinstance(loaded, dict):
        raise ConfigValidationError(["Root of experiment YAML must be a key-value mapping."])

    return validate_experiment_config(loaded)


def dump_yaml_config(config: Dict[str, Any], target_path: Path) -> None:
    """Persist resolved experiment configuration as clean YAML."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if yaml is not None:
        rendered = yaml.safe_dump(config, sort_keys=False, default_flow_style=False)
    else:
        rendered = _stdlib_safe_dump_yaml(config) + "\n"
    target_path.write_text(rendered, encoding="utf-8")


# ---------------------------------------------------------------------------
# Configuration Validation
# ---------------------------------------------------------------------------


def validate_experiment_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validate completeness, types, safety constraints, and reproducibility metadata
    for a Stage B experiment configuration. Returns a deep-copied normalized dict.
    """
    errors: List[str] = []
    if not isinstance(cfg, dict):
        raise ConfigValidationError(["Configuration must be a dictionary."])

    normalized = copy.deepcopy(cfg)

    for section in ("experiment", "topology", "dataset", "feature_processing"):
        if section not in normalized or not isinstance(normalized[section], dict):
            errors.append(f"Missing required configuration section '{section}'.")

    if errors:
        raise ConfigValidationError(errors)

    exp = normalized["experiment"]
    topo = normalized["topology"]
    ds = normalized["dataset"]
    fp = normalized["feature_processing"]
    tc = normalized.setdefault("traffic_collection", {})
    repro = normalized.setdefault("reproducibility", {})

    # 1. Experiment metadata
    exp_name = exp.get("name")
    if not isinstance(exp_name, str) or not exp_name.strip():
        errors.append("experiment.name must be a non-empty string.")
    if "description" not in exp or not isinstance(exp.get("description"), str) or not exp["description"].strip():
        errors.append("experiment.description must be a non-empty string.")

    seed = exp.get("seed")
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        errors.append("experiment.seed must be a non-negative integer.")

    output_dir = exp.get("output_dir", "data/runs")
    if not isinstance(output_dir, str) or not output_dir.strip():
        errors.append("experiment.output_dir must be a non-empty relative or absolute path string.")
    else:
        exp["output_dir"] = output_dir.strip()
    exp.setdefault("stage", "stage_b")
    exp.setdefault("tags", [])

    # 2. Topology configuration (must match existing Mininet topology capabilities)
    topo_id = str(topo.get("id", "")).strip().lower()
    mininet_topo = str(topo.get("mininet_topo", "")).strip().lower()
    if topo_id not in VALID_TOPOLOGY_MAP:
        errors.append(f"topology.id must be one of {sorted(VALID_TOPOLOGY_MAP.keys())}; got '{topo_id}'.")
    else:
        expected_mn = VALID_TOPOLOGY_MAP[topo_id]
        if not mininet_topo:
            topo["mininet_topo"] = expected_mn
            mininet_topo = expected_mn
        elif mininet_topo != expected_mn:
            errors.append(
                f"topology.mininet_topo '{mininet_topo}' does not match topology.id '{topo_id}' "
                f"(expected '{expected_mn}' from mininet/topology.py)."
            )

    subnet_str = str(topo.get("subnet", "10.0.0.0/24")).strip()
    if subnet_str != "10.0.0.0/24":
        errors.append(f"topology.subnet must remain isolated Mininet subnet '10.0.0.0/24'; got '{subnet_str}'.")

    victim_ip = str(topo.get("victim_ip", "10.0.0.9")).strip()
    if not is_valid_ipv4(victim_ip) or ipaddress.IPv4Address(victim_ip) not in ALLOWED_MININET_SUBNET:
        errors.append(f"topology.victim_ip '{victim_ip}' must be inside {ALLOWED_MININET_SUBNET}.")

    topo.setdefault("controller_host", "127.0.0.1")
    topo.setdefault("controller_openflow_port", 6653)
    topo.setdefault("controller_rest_port", 8080)
    topo.setdefault("victim_host", "h9")

    # 3. Dataset configuration
    source = str(ds.get("source", "")).strip().lower()
    if source not in VALID_DATASET_SOURCES:
        errors.append(f"dataset.source must be one of {sorted(VALID_DATASET_SOURCES)}; got '{source}'.")

    bench_cfg = ds.setdefault("benchmark", {})
    syn_cfg = ds.setdefault("synthetic", {})
    if not isinstance(bench_cfg, dict) or not isinstance(syn_cfg, dict):
        errors.append("dataset.benchmark and dataset.synthetic must be mappings.")
    else:
        bench_fmt = str(bench_cfg.get("format", "auto")).strip().lower()
        if bench_fmt not in SUPPORTED_FORMATS:
            errors.append(f"dataset.benchmark.format '{bench_fmt}' must be one of {SUPPORTED_FORMATS}.")
        bench_cfg["format"] = bench_fmt
        bench_cfg.setdefault("enabled", source == "benchmark")
        bench_cfg.setdefault("input_path", "")
        bench_cfg.setdefault("max_rows", None)
        bench_cfg.setdefault("deduplicate", False)

        syn_cfg.setdefault("enabled", source == "synthetic")
        num_windows = syn_cfg.get("num_windows", 24)
        if isinstance(num_windows, bool) or not isinstance(num_windows, int) or num_windows < 5:
            errors.append("dataset.synthetic.num_windows must be an integer >= 5.")
        syn_win_sec = safe_float(syn_cfg.get("window_sec", 3.0), None)
        if syn_win_sec is None or syn_win_sec <= 0:
            errors.append("dataset.synthetic.window_sec must be a positive number.")
        patterns = syn_cfg.get("patterns", list(SYNTHETIC_PATTERNS))
        if not isinstance(patterns, list) or not patterns:
            errors.append("dataset.synthetic.patterns must be a non-empty list.")
        else:
            invalid_pats = [p for p in patterns if p not in SYNTHETIC_PATTERNS]
            if invalid_pats:
                errors.append(
                    f"Unsupported synthetic patterns {invalid_pats}; allowed: {list(SYNTHETIC_PATTERNS)}."
                )

    # 4. Traffic collection safety & settings
    if not isinstance(tc, dict):
        errors.append("traffic_collection must be a mapping.")
    else:
        tc.setdefault("enabled", source == "live_benign")
        dur = tc.get("duration_sec", 30)
        if isinstance(dur, bool) or not isinstance(dur, int) or dur <= 0:
            errors.append("traffic_collection.duration_sec must be a positive integer.")
        poll = tc.get("poll_interval_sec", 3)
        if isinstance(poll, bool) or not isinstance(poll, int) or poll <= 0:
            errors.append("traffic_collection.poll_interval_sec must be a positive integer.")
        for ip_key, default_ip in (("target_ip", "10.0.0.9"), ("secondary_target_ip", "10.0.0.1")):
            ip_val = str(tc.get(ip_key, default_ip)).strip()
            if not is_valid_ipv4(ip_val) or ipaddress.IPv4Address(ip_val) not in ALLOWED_MININET_SUBNET:
                errors.append(
                    f"SAFETY VIOLATION: traffic_collection.{ip_key}='{ip_val}' must be inside {ALLOWED_MININET_SUBNET}."
                )
            tc[ip_key] = ip_val
        tc.setdefault("traffic_hosts", ["h2", "h3", "h4"])
        tc.setdefault("manage_ryu", False)

    # 5. Feature processing settings
    win_sec = safe_float(fp.get("window_sec", 3.0), None)
    if win_sec is None or win_sec <= 0:
        errors.append("feature_processing.window_sec must be a positive number.")
    train_r = safe_float(fp.get("train_ratio", 0.60), None)
    val_r = safe_float(fp.get("val_ratio", 0.20), None)
    test_r = safe_float(fp.get("test_ratio", 0.20), None)
    if None in (train_r, val_r, test_r):
        errors.append("feature_processing split ratios (train_ratio, val_ratio, test_ratio) must be numbers.")
    else:
        if train_r <= 0 or val_r <= 0 or test_r <= 0:  # type: ignore[operator]
            errors.append("feature_processing split ratios must all be strictly positive.")
        elif abs((train_r + val_r + test_r) - 1.0) > 1e-5:  # type: ignore[operator]
            errors.append(
                f"feature_processing split ratios must sum to 1.0; got {train_r + val_r + test_r:.6f}."  # type: ignore[operator]
            )
    fp.setdefault("run_trust_check", True)

    # 6. Reproducibility defaults
    repro.setdefault("deterministic_seed", True)
    repro.setdefault("record_environment", True)
    repro.setdefault("strict_validation", False)

    if errors:
        raise ConfigValidationError(errors)

    return normalized


# ---------------------------------------------------------------------------
# Reproducibility, Environment & Topology Metadata Helpers
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_name(name: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "_", name.strip()).strip("_").lower()
    return cleaned[:40] or "experiment"


def generate_run_id(experiment_name: str, seed: int) -> str:
    """Create a collision-free UTC timestamped run identifier."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    short_uid = uuid.uuid4().hex[:6]
    return f"{stamp}_{_sanitize_name(experiment_name)}_seed{seed}_{short_uid}"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_environment_metadata() -> Dict[str, Any]:
    """Capture Python runtime, OS, git commit (if available), and dependency versions."""
    dep_versions: Dict[str, Optional[str]] = {}
    for pkg in TRACKED_DEPENDENCIES:
        try:
            dep_versions[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            dep_versions[pkg] = None

    git_commit: Optional[str] = None
    if shutil.which("git") is not None:
        try:
            out = subprocess.check_output(
                ["git", "rev-parse", "--short", "HEAD"],
                cwd=str(PROJECT_ROOT),
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=3,
            ).strip()
            git_commit = out or None
        except Exception:
            git_commit = None

    return {
        "captured_at_utc": _utc_now_iso(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "python_executable": sys.executable,
        "os_system": platform.system(),
        "os_release": platform.release(),
        "os_platform": platform.platform(),
        "machine": platform.machine(),
        "git_commit": git_commit,
        "yaml_parser": "PyYAML" if yaml is not None else "stdlib_subset_fallback",
        "dependency_versions": dep_versions,
        "mininet_module_available": importlib.util.find_spec("mininet") is not None,
        "ryu_manager_available": shutil.which("ryu-manager") is not None,
    }


def build_static_topology_metadata(topo_cfg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build deterministic topology metadata matching `mininet/topology.py`:
      - 'standard' ('small'): TopoGuardStandardTopo (3 switches s1-s3, 9 hosts h1-h9)
      - 'alt' ('medium'):     TopoGuardAltTopo (4 switches s1-s4, 9 hosts h1-h9)

    Explicitly marked as `static_topology_definition` (`live_mininet_verified: false`)
    so static definitions are never misrepresented as live Mininet measurements.
    """
    topo_id = str(topo_cfg["id"]).lower()
    mn_topo = str(topo_cfg["mininet_topo"]).lower()

    if mn_topo == "standard":
        switches = [
            {"id": "s1", "dpid": "0000000000000001", "dpid_int": 1, "ports": ["s1-eth1", "s1-eth2"]},
            {
                "id": "s2",
                "dpid": "0000000000000002",
                "dpid_int": 2,
                "ports": ["s2-eth1", "s2-eth2", "s2-eth3", "s2-eth4", "s2-eth5", "s2-eth6"],
            },
            {
                "id": "s3",
                "dpid": "0000000000000003",
                "dpid_int": 3,
                "ports": ["s3-eth1", "s3-eth2", "s3-eth3", "s3-eth4", "s3-eth5"],
            },
        ]
        host_layout = [
            ("h1", "10.0.0.1", "00:00:00:00:00:01", "s2", 2, "core_service"),
            ("h2", "10.0.0.2", "00:00:00:00:00:02", "s2", 3, "host"),
            ("h3", "10.0.0.3", "00:00:00:00:00:03", "s2", 4, "host"),
            ("h4", "10.0.0.4", "00:00:00:00:00:04", "s2", 5, "host"),
            ("h5", "10.0.0.5", "00:00:00:00:00:05", "s2", 6, "host"),
            ("h6", "10.0.0.6", "00:00:00:00:00:06", "s3", 2, "host"),
            ("h7", "10.0.0.7", "00:00:00:00:00:07", "s3", 3, "host"),
            ("h8", "10.0.0.8", "00:00:00:00:00:08", "s3", 4, "host"),
            ("h9", "10.0.0.9", "00:00:00:00:00:09", "s3", 5, "victim"),
        ]
        links = [
            {"source": "s1", "target": "s2", "source_intf": "s1-eth1", "target_intf": "s2-eth1"},
            {"source": "s1", "target": "s3", "source_intf": "s1-eth2", "target_intf": "s3-eth1"},
        ]
    else:
        switches = [
            {"id": "s1", "dpid": "0000000000000001", "dpid_int": 1, "ports": ["s1-eth1", "s1-eth2"]},
            {"id": "s2", "dpid": "0000000000000002", "dpid_int": 2, "ports": ["s2-eth1", "s2-eth2", "s2-eth3", "s2-eth4"]},
            {"id": "s3", "dpid": "0000000000000003", "dpid_int": 3, "ports": ["s3-eth1", "s3-eth2", "s3-eth3", "s3-eth4"]},
            {
                "id": "s4",
                "dpid": "0000000000000004",
                "dpid_int": 4,
                "ports": ["s4-eth1", "s4-eth2", "s4-eth3", "s4-eth4", "s4-eth5"],
            },
        ]
        host_layout = [
            ("h1", "10.0.0.1", "00:00:00:00:00:01", "s2", 2, "core_service"),
            ("h2", "10.0.0.2", "00:00:00:00:00:02", "s2", 3, "host"),
            ("h3", "10.0.0.3", "00:00:00:00:00:03", "s2", 4, "host"),
            ("h4", "10.0.0.4", "00:00:00:00:00:04", "s3", 3, "host"),
            ("h5", "10.0.0.5", "00:00:00:00:00:05", "s3", 4, "host"),
            ("h6", "10.0.0.6", "00:00:00:00:00:06", "s4", 2, "host"),
            ("h7", "10.0.0.7", "00:00:00:00:00:07", "s4", 3, "host"),
            ("h8", "10.0.0.8", "00:00:00:00:00:08", "s4", 4, "host"),
            ("h9", "10.0.0.9", "00:00:00:00:00:09", "s4", 5, "victim"),
        ]
        links = [
            {"source": "s1", "target": "s2", "source_intf": "s1-eth1", "target_intf": "s2-eth1"},
            {"source": "s1", "target": "s3", "source_intf": "s1-eth2", "target_intf": "s3-eth1"},
            {"source": "s3", "target": "s4", "source_intf": "s3-eth2", "target_intf": "s4-eth1"},
        ]

    hosts = []
    for hid, ip, mac, sw_id, sw_port, role in host_layout:
        hosts.append(
            {
                "id": hid,
                "ip": ip,
                "mac": mac,
                "switch_id": sw_id,
                "switch_port": sw_port,
                "role": role,
            }
        )
        links.append(
            {
                "source": hid,
                "target": sw_id,
                "source_intf": f"{hid}-eth0",
                "target_intf": f"{sw_id}-eth{sw_port}",
            }
        )

    return {
        "topology_id": topo_id,
        "topology": mn_topo,
        "metadata_source": "static_topology_definition",
        "live_mininet_verified": False,
        "generated_at_utc": _utc_now_iso(),
        "controller": {
            "ip": topo_cfg.get("controller_host", "127.0.0.1"),
            "port": int(topo_cfg.get("controller_openflow_port", 6653)),
            "rest_port": int(topo_cfg.get("controller_rest_port", 8080)),
        },
        "subnet": topo_cfg.get("subnet", "10.0.0.0/24"),
        "victim_host": topo_cfg.get("victim_host", "h9"),
        "victim_ip": topo_cfg.get("victim_ip", "10.0.0.9"),
        "switch_count": len(switches),
        "host_count": len(hosts),
        "switches": switches,
        "hosts": hosts,
        "links": links,
    }


# ---------------------------------------------------------------------------
# Genuine Benign Mininet + Ryu Telemetry Collection
# ---------------------------------------------------------------------------


def probe_ryu_controller(host: str, rest_port: int, timeout_sec: float = 2.0) -> Dict[str, Any]:
    """Query Ryu `ofctl_rest` `/stats/switches` endpoint to verify live controller reachability."""
    url = f"http://{host}:{rest_port}/stats/switches"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            switches = json.loads(body) if body.strip() else []
            return {
                "reachable": True,
                "rest_url": url,
                "http_status": resp.status,
                "connected_dpids": switches if isinstance(switches, list) else [],
            }
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {
            "reachable": False,
            "rest_url": url,
            "http_status": None,
            "connected_dpids": [],
            "error": str(exc),
        }


def check_live_sdn_prerequisites(topo_cfg: Dict[str, Any], manage_ryu: bool) -> Dict[str, Any]:
    """Check whether Mininet + Ryu live benign telemetry collection can genuinely execute."""
    is_linux = sys.platform.startswith("linux")
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    mininet_spec = importlib.util.find_spec("mininet") is not None
    ryu_bin = shutil.which("ryu-manager")
    controller_probe = probe_ryu_controller(
        str(topo_cfg.get("controller_host", "127.0.0.1")),
        int(topo_cfg.get("controller_rest_port", 8080)),
    )

    missing: List[str] = []
    if not is_linux:
        missing.append(f"Linux OS required for Mininet (detected: {platform.system()})")
    if is_linux and not is_root:
        missing.append("Root privileges (sudo) required to launch Mininet virtual switches")
    if not mininet_spec:
        missing.append("Mininet Python package ('mininet') is not installed")
    if manage_ryu:
        if ryu_bin is None:
            missing.append("'ryu-manager' executable not found in PATH")
    else:
        if not controller_probe["reachable"] and ryu_bin is None:
            missing.append(
                f"Ryu controller not reachable at {controller_probe['rest_url']} and 'ryu-manager' not installed"
            )
        elif not controller_probe["reachable"]:
            missing.append(
                f"Ryu controller not reachable at {controller_probe['rest_url']} "
                "(start `ryu-manager ryu.app.ofctl_rest ryu_app/monitor.py` or set manage_ryu: true)"
            )

    return {
        "ready": len(missing) == 0,
        "is_linux": is_linux,
        "is_root": is_root,
        "mininet_available": mininet_spec,
        "ryu_manager_path": ryu_bin,
        "controller_probe": controller_probe,
        "missing_prerequisites": missing,
    }


def _extract_time_bounded_ryu_rows(
    source_csv: Path,
    dest_csv: Path,
    start_epoch: float,
    end_epoch: float,
) -> int:
    """Copy genuine Ryu flow rows recorded within [start_epoch, end_epoch] without modifying timestamps."""
    if not source_csv.exists():
        return 0
    kept: List[Dict[str, str]] = []
    with open(source_csv, "r", encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        headers = list(reader.fieldnames or [])
        if not headers:
            return 0
        for row in reader:
            ts = safe_float(row.get("timestamp"), None)
            if ts is not None and (start_epoch - 1.0) <= ts <= (end_epoch + 5.0):
                kept.append(row)

    if not kept:
        return 0

    dest_csv.parent.mkdir(parents=True, exist_ok=True)
    with open(dest_csv, "w", encoding="utf-8", newline="") as out_f:
        writer = csv.DictWriter(out_f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(kept)
    return len(kept)


def run_live_benign_collection(
    cfg: Dict[str, Any],
    run_dir: Path,
    logger: logging.Logger,
) -> Tuple[Dict[str, Any], Optional[Path], Optional[Dict[str, Any]]]:
    """
    Collect genuine benign traffic telemetry via Mininet (`topology.py` + `traffic_normal.py`)
    and Ryu (`ryu_app/monitor.py`).

    If Mininet or Ryu is unavailable, skips cleanly and reports missing prerequisites —
    never fabricates measurements and never silently substitutes synthetic data.
    """
    topo_cfg = cfg["topology"]
    tc_cfg = cfg["traffic_collection"]
    manage_ryu = bool(tc_cfg.get("manage_ryu", False))

    prereqs = check_live_sdn_prerequisites(topo_cfg, manage_ryu=manage_ryu)
    collection_meta: Dict[str, Any] = {
        "attempted_at_utc": _utc_now_iso(),
        "status": "skipped",
        "traffic_profile": "genuine_benign_only",
        "traffic_generator": "mininet/traffic_normal.py (HTTP, ICMP, iperf3)",
        "topology_id": topo_cfg["id"],
        "mininet_topo": topo_cfg["mininet_topo"],
        "configured_duration_sec": int(tc_cfg["duration_sec"]),
        "poll_interval_sec": int(tc_cfg["poll_interval_sec"]),
        "traffic_hosts": list(tc_cfg["traffic_hosts"]),
        "target_ip": tc_cfg["target_ip"],
        "secondary_target_ip": tc_cfg["secondary_target_ip"],
        "controller": {
            "host": topo_cfg["controller_host"],
            "openflow_port": int(topo_cfg["controller_openflow_port"]),
            "rest_port": int(topo_cfg["controller_rest_port"]),
            "openflow_version": "OpenFlow13",
            "manage_ryu": manage_ryu,
            "initial_probe": prereqs["controller_probe"],
        },
        "prerequisites": {
            "is_linux": prereqs["is_linux"],
            "is_root": prereqs["is_root"],
            "mininet_available": prereqs["mininet_available"],
            "ryu_manager_available": prereqs["ryu_manager_path"] is not None,
            "missing": prereqs["missing_prerequisites"],
        },
        "data_provenance": "real_telemetry",
        "synthetic_substitution_used": False,
    }

    if not prereqs["ready"]:
        reason = "; ".join(prereqs["missing_prerequisites"])
        collection_meta["reason"] = reason
        logger.warning("Live benign Mininet/Ryu collection skipped: %s", reason)
        return collection_meta, None, None

    results_dir = run_dir / "results"
    logs_dir = run_dir / "logs"
    results_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    raw_ryu_csv = results_dir / "raw_ryu_flows.csv"
    live_bindings_path = results_dir / "live_observed_bindings.json"
    topo_out_path = run_dir / "topology.json"
    ryu_proc: Optional[subprocess.Popen] = None

    start_epoch = time.time()
    start_utc = _utc_now_iso()
    collection_meta["collection_start_utc"] = start_utc
    collection_meta["collection_start_epoch"] = round(start_epoch, 3)

    try:
        if manage_ryu:
            ryu_log_path = logs_dir / "ryu.log"
            ryu_env = os.environ.copy()
            ryu_env["TOPOGUARD_LABEL"] = "0"
            ryu_env["TOPOGUARD_FLOWS_CSV"] = str(raw_ryu_csv)
            ryu_env["TOPOGUARD_BINDINGS_JSON"] = str(live_bindings_path)
            ryu_env["TOPOGUARD_POLL_INTERVAL"] = str(int(tc_cfg["poll_interval_sec"]))

            ryu_cmd = [
                prereqs["ryu_manager_path"],
                "ryu.app.ofctl_rest",
                str(PROJECT_ROOT / "ryu_app" / "monitor.py"),
                "--ofp-tcp-listen-port",
                str(int(topo_cfg["controller_openflow_port"])),
                "--wsapi-port",
                str(int(topo_cfg["controller_rest_port"])),
            ]
            logger.info("Launching managed Ryu controller: %s", " ".join(ryu_cmd))
            with open(ryu_log_path, "w", encoding="utf-8") as ryu_log_f:
                ryu_proc = subprocess.Popen(
                    ryu_cmd,
                    cwd=str(PROJECT_ROOT),
                    env=ryu_env,
                    stdout=ryu_log_f,
                    stderr=subprocess.STDOUT,
                )
            # Wait briefly for Ryu REST API readiness
            ready_deadline = time.time() + 10.0
            while time.time() < ready_deadline:
                probe = probe_ryu_controller(
                    str(topo_cfg["controller_host"]),
                    int(topo_cfg["controller_rest_port"]),
                    timeout_sec=1.0,
                )
                if probe["reachable"]:
                    collection_meta["controller"]["runtime_probe"] = probe
                    break
                time.sleep(0.5)
        else:
            # Ensure existing Ryu monitor records benign label 0
            label_file = PROJECT_ROOT / "data" / "current_label.txt"
            label_file.parent.mkdir(parents=True, exist_ok=True)
            label_file.write_text("0\n", encoding="utf-8")

        mn_log_path = logs_dir / "mininet.log"
        mn_cmd = [
            sys.executable,
            str(PROJECT_ROOT / "mininet" / "topology.py"),
            "--topo",
            str(topo_cfg["mininet_topo"]),
            "--controller-ip",
            str(topo_cfg["controller_host"]),
            "--controller-port",
            str(int(topo_cfg["controller_openflow_port"])),
            "--meta-out",
            str(topo_out_path),
            "--headless-duration",
            str(int(tc_cfg["duration_sec"])),
            "--target-ip",
            str(tc_cfg["target_ip"]),
            "--secondary-target-ip",
            str(tc_cfg["secondary_target_ip"]),
            "--traffic-hosts",
            *[str(h) for h in tc_cfg["traffic_hosts"]],
        ]
        logger.info("Running headless Mininet benign traffic capture: %s", " ".join(mn_cmd))
        with open(mn_log_path, "w", encoding="utf-8") as mn_log_f:
            proc_res = subprocess.run(
                mn_cmd,
                cwd=str(PROJECT_ROOT),
                stdout=mn_log_f,
                stderr=subprocess.STDOUT,
                timeout=int(tc_cfg["duration_sec"]) + 90,
                check=False,
            )

        # Allow one final Ryu poll cycle to flush stats
        time.sleep(min(int(tc_cfg["poll_interval_sec"]) + 1, 5))
        end_epoch = time.time()
        collection_meta["collection_end_utc"] = _utc_now_iso()
        collection_meta["collection_end_epoch"] = round(end_epoch, 3)
        collection_meta["actual_duration_sec"] = round(end_epoch - start_epoch, 3)
        collection_meta["mininet_return_code"] = proc_res.returncode

        if proc_res.returncode != 0:
            collection_meta["status"] = "failed"
            collection_meta["reason"] = f"Mininet exited with non-zero code {proc_res.returncode} (see logs/mininet.log)."
            logger.error(collection_meta["reason"])
            return collection_meta, None, None

        # Mark live Mininet topology metadata provenance if topology.json was exported
        if topo_out_path.exists():
            try:
                live_topo = json.loads(topo_out_path.read_text(encoding="utf-8"))
                live_topo["topology_id"] = topo_cfg["id"]
                live_topo["metadata_source"] = "mininet_live_export"
                live_topo["live_mininet_verified"] = True
                topo_out_path.write_text(json.dumps(live_topo, indent=2), encoding="utf-8")
            except (OSError, json.JSONDecodeError):
                pass

        if not manage_ryu:
            global_ryu_csv = PROJECT_ROOT / "data" / "flows_raw.csv"
            extracted = _extract_time_bounded_ryu_rows(global_ryu_csv, raw_ryu_csv, start_epoch, end_epoch)
            collection_meta["extracted_rows_from_global_ryu_csv"] = extracted

        if not raw_ryu_csv.exists() or raw_ryu_csv.stat().st_size == 0:
            collection_meta["status"] = "incomplete"
            collection_meta["reason"] = "Mininet completed, but zero Ryu flow-stat rows were recorded."
            logger.warning(collection_meta["reason"])
            return collection_meta, None, None

        canonical_out = results_dir / "live_benign_canonical.csv"
        ingestion_summary = ingest_dataset(
            input_path=raw_ryu_csv,
            output_path=canonical_out,
            dataset_format="ryu_monitor",
            window_sec=float(cfg["feature_processing"]["window_sec"]),
        )
        collection_meta["status"] = "collected"
        collection_meta["raw_csv_path"] = str(raw_ryu_csv.relative_to(run_dir))
        collection_meta["canonical_csv_path"] = str(canonical_out.relative_to(run_dir))
        collection_meta["captured_flow_rows"] = ingestion_summary["ingested_rows"]
        collection_meta["distinct_windows"] = ingestion_summary["distinct_windows"]
        logger.info(
            "Collected %d genuine benign Ryu flow rows across %d windows.",
            ingestion_summary["ingested_rows"],
            ingestion_summary["distinct_windows"],
        )
        return collection_meta, canonical_out, ingestion_summary
    finally:
        if ryu_proc is not None and ryu_proc.poll() is None:
            ryu_proc.terminate()
            try:
                ryu_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                ryu_proc.kill()


# ---------------------------------------------------------------------------
# Chronological Split Summary (Pure Python — mirrors ml/preprocess.py)
# ---------------------------------------------------------------------------


def compute_chronological_split_summary(
    csv_path: Path,
    train_ratio: float = 0.60,
    val_ratio: float = 0.20,
) -> Dict[str, Any]:
    """
    Compute chronological train / val / test window split counts matching
    `ml/preprocess.py:time_based_window_split` without requiring pandas.
    """
    rows: List[Dict[str, Any]] = []
    window_min_ts: Dict[int, float] = {}

    with open(csv_path, "r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            ts = safe_float(row.get("timestamp"), None)
            wid_f = safe_float(row.get("window_id"), None)
            lbl_f = safe_float(row.get("label"), None)
            if ts is None or wid_f is None or lbl_f is None:
                continue
            wid = int(round(wid_f))
            lbl = 1 if lbl_f > 0 else 0
            rows.append({"timestamp": ts, "window_id": wid, "label": lbl})
            if wid not in window_min_ts or ts < window_min_ts[wid]:
                window_min_ts[wid] = ts

    ordered_windows = [w for w, _ in sorted(window_min_ts.items(), key=lambda kv: (kv[1], kv[0]))]
    n_windows = len(ordered_windows)
    if n_windows < 5:
        return {
            "splittable": False,
            "reason": f"Need at least 5 distinct windows for 60/20/20 chronological split; found {n_windows}.",
            "distinct_windows": n_windows,
            "total_rows": len(rows),
        }

    train_end = max(1, int(n_windows * train_ratio))
    val_end = max(train_end + 1, int(n_windows * (train_ratio + val_ratio)))
    val_end = min(val_end, n_windows - 1)

    train_w = set(ordered_windows[:train_end])
    val_w = set(ordered_windows[train_end:val_end])
    test_w = set(ordered_windows[val_end:])

    def _part_stats(win_set: set) -> Dict[str, Any]:
        part = [r for r in rows if r["window_id"] in win_set]
        return {
            "rows": len(part),
            "windows": len(win_set),
            "positive_flows": sum(1 for r in part if r["label"] == 1),
            "negative_flows": sum(1 for r in part if r["label"] == 0),
            "start_ts": min((r["timestamp"] for r in part), default=0.0),
            "end_ts": max((r["timestamp"] for r in part), default=0.0),
        }

    return {
        "splittable": True,
        "distinct_windows": n_windows,
        "total_rows": len(rows),
        "train": _part_stats(train_w),
        "val": _part_stats(val_w),
        "test_held_out_future": _part_stats(test_w),
    }


# ---------------------------------------------------------------------------
# Manifest CSV Generation & Validation
# ---------------------------------------------------------------------------


def write_manifest_csv(
    run_id: str,
    topology_id: str,
    run_dir: Path,
    canonical_sources: List[Tuple[str, Path]],
    manifest_csv_path: Path,
) -> Dict[str, Any]:
    """
    Build `<run_dir>/manifest.csv` tracking every record across all produced
    canonical CSV files without altering original timestamps, labels, or provenance.
    """
    total_records = 0
    provenance_counts: Counter = Counter()
    source_dataset_counts: Counter = Counter()
    original_label_counts: Counter = Counter()
    binary_label_counts: Counter = Counter()

    manifest_csv_path.parent.mkdir(parents=True, exist_ok=True)
    with open(manifest_csv_path, "w", encoding="utf-8", newline="") as out_f:
        writer = csv.DictWriter(out_f, fieldnames=MANIFEST_CSV_COLUMNS)
        writer.writeheader()

        for source_key, csv_path in canonical_sources:
            rel_file = csv_path.relative_to(run_dir).as_posix()
            with open(csv_path, "r", encoding="utf-8", newline="") as in_f:
                reader = csv.DictReader(in_f)
                for row_idx, row in enumerate(reader, start=1):
                    prov = (row.get("data_provenance") or "").strip()
                    orig_lbl = (row.get("original_label") or "").strip()
                    bin_lbl = (row.get("label") or "").strip()
                    src_ds = (row.get("source_dataset") or "").strip()

                    manifest_row = {
                        "record_id": f"{run_id}:{source_key}:{row_idx:06d}",
                        "run_id": run_id,
                        "original_timestamp": row.get("original_timestamp", ""),
                        "timestamp": row.get("timestamp", ""),
                        "window_id": row.get("window_id", ""),
                        "original_label": orig_lbl,
                        "label": bin_lbl,
                        "pattern_category": row.get("pattern_category", ""),
                        "source_dataset": src_ds,
                        "data_provenance": prov,
                        "is_synthetic": row.get("is_synthetic", ""),
                        "topology_id": topology_id,
                        "source_file": rel_file,
                    }
                    writer.writerow(manifest_row)

                    total_records += 1
                    provenance_counts[prov or "<empty>"] += 1
                    source_dataset_counts[src_ds or "<empty>"] += 1
                    original_label_counts[orig_lbl or "<empty>"] += 1
                    binary_label_counts[bin_lbl or "<empty>"] += 1

    return {
        "manifest_csv": manifest_csv_path.relative_to(run_dir).as_posix(),
        "total_records": total_records,
        "provenance_counts": dict(provenance_counts),
        "source_dataset_counts": dict(source_dataset_counts),
        "original_label_counts": dict(original_label_counts),
        "binary_label_counts": dict(binary_label_counts),
    }


def validate_manifest_csv(
    manifest_csv_path: Path,
    expected_run_id: str,
    expected_total_rows: int,
) -> Dict[str, Any]:
    """Audit manifest.csv schema, row count, provenance integrity, and label preservation."""
    errors: List[str] = []
    warnings: List[str] = []

    if not manifest_csv_path.exists():
        return {"status": "FAIL", "errors": ["manifest.csv does not exist."], "warnings": [], "rows_checked": 0}

    row_count = 0
    seen_ids = set()
    duplicate_ids = 0
    provenance_errors = 0
    missing_original_labels = 0
    run_id_mismatches = 0

    with open(manifest_csv_path, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        headers = list(reader.fieldnames or [])
        missing_cols = [c for c in MANIFEST_CSV_COLUMNS if c not in headers]
        if missing_cols:
            errors.append(f"manifest.csv missing required columns: {missing_cols}")

        for row in reader:
            row_count += 1
            rid = (row.get("record_id") or "").strip()
            if not rid or rid in seen_ids:
                duplicate_ids += 1
            seen_ids.add(rid)

            if (row.get("run_id") or "").strip() != expected_run_id:
                run_id_mismatches += 1
            if not (row.get("original_label") or "").strip():
                missing_original_labels += 1

            prov = (row.get("data_provenance") or "").strip()
            is_syn = (row.get("is_synthetic") or "").strip()
            if prov not in VALID_PROVENANCES:
                provenance_errors += 1
            elif (prov == "synthetic" and is_syn != "1") or (prov != "synthetic" and is_syn == "1"):
                provenance_errors += 1

    if row_count != expected_total_rows:
        errors.append(f"manifest.csv row count ({row_count}) != canonical datasets total ({expected_total_rows}).")
    if duplicate_ids > 0:
        errors.append(f"manifest.csv contains {duplicate_ids} missing or duplicate record_id(s).")
    if run_id_mismatches > 0:
        errors.append(f"manifest.csv contains {run_id_mismatches} row(s) with mismatched run_id.")
    if missing_original_labels > 0:
        errors.append(f"manifest.csv contains {missing_original_labels} row(s) missing original_label.")
    if provenance_errors > 0:
        errors.append(f"manifest.csv contains {provenance_errors} provenance/is_synthetic inconsistency error(s).")

    status = "FAIL" if errors else ("WARN" if warnings else "PASS")
    return {
        "status": status,
        "rows_checked": row_count,
        "errors": errors,
        "warnings": warnings,
    }


def run_experiment_validation(
    cfg: Dict[str, Any],
    run_id: str,
    run_dir: Path,
    canonical_sources: List[Tuple[str, Path]],
    manifest_csv_path: Optional[Path],
) -> Dict[str, Any]:
    """
    Validate experiment configuration, seed recording, every produced canonical CSV
    (reusing Stage A `ml.dataset_validator.validate_canonical_csv`), and `manifest.csv`.
    """
    checks: Dict[str, Any] = {
        "config_completeness": {"status": "PASS", "errors": []},
        "random_seed_recording": {"status": "PASS", "seed": cfg["experiment"]["seed"], "errors": []},
        "datasets": {},
        "manifest_csv": None,
    }

    # Config & seed audit
    try:
        validate_experiment_config(cfg)
    except ConfigValidationError as exc:
        checks["config_completeness"] = {"status": "FAIL", "errors": exc.errors}

    seed_val = cfg.get("experiment", {}).get("seed")
    if isinstance(seed_val, bool) or not isinstance(seed_val, int) or seed_val < 0:
        checks["random_seed_recording"] = {
            "status": "FAIL",
            "seed": seed_val,
            "errors": ["Random seed is missing or invalid."],
        }

    all_errors: List[str] = list(checks["config_completeness"]["errors"]) + list(
        checks["random_seed_recording"]["errors"]
    )
    all_warnings: List[str] = []
    total_validated_rows = 0

    for source_key, csv_path in canonical_sources:
        ds_report = validate_canonical_csv(csv_path)
        checks["datasets"][source_key] = ds_report
        total_validated_rows += ds_report["total_rows"]

        # Emit human-readable Markdown validation report inside results/
        md_path = csv_path.with_name(f"{csv_path.stem}_validation.md")
        md_path.write_text(render_markdown_report(ds_report), encoding="utf-8")

        for err in ds_report["errors"]:
            all_errors.append(f"[{source_key}] {err}")
        for warn in ds_report["warnings"]:
            all_warnings.append(f"[{source_key}] {warn}")

    if manifest_csv_path is not None and manifest_csv_path.exists():
        m_check = validate_manifest_csv(manifest_csv_path, run_id, total_validated_rows)
        checks["manifest_csv"] = m_check
        for err in m_check["errors"]:
            all_errors.append(f"[manifest.csv] {err}")
        for warn in m_check["warnings"]:
            all_warnings.append(f"[manifest.csv] {warn}")
    else:
        checks["manifest_csv"] = {
            "status": "SKIPPED",
            "reason": "No canonical dataset records were produced; manifest.csv was not generated.",
        }

    if all_errors:
        overall_status = "FAIL"
    elif not canonical_sources:
        overall_status = "SKIPPED"
        all_warnings.append("No dataset records were produced for validation.")
    elif all_warnings:
        overall_status = "WARN"
    else:
        overall_status = "PASS"

    return {
        "run_id": run_id,
        "validated_at_utc": _utc_now_iso(),
        "status": overall_status,
        "total_datasets_validated": len(canonical_sources),
        "total_rows_validated": total_validated_rows,
        "checks": checks,
        "errors": all_errors,
        "warnings": all_warnings,
    }


# ---------------------------------------------------------------------------
# Main Experiment Orchestrator
# ---------------------------------------------------------------------------


def _setup_run_logger(log_file: Path) -> Tuple[logging.Logger, logging.Handler]:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"topoguard.stage_b.{log_file.parent.parent.name}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = logging.FileHandler(log_file, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    logger.addHandler(handler)
    return logger, handler


def _resolve_path(path_str: str, base_dir: Path) -> Path:
    p = Path(path_str)
    if p.is_absolute():
        return p
    if p.exists():
        return p.resolve()
    return base_dir / p


def run_experiment(
    config: Dict[str, Any],
    *,
    project_root: Path = PROJECT_ROOT,
    output_dir_override: Optional[Path] = None,
    run_id_override: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Execute a complete, reproducible Stage B experiment run and write all
    generated artifacts into `<output_dir>/<run_id>/`.

    Returns the final `manifest.json` payload dictionary.
    """
    cfg = validate_experiment_config(config)

    exp_cfg = cfg["experiment"]
    topo_cfg = cfg["topology"]
    ds_cfg = cfg["dataset"]
    tc_cfg = cfg["traffic_collection"]
    fp_cfg = cfg["feature_processing"]
    repro_cfg = cfg["reproducibility"]

    seed = int(exp_cfg["seed"])
    random.seed(seed)

    base_out = output_dir_override if output_dir_override is not None else _resolve_path(exp_cfg["output_dir"], project_root)
    run_id = run_id_override or generate_run_id(exp_cfg["name"], seed)
    run_dir = base_out / run_id
    if run_dir.exists():
        # Guarantee uniqueness even on rapid consecutive invocations
        run_id = f"{run_id}_{uuid.uuid4().hex[:4]}"
        run_dir = base_out / run_id

    logs_dir = run_dir / "logs"
    results_dir = run_dir / "results"
    logs_dir.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)

    log_file = logs_dir / "experiment.log"
    logger, log_handler = _setup_run_logger(log_file)

    start_epoch = time.time()
    start_utc = _utc_now_iso()
    logger.info("Starting TopoGuard-SDN Stage B run_id=%s experiment=%s seed=%d", run_id, exp_cfg["name"], seed)

    processing_status: Dict[str, str] = {}
    skipped_steps: List[Dict[str, str]] = []
    errors: List[Dict[str, str]] = []
    unavailable_artifacts: Dict[str, str] = {}
    canonical_sources: List[Tuple[str, Path]] = []
    dataset_sources_meta: Dict[str, Any] = {}
    synthetic_bindings_path: Optional[Path] = None

    try:
        # 1. Save resolved config.yaml
        config_out = run_dir / "config.yaml"
        dump_yaml_config(cfg, config_out)
        processing_status["config"] = "completed"

        # 2. Capture environment.json
        env_meta = collect_environment_metadata()
        if repro_cfg.get("record_environment", True):
            env_out = run_dir / "environment.json"
            env_out.write_text(json.dumps(env_meta, indent=2), encoding="utf-8")
            processing_status["environment"] = "completed"
        else:
            processing_status["environment"] = "skipped"
            unavailable_artifacts["environment.json"] = "reproducibility.record_environment is false"

        # 3. Write static topology.json baseline (overwritten by live Mininet export if live capture succeeds)
        topo_meta = build_static_topology_metadata(topo_cfg)
        topo_out = run_dir / "topology.json"
        topo_out.write_text(json.dumps(topo_meta, indent=2), encoding="utf-8")
        processing_status["topology"] = "completed_static"
        logger.info(
            "Prepared topology metadata: id=%s mininet_topo=%s (%d switches, %d hosts)",
            topo_cfg["id"],
            topo_cfg["mininet_topo"],
            topo_meta["switch_count"],
            topo_meta["host_count"],
        )

        source_mode = str(ds_cfg["source"]).lower()
        should_run_live = source_mode == "live_benign" or (source_mode == "multi" and bool(tc_cfg.get("enabled"))) or bool(tc_cfg.get("enabled"))
        should_run_benchmark = source_mode == "benchmark" or (source_mode == "multi" and bool(ds_cfg["benchmark"].get("enabled")))
        should_run_synthetic = source_mode == "synthetic" or (source_mode == "multi" and bool(ds_cfg["synthetic"].get("enabled")))

        # 4. Optional genuine normal-traffic collection (Mininet + Ryu)
        if should_run_live:
            try:
                coll_meta, live_csv, live_summary = run_live_benign_collection(cfg, run_dir, logger)
                coll_out = run_dir / "collection_metadata.json"
                coll_out.write_text(json.dumps(coll_meta, indent=2), encoding="utf-8")
                processing_status["live_collection"] = coll_meta["status"]

                if coll_meta["status"] == "collected" and live_csv is not None and live_summary is not None:
                    processing_status["topology"] = "completed_live_mininet"
                    canonical_sources.append(("live_benign", live_csv))
                    split_info = compute_chronological_split_summary(
                        live_csv,
                        train_ratio=float(fp_cfg["train_ratio"]),
                        val_ratio=float(fp_cfg["val_ratio"]),
                    )
                    dataset_sources_meta["live_benign"] = {
                        "provenance_category": "measured",
                        "data_provenance": "real_telemetry",
                        "is_synthetic": False,
                        "canonical_csv": live_csv.relative_to(run_dir).as_posix(),
                        "ingestion_summary": live_summary,
                        "chronological_split_preview": split_info,
                    }
                elif coll_meta["status"] == "skipped":
                    skipped_steps.append(
                        {"step": "live_collection", "reason": coll_meta.get("reason", "Mininet/Ryu unavailable")}
                    )
                else:
                    errors.append(
                        {
                            "step": "live_collection",
                            "error_type": "LiveCollectionIncomplete",
                            "message": coll_meta.get("reason", "Live collection did not produce telemetry."),
                        }
                    )
            except Exception as exc:
                logger.exception("Unexpected error during live benign collection")
                processing_status["live_collection"] = "failed"
                errors.append({"step": "live_collection", "error_type": type(exc).__name__, "message": str(exc)})
        else:
            processing_status["live_collection"] = "not_requested"
            unavailable_artifacts["collection_metadata.json"] = (
                "Live Mininet/Ryu benign traffic collection was not enabled in this configuration."
            )

        # 5. Benchmark dataset ingestion (reusing Stage A ml/dataset_ingestion.py)
        if should_run_benchmark:
            bench_cfg = ds_cfg["benchmark"]
            raw_in_str = str(bench_cfg.get("input_path") or "").strip()
            if not raw_in_str:
                msg = "dataset.benchmark.input_path is empty; provide a local authorized benchmark CSV path."
                logger.error(msg)
                processing_status["benchmark_ingestion"] = "failed"
                errors.append({"step": "benchmark_ingestion", "error_type": "MissingBenchmarkInput", "message": msg})
            else:
                bench_in_path = _resolve_path(raw_in_str, project_root)
                bench_out_csv = results_dir / "benchmark_canonical.csv"
                try:
                    bench_summary = ingest_dataset(
                        input_path=bench_in_path,
                        output_path=bench_out_csv,
                        dataset_format=str(bench_cfg.get("format", "auto")),
                        window_sec=float(fp_cfg["window_sec"]),
                        max_rows=bench_cfg.get("max_rows"),
                        deduplicate=bool(bench_cfg.get("deduplicate", False)),
                    )
                    canonical_sources.append(("benchmark", bench_out_csv))
                    split_info = compute_chronological_split_summary(
                        bench_out_csv,
                        train_ratio=float(fp_cfg["train_ratio"]),
                        val_ratio=float(fp_cfg["val_ratio"]),
                    )
                    dataset_sources_meta["benchmark"] = {
                        "provenance_category": "benchmark_derived",
                        "data_provenance": bench_summary["data_provenance"],
                        "source_dataset": bench_summary["source_dataset"],
                        "is_synthetic": False,
                        "input_sha256": _sha256_file(bench_in_path),
                        "canonical_csv": bench_out_csv.relative_to(run_dir).as_posix(),
                        "ingestion_summary": bench_summary,
                        "chronological_split_preview": split_info,
                    }
                    processing_status["benchmark_ingestion"] = "completed"
                    logger.info(
                        "Ingested benchmark dataset (%s): %d rows (%d benign, %d attack).",
                        bench_summary["source_dataset"],
                        bench_summary["ingested_rows"],
                        bench_summary["benign_rows"],
                        bench_summary["attack_rows"],
                    )
                except Exception as exc:
                    logger.exception("Benchmark ingestion failed for %s", bench_in_path)
                    processing_status["benchmark_ingestion"] = "failed"
                    errors.append(
                        {"step": "benchmark_ingestion", "error_type": type(exc).__name__, "message": str(exc)}
                    )
        else:
            processing_status["benchmark_ingestion"] = "not_requested"

        # 6. Controlled synthetic flow-feature generation (reusing Stage A ml/synthetic_features.py)
        if should_run_synthetic:
            syn_cfg = ds_cfg["synthetic"]
            syn_out_csv = results_dir / "synthetic_features.csv"
            try:
                syn_manifest = generate_synthetic_feature_dataset(
                    output_path=syn_out_csv,
                    num_windows=int(syn_cfg.get("num_windows", 24)),
                    window_sec=float(syn_cfg.get("window_sec", fp_cfg["window_sec"])),
                    seed=seed,
                    patterns=tuple(syn_cfg.get("patterns", list(SYNTHETIC_PATTERNS))),
                    topology_meta_path=topo_out,
                )
                canonical_sources.append(("synthetic", syn_out_csv))
                synthetic_bindings_path = Path(syn_manifest["synthetic_bindings_path"])
                split_info = compute_chronological_split_summary(
                    syn_out_csv,
                    train_ratio=float(fp_cfg["train_ratio"]),
                    val_ratio=float(fp_cfg["val_ratio"]),
                )
                dataset_sources_meta["synthetic"] = {
                    "provenance_category": "synthetic",
                    "data_provenance": "synthetic",
                    "source_dataset": syn_manifest["source_dataset"],
                    "is_synthetic": True,
                    "disclaimer": syn_manifest["disclaimer"],
                    "seed": seed,
                    "canonical_csv": syn_out_csv.relative_to(run_dir).as_posix(),
                    "synthetic_bindings_json": synthetic_bindings_path.relative_to(run_dir).as_posix(),
                    "generation_summary": syn_manifest,
                    "chronological_split_preview": split_info,
                }
                processing_status["synthetic_generation"] = "completed"
                logger.info(
                    "Generated %d synthetic feature rows (seed=%d, windows=%d).",
                    syn_manifest["total_rows"],
                    seed,
                    syn_manifest["num_windows"],
                )
            except Exception as exc:
                logger.exception("Synthetic feature generation failed")
                processing_status["synthetic_generation"] = "failed"
                errors.append({"step": "synthetic_generation", "error_type": type(exc).__name__, "message": str(exc)})
        else:
            processing_status["synthetic_generation"] = "not_requested"

        # 7. Optional offline Trust Module consistency check (reuses ml/trust.py)
        trust_summary: Optional[Dict[str, Any]] = None
        if fp_cfg.get("run_trust_check", True):
            live_bindings_candidate = results_dir / "live_observed_bindings.json"
            bindings_source = (
                live_bindings_candidate
                if live_bindings_candidate.exists()
                else synthetic_bindings_path
            )
            if bindings_source is not None and bindings_source.exists():
                loaded_topo = json.loads(topo_out.read_text(encoding="utf-8"))
                observed_bindings = load_observed_bindings(bindings_source)
                _, host_reports = compute_trust_report(loaded_topo, observed_bindings)
                trust_summary = {
                    "bindings_source": bindings_source.relative_to(run_dir).as_posix(),
                    "is_synthetic_bindings": bindings_source == synthetic_bindings_path,
                    "hosts_evaluated": len(host_reports),
                    "spoofing_anomalies_flagged": sum(1 for r in host_reports if r["spoofing_detected"]),
                    "host_reports": host_reports,
                }
                (results_dir / "trust_report.json").write_text(json.dumps(trust_summary, indent=2), encoding="utf-8")
                processing_status["trust_check"] = "completed"
            else:
                processing_status["trust_check"] = "skipped"
                skipped_steps.append(
                    {
                        "step": "trust_check",
                        "reason": "No observed host binding snapshot available for this dataset source.",
                    }
                )
        else:
            processing_status["trust_check"] = "not_requested"

        # 8. Write dataset_metadata.json (only if at least one dataset source was configured/processed)
        if dataset_sources_meta:
            ds_meta_payload = {
                "run_id": run_id,
                "generated_at_utc": _utc_now_iso(),
                "dataset_source_mode": source_mode,
                "canonical_schema_columns": CANONICAL_FLOW_COLUMNS,
                "sources": dataset_sources_meta,
            }
            (run_dir / "dataset_metadata.json").write_text(json.dumps(ds_meta_payload, indent=2), encoding="utf-8")
            processing_status["dataset_metadata"] = "completed"
        else:
            processing_status["dataset_metadata"] = "skipped"
            unavailable_artifacts["dataset_metadata.json"] = (
                "No dataset records were collected, ingested, or generated during this run."
            )

        # 9. Write manifest.csv (only when canonical records exist)
        manifest_csv_path: Optional[Path] = None
        manifest_csv_summary: Optional[Dict[str, Any]] = None
        if canonical_sources:
            manifest_csv_path = run_dir / "manifest.csv"
            manifest_csv_summary = write_manifest_csv(
                run_id=run_id,
                topology_id=topo_cfg["id"],
                run_dir=run_dir,
                canonical_sources=canonical_sources,
                manifest_csv_path=manifest_csv_path,
            )
            processing_status["manifest_csv"] = "completed"
            logger.info("Wrote manifest.csv with %d tracked records.", manifest_csv_summary["total_records"])
        else:
            processing_status["manifest_csv"] = "skipped"
            unavailable_artifacts["manifest.csv"] = (
                "No canonical flow records were produced; manifest.csv was intentionally not created."
            )

        # 10. Experiment validation (reuses Stage A ml/dataset_validator.py)
        validation_report = run_experiment_validation(
            cfg=cfg,
            run_id=run_id,
            run_dir=run_dir,
            canonical_sources=canonical_sources,
            manifest_csv_path=manifest_csv_path,
        )
        (run_dir / "validation_report.json").write_text(json.dumps(validation_report, indent=2), encoding="utf-8")
        processing_status["validation"] = validation_report["status"].lower()
        logger.info("Validation completed with status=%s", validation_report["status"])

        if validation_report["status"] == "FAIL":
            for v_err in validation_report["errors"]:
                errors.append({"step": "validation", "error_type": "ValidationFailed", "message": v_err})

        # 11. Build provenance & label breakdown across strict 4-way distinction
        prov_counts = (manifest_csv_summary or {}).get("provenance_counts", {})
        provenance_breakdown = {
            "measured": prov_counts.get("real_telemetry", 0),
            "benchmark_derived": prov_counts.get("benchmark", 0),
            "synthetic": prov_counts.get("synthetic", 0),
            "simulated": 0,
        }

        # Determine honest overall run status
        if errors:
            overall_status = "failed" if not canonical_sources else "incomplete"
        elif not canonical_sources and skipped_steps:
            overall_status = "incomplete"
        elif validation_report["status"] == "WARN" or skipped_steps:
            overall_status = "completed_with_warnings"
        else:
            overall_status = "completed"

        end_epoch = time.time()
        end_utc = _utc_now_iso()

        # Enumerate actually generated artifacts inside run_dir
        generated_artifacts = sorted(
            p.relative_to(run_dir).as_posix()
            for p in run_dir.rglob("*")
            if p.is_file()
        )
        if "manifest.json" not in generated_artifacts:
            generated_artifacts = sorted(generated_artifacts + ["manifest.json"])

        manifest_payload: Dict[str, Any] = {
            "run_id": run_id,
            "experiment_name": exp_cfg["name"],
            "description": exp_cfg["description"],
            "stage": exp_cfg.get("stage", "stage_b"),
            "status": overall_status,
            "start_time_utc": start_utc,
            "end_time_utc": end_utc,
            "duration_sec": round(end_epoch - start_epoch, 3),
            "seed": seed,
            "python_version": env_meta["python_version"],
            "dependency_versions": env_meta["dependency_versions"],
            "topology": {
                "id": topo_cfg["id"],
                "mininet_topo": topo_cfg["mininet_topo"],
                "live_mininet_verified": processing_status.get("topology") == "completed_live_mininet",
            },
            "dataset_source": source_mode,
            "data_provenance": provenance_breakdown,
            "original_labels": (manifest_csv_summary or {}).get("original_label_counts", {}),
            "binary_labels": (manifest_csv_summary or {}).get("binary_label_counts", {}),
            "total_records": (manifest_csv_summary or {}).get("total_records", 0),
            "processing_status": processing_status,
            "validation_status": validation_report["status"],
            "generated_artifacts": generated_artifacts,
            "unavailable_artifacts": unavailable_artifacts,
            "skipped_steps": skipped_steps,
            "errors": errors,
            "run_directory": str(run_dir),
            "configuration": cfg,
        }

        (run_dir / "manifest.json").write_text(json.dumps(manifest_payload, indent=2), encoding="utf-8")
        logger.info("Finished run_id=%s status=%s validation=%s", run_id, overall_status, validation_report["status"])
        return manifest_payload
    finally:
        logger.removeHandler(log_handler)
        log_handler.close()


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="TopoGuard-SDN Stage B — Reproducible Experiment Runner & Labelling"
    )
    parser.add_argument(
        "--config",
        required=True,
        help="Path to YAML experiment config (e.g., experiments/configs/small.yaml).",
    )
    parser.add_argument("--seed", type=int, default=None, help="Override experiment.seed from YAML.")
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Override experiment.output_dir (defaults to data/runs).",
    )
    parser.add_argument(
        "--source",
        choices=sorted(VALID_DATASET_SOURCES),
        default=None,
        help="Override dataset.source ('synthetic', 'benchmark', 'live_benign', 'multi').",
    )
    parser.add_argument(
        "--benchmark-input",
        default=None,
        help="Override dataset.benchmark.input_path (enables benchmark ingestion).",
    )
    parser.add_argument(
        "--benchmark-format",
        choices=SUPPORTED_FORMATS,
        default=None,
        help="Override dataset.benchmark.format.",
    )
    parser.add_argument(
        "--enable-live-collection",
        action="store_true",
        help="Enable genuine benign Mininet + Ryu telemetry collection (skips gracefully if unavailable).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if validation status is FAIL or if errors occurred.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    cfg_path = _resolve_path(args.config, PROJECT_ROOT)
    try:
        cfg = load_yaml_config(cfg_path)
    except (FileNotFoundError, ConfigValidationError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.seed is not None:
        cfg["experiment"]["seed"] = args.seed
    if args.source is not None:
        cfg["dataset"]["source"] = args.source
        if args.source == "benchmark":
            cfg["dataset"]["benchmark"]["enabled"] = True
            cfg["dataset"]["synthetic"]["enabled"] = False
        elif args.source == "synthetic":
            cfg["dataset"]["synthetic"]["enabled"] = True
            cfg["dataset"]["benchmark"]["enabled"] = False
        elif args.source == "live_benign":
            cfg["traffic_collection"]["enabled"] = True
            cfg["dataset"]["synthetic"]["enabled"] = False
            cfg["dataset"]["benchmark"]["enabled"] = False
    if args.benchmark_input is not None:
        cfg["dataset"]["benchmark"]["input_path"] = args.benchmark_input
        cfg["dataset"]["benchmark"]["enabled"] = True
    if args.benchmark_format is not None:
        cfg["dataset"]["benchmark"]["format"] = args.benchmark_format
    if args.enable_live_collection:
        cfg["traffic_collection"]["enabled"] = True

    out_override = Path(args.output_dir) if args.output_dir else None
    try:
        manifest = run_experiment(cfg, output_dir_override=out_override)
    except ConfigValidationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(
        json.dumps(
            {
                "run_id": manifest["run_id"],
                "status": manifest["status"],
                "validation_status": manifest["validation_status"],
                "run_directory": manifest["run_directory"],
                "total_records": manifest["total_records"],
                "data_provenance": manifest["data_provenance"],
                "generated_artifacts": manifest["generated_artifacts"],
                "unavailable_artifacts": manifest["unavailable_artifacts"],
                "skipped_steps": manifest["skipped_steps"],
                "errors": manifest["errors"],
            },
            indent=2,
        )
    )

    strict = args.strict or bool(cfg.get("reproducibility", {}).get("strict_validation", False))
    if strict and (manifest["validation_status"] == "FAIL" or manifest["errors"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
