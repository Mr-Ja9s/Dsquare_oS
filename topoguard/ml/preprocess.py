#!/usr/bin/env python3
"""
TopoGuard-SDN — Data Cleaning, Feature Engineering & Time-Based Split (Stage 3)
-------------------------------------------------------------------------------
Strictly enforces chronological (time-based) train / validation / test splitting
with ZERO random shuffling across time windows to prevent temporal data leakage.
Scaler parameters are fitted ONLY on the training split.
"""

from pathlib import Path
from typing import Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler


EDGE_FEATURE_COLS: List[str] = [
    "packet_count",
    "byte_count",
    "duration_sec",
    "packets_per_sec",
    "bytes_per_sec",
    "inter_arrival_ms",
    "protocol",
    "fan_in_count",
]

REQUIRED_RAW_COLS = [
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


def load_and_clean_flows(csv_path: Path) -> pd.DataFrame:
    """Load raw Ryu CSV telemetry, sanitize missing/invalid rows, and derive fan-in features."""
    if not csv_path.exists():
        raise FileNotFoundError(
            f"Flow CSV not found at {csv_path}. Run Stage 2 Ryu monitor with Mininet first."
        )

    df = pd.read_csv(csv_path)
    if df.empty:
        raise ValueError(f"Flow CSV at {csv_path} is empty. Collect traffic windows before training.")

    missing = [c for c in REQUIRED_RAW_COLS if c not in df.columns]
    if missing:
        raise ValueError(f"Flow CSV is missing required columns: {missing}")

    # Drop non-IPv4 placeholder rows and coerce numeric telemetry
    df = df.copy()
    df["src_ip"] = df["src_ip"].fillna("0.0.0.0").astype(str)
    df["dst_ip"] = df["dst_ip"].fillna("0.0.0.0").astype(str)
    df = df[(df["src_ip"] != "0.0.0.0") & (df["dst_ip"] != "0.0.0.0")].copy()
    if df.empty:
        raise ValueError("No valid IPv4 flows found after filtering 0.0.0.0 entries.")

    numeric_cols = [
        "timestamp",
        "window_id",
        "dpid",
        "in_port",
        "protocol",
        "packet_count",
        "byte_count",
        "duration_sec",
        "packets_per_sec",
        "bytes_per_sec",
        "inter_arrival_ms",
        "label",
    ]
    for col in numeric_cols:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)

    # Clip negative sensor artifacts
    for col in ["packet_count", "byte_count", "duration_sec", "packets_per_sec", "bytes_per_sec", "inter_arrival_ms"]:
        df[col] = df[col].clip(lower=0.0)

    df["window_id"] = df["window_id"].astype(int)
    df["dpid"] = df["dpid"].astype(int)
    df["label"] = (df["label"] > 0).astype(int)

    # Compute per-window destination fan-in (unique source IPs hitting dst_ip in same window)
    if "fan_in_count" in df.columns:
        df = df.drop(columns=["fan_in_count"])
    fan_in = (
        df.groupby(["window_id", "dst_ip"])["src_ip"]
        .nunique()
        .reset_index(name="fan_in_count")
    )
    df = df.merge(fan_in, on=["window_id", "dst_ip"], how="left")
    df["fan_in_count"] = df["fan_in_count"].fillna(1.0).astype(float)

    # Sort strictly chronologically by timestamp then window_id
    df = df.sort_values(["timestamp", "window_id"]).reset_index(drop=True)
    return df


def time_based_window_split(
    df: pd.DataFrame,
    train_ratio: float = 0.60,
    val_ratio: float = 0.20,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Chronologically split distinct time windows into train / val / test.
    Guarantees test windows occur strictly AFTER train and val windows.
    """
    ordered_windows = (
        df.groupby("window_id")["timestamp"]
        .min()
        .sort_values()
        .index.tolist()
    )
    n_windows = len(ordered_windows)
    if n_windows < 5:
        raise ValueError(
            f"Need at least 5 distinct polling windows for time-based split; found {n_windows}."
        )

    train_end = max(1, int(n_windows * train_ratio))
    val_end = max(train_end + 1, int(n_windows * (train_ratio + val_ratio)))
    val_end = min(val_end, n_windows - 1)

    train_w = set(ordered_windows[:train_end])
    val_w = set(ordered_windows[train_end:val_end])
    test_w = set(ordered_windows[val_end:])

    train_df = df[df["window_id"].isin(train_w)].reset_index(drop=True)
    val_df = df[df["window_id"].isin(val_w)].reset_index(drop=True)
    test_df = df[df["window_id"].isin(test_w)].reset_index(drop=True)

    return train_df, val_df, test_df


def fit_and_save_scaler(train_df: pd.DataFrame, scaler_path: Path) -> StandardScaler:
    """Fit StandardScaler on log1p-stabilized training edge features only."""
    scaler = StandardScaler()
    raw = np.log1p(np.clip(train_df[EDGE_FEATURE_COLS].to_numpy(dtype=np.float32), 0.0, None))
    scaler.fit(raw)
    scaler_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(scaler, scaler_path)
    return scaler


def transform_edge_features(df: pd.DataFrame, scaler: StandardScaler) -> np.ndarray:
    """Apply the training-fitted scaler to edge features."""
    raw = np.log1p(np.clip(df[EDGE_FEATURE_COLS].to_numpy(dtype=np.float32), 0.0, None))
    return scaler.transform(raw).astype(np.float32)


def summarize_splits(
    train_df: pd.DataFrame, val_df: pd.DataFrame, test_df: pd.DataFrame
) -> Dict[str, dict]:
    def _stats(part: pd.DataFrame) -> dict:
        return {
            "rows": int(len(part)),
            "windows": int(part["window_id"].nunique()),
            "positive_flows": int(part["label"].sum()),
            "negative_flows": int((part["label"] == 0).sum()),
            "start_ts": float(part["timestamp"].min()) if len(part) else 0.0,
            "end_ts": float(part["timestamp"].max()) if len(part) else 0.0,
        }

    return {
        "train": _stats(train_df),
        "val": _stats(val_df),
        "test_held_out_future": _stats(test_df),
    }


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    raw_csv = root / "data" / "flows_raw.csv"
    clean_df = load_and_clean_flows(raw_csv)
    tr, va, te = time_based_window_split(clean_df)
    scaler = fit_and_save_scaler(tr, root / "data" / "artifacts" / "scaler.joblib")
    print("Time-based split summary:", summarize_splits(tr, va, te))
    print("Scaler fitted on", len(EDGE_FEATURE_COLS), "edge features.")
