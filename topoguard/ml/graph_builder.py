#!/usr/bin/env python3
"""
TopoGuard-SDN — Dynamic Topology-Aware PyTorch Geometric Graph Builder (Stage 3)
--------------------------------------------------------------------------------
Converts each polling window of SDN flow statistics + topology metadata into a
`torch_geometric.data.Data` graph:
  - Nodes: hosts (10.0.0.x), switches (s1..sN), controller (c0)
  - Node features (8-dim):
      [is_host, is_switch, is_controller, log_tx_pps, log_rx_pps,
       log_tx_bps, fan_in_degree, trust_score]
  - Edges: physical topology links (bidirectional) + active observed flow edges
  - Edge features (8-dim, normalized):
      [packet_count, byte_count, duration_sec, packets_per_sec,
       bytes_per_sec, inter_arrival_ms, protocol, fan_in_count]
  - Targets:
      edge_y (per-edge binary label, -1 for pure structural edges, 0/1 for flow edges)
      y (graph-level binary label: 1 if window contains attack flows else 0)
"""

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import torch
from sklearn.preprocessing import StandardScaler
from torch_geometric.data import Data

from ml.preprocess import EDGE_FEATURE_COLS, transform_edge_features


NODE_FEATURE_DIM = 8
EDGE_FEATURE_DIM = len(EDGE_FEATURE_COLS)


def load_topology_meta(meta_path: Path) -> dict:
    """Load Mininet-exported topology metadata, falling back to default 3-switch layout."""
    if meta_path.exists():
        with open(meta_path, "r", encoding="utf-8") as f:
            return json.load(f)

    # Default 3-switch, 9-host fallback matching mininet/topology.py
    hosts = [
        {
            "id": f"h{i}",
            "ip": f"10.0.0.{i}",
            "mac": f"00:00:00:00:00:{i:02x}",
            "switch_id": "s2" if i <= 5 else "s3",
            "switch_port": (i + 1) if i <= 5 else (i - 4),
            "role": "victim" if i == 9 else "host",
        }
        for i in range(1, 10)
    ]
    switches = [
        {"id": "s1", "dpid": "0000000000000001", "dpid_int": 1},
        {"id": "s2", "dpid": "0000000000000002", "dpid_int": 2},
        {"id": "s3", "dpid": "0000000000000003", "dpid_int": 3},
    ]
    links = [
        {"source": "s1", "target": "s2"},
        {"source": "s1", "target": "s3"},
    ] + [{"source": h["id"], "target": h["switch_id"]} for h in hosts]

    return {
        "topology": "standard",
        "controller": {"ip": "127.0.0.1", "port": 6653},
        "victim_host": "h9",
        "victim_ip": "10.0.0.9",
        "switches": switches,
        "hosts": hosts,
        "links": links,
    }


def build_window_graph(
    window_df: pd.DataFrame,
    topology_meta: dict,
    scaler: Optional[StandardScaler] = None,
    trust_scores: Optional[Dict[str, float]] = None,
) -> Data:
    """
    Build a single PyG Data object representing one time window of SDN state.
    `trust_scores` maps IP or node_id -> normalized trust in [0.0, 1.0].
    """
    trust_map = trust_scores or {}

    node_ids: List[str] = ["c0"]
    node_types: Dict[str, str] = {"c0": "controller"}
    ip_to_node: Dict[str, str] = {}

    for sw in topology_meta.get("switches", []):
        sid = sw["id"]
        if sid not in node_types:
            node_ids.append(sid)
            node_types[sid] = "switch"

    for h in topology_meta.get("hosts", []):
        hid = h["id"]
        if hid not in node_types:
            node_ids.append(hid)
            node_types[hid] = "host"
        ip_to_node[h["ip"]] = hid

    # Include any unseen dynamic IPs observed in flows (e.g., spoofed source IPs)
    for col in ("src_ip", "dst_ip"):
        for ip in window_df[col].unique():
            if ip not in ip_to_node:
                dyn_id = f"ext_{ip}"
                ip_to_node[ip] = dyn_id
                node_ids.append(dyn_id)
                node_types[dyn_id] = "host"

    node_to_idx = {nid: i for i, nid in enumerate(node_ids)}
    num_nodes = len(node_ids)

    # Aggregate per-node telemetry features
    tx_pps = np.zeros(num_nodes, dtype=np.float32)
    rx_pps = np.zeros(num_nodes, dtype=np.float32)
    tx_bps = np.zeros(num_nodes, dtype=np.float32)
    fan_in = np.zeros(num_nodes, dtype=np.float32)

    dst_sources: Dict[int, set] = {}
    for row in window_df.itertuples(index=False):
        u = node_to_idx[ip_to_node[row.src_ip]]
        v = node_to_idx[ip_to_node[row.dst_ip]]
        tx_pps[u] += float(row.packets_per_sec)
        rx_pps[v] += float(row.packets_per_sec)
        tx_bps[u] += float(row.bytes_per_sec)
        dst_sources.setdefault(v, set()).add(u)

        sw_name = f"s{int(row.dpid)}"
        if sw_name in node_to_idx:
            s_idx = node_to_idx[sw_name]
            tx_pps[s_idx] += float(row.packets_per_sec)
            tx_bps[s_idx] += float(row.bytes_per_sec)

    for v, srcs in dst_sources.items():
        fan_in[v] = float(len(srcs))

    node_features = np.zeros((num_nodes, NODE_FEATURE_DIM), dtype=np.float32)
    node_trust = np.ones(num_nodes, dtype=np.float32)
    node_to_ip = {v: k for k, v in ip_to_node.items()}

    for nid, idx in node_to_idx.items():
        ntype = node_types[nid]
        ip_str = node_to_ip.get(nid, "")
        # Unknown/spoofed dynamic nodes start with lower trust
        default_trust = 0.25 if nid.startswith("ext_") else 1.0
        t_val = float(trust_map.get(ip_str, trust_map.get(nid, default_trust)))
        t_val = max(0.05, min(1.0, t_val))
        node_trust[idx] = t_val

        node_features[idx] = [
            1.0 if ntype == "host" else 0.0,
            1.0 if ntype == "switch" else 0.0,
            1.0 if ntype == "controller" else 0.0,
            float(np.log1p(max(0.0, tx_pps[idx]))),
            float(np.log1p(max(0.0, rx_pps[idx]))),
            float(np.log1p(max(0.0, tx_bps[idx]))),
            float(np.log1p(fan_in[idx])),
            t_val,
        ]

    # Build edge index and edge features
    src_list: List[int] = []
    dst_list: List[int] = []
    edge_attr_list: List[np.ndarray] = []
    edge_labels: List[int] = []
    edge_trust_weights: List[float] = []
    flow_edge_mask: List[bool] = []
    flow_meta: List[dict] = []

    zero_edge = np.zeros(EDGE_FEATURE_DIM, dtype=np.float32)

    # 1. Control-plane links: c0 <-> switches
    for sw in topology_meta.get("switches", []):
        sid = sw["id"]
        if sid in node_to_idx:
            for a, b in ((0, node_to_idx[sid]), (node_to_idx[sid], 0)):
                src_list.append(a)
                dst_list.append(b)
                edge_attr_list.append(zero_edge)
                edge_labels.append(-1)
                edge_trust_weights.append(1.0)
                flow_edge_mask.append(False)

    # 2. Physical topology links (bidirectional)
    for link in topology_meta.get("links", []):
        a_id, b_id = link["source"], link["target"]
        if a_id in node_to_idx and b_id in node_to_idx:
            a, b = node_to_idx[a_id], node_to_idx[b_id]
            w = float(min(node_trust[a], node_trust[b]))
            for u, v in ((a, b), (b, a)):
                src_list.append(u)
                dst_list.append(v)
                edge_attr_list.append(zero_edge)
                edge_labels.append(-1)
                edge_trust_weights.append(w)
                flow_edge_mask.append(False)

    # 3. Observed active flow edges (directed src_host -> dst_host)
    if scaler is not None:
        scaled_feats = transform_edge_features(window_df, scaler)
    else:
        scaled_feats = np.log1p(
            np.clip(window_df[EDGE_FEATURE_COLS].to_numpy(dtype=np.float32), 0.0, None)
        )

    for i, row in enumerate(window_df.itertuples(index=False)):
        u = node_to_idx[ip_to_node[row.src_ip]]
        v = node_to_idx[ip_to_node[row.dst_ip]]
        src_list.append(u)
        dst_list.append(v)
        edge_attr_list.append(scaled_feats[i])
        edge_labels.append(int(getattr(row, "label", 0)))
        edge_trust_weights.append(float(min(node_trust[u], node_trust[v])))
        flow_edge_mask.append(True)
        flow_meta.append(
            {
                "src_ip": row.src_ip,
                "dst_ip": row.dst_ip,
                "src_node": ip_to_node[row.src_ip],
                "dst_node": ip_to_node[row.dst_ip],
                "dpid": int(row.dpid),
                "packets_per_sec": float(row.packets_per_sec),
                "bytes_per_sec": float(row.bytes_per_sec),
                "duration_sec": float(row.duration_sec),
                "inter_arrival_ms": float(row.inter_arrival_ms),
                "protocol": int(row.protocol),
                "fan_in_count": float(getattr(row, "fan_in_count", 1.0)),
            }
        )

    edge_index = torch.tensor([src_list, dst_list], dtype=torch.long)
    edge_attr = torch.tensor(np.vstack(edge_attr_list), dtype=torch.float32)
    edge_y = torch.tensor(edge_labels, dtype=torch.long)
    edge_trust = torch.tensor(edge_trust_weights, dtype=torch.float32)
    flow_mask = torch.tensor(flow_edge_mask, dtype=torch.bool)
    graph_label = int((edge_y[flow_mask] == 1).any().item()) if flow_mask.any() else 0

    data = Data(
        x=torch.tensor(node_features, dtype=torch.float32),
        edge_index=edge_index,
        edge_attr=edge_attr,
        edge_y=edge_y,
        edge_trust=edge_trust,
        flow_mask=flow_mask,
        y=torch.tensor([graph_label], dtype=torch.long),
    )
    data.node_ids = node_ids
    data.node_to_ip = node_to_ip
    data.flow_meta = flow_meta
    data.window_id = int(window_df["window_id"].iloc[0]) if len(window_df) else 0
    return data


def build_dataset_from_dataframe(
    df: pd.DataFrame,
    topology_meta: dict,
    scaler: StandardScaler,
    trust_scores: Optional[Dict[str, float]] = None,
) -> List[Data]:
    """Convert all time windows in a cleaned DataFrame into a chronological list of PyG Data graphs."""
    graphs: List[Data] = []
    for _, win_df in df.groupby("window_id", sort=True):
        if win_df.empty:
            continue
        graphs.append(build_window_graph(win_df, topology_meta, scaler=scaler, trust_scores=trust_scores))
    return graphs
