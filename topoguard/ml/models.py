#!/usr/bin/env python3
"""
TopoGuard-SDN — Baseline & Topology-Aware GNN Models (Stage 3)
--------------------------------------------------------------
Implements three comparable classifiers:
  (a) RandomForestBaseline: Tabular flow-only Random Forest classifier.
  (b) GCNEdgeClassifier:    Plain 2-layer GCN node encoder + edge MLP decoder.
  (c) TopoGuardGAT:         Proposed Robust Topology-Aware GATv2 edge classifier
                            using edge attributes + trust-weighted message passing,
                            returning attention weights for fast explanation and
                            source localization.
"""

from __future__ import annotations

from typing import Optional, Tuple, Union

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.ensemble import RandomForestClassifier
from torch_geometric.nn import GATv2Conv, GCNConv


class RandomForestBaseline:
    """(a) Tabular flow-only baseline classifier."""

    def __init__(self, n_estimators: int = 150, random_state: int = 42):
        self.clf = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=14,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1,
        )

    def fit(self, X: np.ndarray, y: np.ndarray) -> "RandomForestBaseline":
        self.clf.fit(X, y)
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        probs = self.clf.predict_proba(X)
        if probs.shape[1] == 1:
            # Handle single-class training edge case safely
            cls = int(self.clf.classes_[0])
            return np.ones(len(X)) if cls == 1 else np.zeros(len(X))
        return probs[:, 1]

    @property
    def feature_importances_(self) -> np.ndarray:
        return self.clf.feature_importances_


class GCNEdgeClassifier(nn.Module):
    """(b) Plain 2-layer GCN baseline operating on SDN topology graphs."""

    def __init__(
        self,
        node_in_dim: int,
        edge_in_dim: int,
        hidden_dim: int = 64,
        dropout: float = 0.2,
    ):
        super().__init__()
        self.conv1 = GCNConv(node_in_dim, hidden_dim)
        self.conv2 = GCNConv(hidden_dim, hidden_dim)
        self.dropout = dropout
        self.edge_mlp = nn.Sequential(
            nn.Linear(hidden_dim * 2 + edge_in_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, 1),
        )

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        edge_attr: torch.Tensor,
        edge_trust: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        h = F.relu(self.conv1(x, edge_index))
        h = F.dropout(h, p=self.dropout, training=self.training)
        h = F.relu(self.conv2(h, edge_index))

        src, dst = edge_index[0], edge_index[1]
        edge_repr = torch.cat([h[src], h[dst], edge_attr], dim=-1)
        return self.edge_mlp(edge_repr).squeeze(-1)


class TopoGuardGAT(nn.Module):
    """
    (c) Proposed Robust Topology-Aware GATv2 Edge Classifier.
    Incorporates edge features inside graph attention and modulates edge messages
    with IP-MAC-port trust weights so spoofed/untrusted links are down-weighted
    during neighborhood aggregation while preserving edge anomaly signals.
    """

    def __init__(
        self,
        node_in_dim: int,
        edge_in_dim: int,
        hidden_dim: int = 64,
        heads: int = 4,
        dropout: float = 0.2,
        trust_alpha: float = 0.35,
    ):
        super().__init__()
        if heads <= 0 or hidden_dim % heads != 0:
            raise ValueError(
                f"hidden_dim ({hidden_dim}) must be a positive multiple of heads ({heads})."
            )
        self.trust_alpha = trust_alpha
        self.dropout = dropout

        self.gat1 = GATv2Conv(
            in_channels=node_in_dim,
            out_channels=hidden_dim // heads,
            heads=heads,
            edge_dim=edge_in_dim,
            dropout=dropout,
            add_self_loops=True,
        )
        self.norm1 = nn.LayerNorm(hidden_dim)

        self.gat2 = GATv2Conv(
            in_channels=hidden_dim,
            out_channels=hidden_dim,
            heads=1,
            concat=False,
            edge_dim=edge_in_dim,
            dropout=dropout,
            add_self_loops=True,
        )
        self.norm2 = nn.LayerNorm(hidden_dim)

        self.edge_mlp = nn.Sequential(
            nn.Linear(hidden_dim * 2 + edge_in_dim + 1, hidden_dim),
            nn.ELU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ELU(),
            nn.Linear(hidden_dim // 2, 1),
        )

    def forward(
        self,
        x: torch.Tensor,
        edge_index: torch.Tensor,
        edge_attr: torch.Tensor,
        edge_trust: Optional[torch.Tensor] = None,
        return_attention: bool = False,
    ) -> Union[Tuple[torch.Tensor, Optional[torch.Tensor]], torch.Tensor]:
        if edge_trust is None:
            edge_trust = torch.ones(edge_attr.size(0), device=x.device, dtype=x.dtype)

        # Modulate message-passing edge attributes by trust score to resist poisoned neighbors
        trust_scale = (1.0 - self.trust_alpha) + self.trust_alpha * edge_trust.unsqueeze(-1)
        weighted_edge_attr = edge_attr * trust_scale

        h = self.gat1(x, edge_index, edge_attr=weighted_edge_attr)
        h = self.norm1(F.elu(h))
        h = F.dropout(h, p=self.dropout, training=self.training)

        if return_attention:
            h, (_, attn_weights) = self.gat2(
                h,
                edge_index,
                edge_attr=weighted_edge_attr,
                return_attention_weights=True,
            )
        else:
            h = self.gat2(h, edge_index, edge_attr=weighted_edge_attr)
            attn_weights = None

        h = self.norm2(F.elu(h))

        src, dst = edge_index[0], edge_index[1]
        # Pass un-attenuated edge_attr + explicit trust score into edge classifier head
        edge_repr = torch.cat(
            [h[src], h[dst], edge_attr, edge_trust.unsqueeze(-1)],
            dim=-1,
        )
        logits = self.edge_mlp(edge_repr).squeeze(-1)

        if return_attention:
            return logits, attn_weights
        return logits
