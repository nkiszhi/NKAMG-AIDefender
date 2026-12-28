# -*- coding: utf-8 -*-
"""Frozen model implementations for the 2026-12 optimized v10 candidates.

These classes are intentionally self-contained and constructor-stable so the
model input contract can pin each implementation by source hash.
"""
from __future__ import annotations

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F


class NormalizedMLP(nn.Module):
    """BN/GELU MLP with optional internal log1p + standardizer buffers."""

    def __init__(self, input_dim, hidden=(512, 256, 128), dropout=0.25,
                 residual=False, log1p=False, clip=10.0, out_dim=2,
                 sigmoid_output=False):
        super().__init__()
        self.log1p = bool(log1p)
        self.clip = float(clip)
        self.register_buffer("mean", torch.zeros(input_dim, dtype=torch.float32))
        self.register_buffer("scale", torch.ones(input_dim, dtype=torch.float32))
        layers = []
        last = input_dim
        for h in hidden:
            layers += [nn.Linear(last, h), nn.BatchNorm1d(h), nn.GELU(), nn.Dropout(dropout)]
            last = h
        self.body = nn.Sequential(*layers)
        self.head = nn.Linear(last, out_dim)
        self.residual = bool(residual)
        if self.residual:
            self.blocks = nn.ModuleList()
            for _ in range(2):
                self.blocks.append(nn.Sequential(
                    nn.LayerNorm(last), nn.GELU(), nn.Dropout(dropout),
                    nn.Linear(last, last), nn.LayerNorm(last), nn.GELU(),
                    nn.Dropout(dropout), nn.Linear(last, last),
                ))
        self.sigmoid_output = bool(sigmoid_output)

    def normalize(self, x):
        z = x.float()
        if self.log1p:
            z = torch.log1p(torch.clamp(z, min=0.0))
        z = torch.clamp((z - self.mean) / self.scale, -self.clip, self.clip)
        return z

    def forward(self, x):
        z = self.body(self.normalize(x))
        if self.residual:
            for block in self.blocks:
                z = z + block(z)
        out = self.head(z)
        return torch.sigmoid(out) if self.sigmoid_output else out


class FunctionSetNet(nn.Module):
    """Asm2Vec-style function-set encoder: per-function MLP + attention pooling."""

    def __init__(self, input_dim=6144, func_embed_dim=128, token_hidden=128,
                 dropout=0.2, out_dim=2):
        super().__init__()
        self.func_embed_dim = func_embed_dim
        self.register_buffer("mean", torch.zeros(input_dim, dtype=torch.float32))
        self.register_buffer("scale", torch.ones(input_dim, dtype=torch.float32))
        self.token_norm = nn.LayerNorm(func_embed_dim)
        self.token_mlp = nn.Sequential(
            nn.Linear(func_embed_dim, token_hidden), nn.GELU(), nn.Dropout(dropout),
            nn.Linear(token_hidden, token_hidden), nn.GELU(),
        )
        self.attn = nn.Linear(token_hidden, 1)
        self.head = nn.Sequential(
            nn.Linear(token_hidden * 3, 256), nn.BatchNorm1d(256), nn.GELU(),
            nn.Dropout(dropout), nn.Linear(256, 64), nn.GELU(), nn.Linear(64, out_dim),
        )

    def forward(self, x):
        z = torch.clamp((x.float() - self.mean) / self.scale, -10.0, 10.0)
        z = z.reshape(z.size(0), -1, self.func_embed_dim)
        z = self.token_norm(z)
        z = self.token_mlp(z)
        a = torch.softmax(self.attn(z), dim=1)
        pooled_a = (a * z).sum(dim=1)
        pooled_m = z.mean(dim=1)
        pooled_x = z.max(dim=1).values
        return self.head(torch.cat([pooled_a, pooled_m, pooled_x], dim=1))


class DL4MDv2Inference(nn.Module):
    """Denoising encoder + classifier saved from the DL4MD v2 candidate."""

    def __init__(self, input_dim=264, noise=0.15, out_dim=2):
        super().__init__()
        self.input_drop = nn.Dropout(noise)
        self.enc = nn.Sequential(
            nn.Linear(input_dim, 400), nn.BatchNorm1d(400), nn.GELU(), nn.Dropout(0.2),
            nn.Linear(400, 300), nn.BatchNorm1d(300), nn.GELU(), nn.Dropout(0.2),
            nn.Linear(300, 200), nn.BatchNorm1d(200), nn.GELU(), nn.Dropout(0.15),
            nn.Linear(200, 100), nn.GELU(),
        )
        self.head = nn.Sequential(
            nn.Linear(100, 64), nn.GELU(), nn.Dropout(0.25), nn.Linear(64, out_dim)
        )

    def forward(self, x):
        return self.head(self.enc(self.input_drop(x.float())))


class CompactByteCNN(nn.Module):
    """Image-view CNN; accepts the original flat input and downsamples internally."""

    def __init__(self, input_dim=65536, in_channels=1, img_size=256,
                 downsample=128, num_classes=2):
        super().__init__()
        self.input_dim = input_dim
        self.in_channels = in_channels
        self.img_size = img_size
        self.downsample = downsample
        self.features = nn.Sequential(
            nn.Conv2d(in_channels, 32, 3, padding=1), nn.BatchNorm2d(32), nn.GELU(),
            nn.Conv2d(32, 64, 3, stride=2, padding=1), nn.BatchNorm2d(64), nn.GELU(),
            nn.Conv2d(64, 128, 3, padding=1), nn.BatchNorm2d(128), nn.GELU(),
            nn.Conv2d(128, 192, 3, stride=2, padding=1), nn.BatchNorm2d(192), nn.GELU(),
            nn.Conv2d(192, 256, 3, padding=1), nn.BatchNorm2d(256), nn.GELU(),
        )
        self.head = nn.Sequential(
            nn.Dropout(0.25), nn.Linear(256 * 2, 128), nn.GELU(),
            nn.Dropout(0.15), nn.Linear(128, num_classes),
        )

    def forward(self, x):
        # Training caches were quantized to uint8 levels (0..255) / 255.
        # Quantize inside inference too so float32 extraction matches training.
        x = torch.round(torch.clamp(x.float(), 0.0, 1.0) * 255.0) / 255.0
        if x.dim() == 2:
            if self.in_channels == 3:
                x = x.reshape(x.size(0), self.img_size, self.img_size, 3).permute(0, 3, 1, 2)
            else:
                x = x.reshape(x.size(0), 1, self.img_size, self.img_size)
        elif x.dim() == 4 and x.shape[1] != self.in_channels:
            x = x[:, :self.in_channels]
        if self.downsample and x.shape[-1] != self.downsample:
            x = F.interpolate(x, size=(self.downsample, self.downsample),
                              mode="bilinear", align_corners=False)
        z = self.features(x)
        pooled = torch.cat([F.adaptive_avg_pool2d(z, 1).flatten(1),
                            F.adaptive_max_pool2d(z, 1).flatten(1)], dim=1)
        return self.head(pooled)


class PatchByteTransformer(nn.Module):
    """Byte Transformer with patch embedding (256-byte patch -> 128 tokens)."""

    def __init__(self, max_len=32768, chunk_size=256, d_model=128, nhead=4,
                 num_layers=3, ff=512, dropout=0.2, num_classes=2):
        super().__init__()
        self.chunk_size = chunk_size
        self.embed = nn.Embedding(257, 32, padding_idx=0)
        self.patch_proj = nn.Sequential(
            nn.Linear(32, d_model), nn.LayerNorm(d_model), nn.GELU(),
            nn.Linear(d_model, d_model), nn.LayerNorm(d_model), nn.GELU())
        self.pos = nn.Parameter(torch.randn(1, max_len // chunk_size, d_model) * 0.02)
        layer = nn.TransformerEncoderLayer(
            d_model=d_model, nhead=nhead, dim_feedforward=ff,
            dropout=dropout, batch_first=True, activation="gelu")
        self.encoder = nn.TransformerEncoder(layer, num_layers)
        self.head = nn.Sequential(
            nn.LayerNorm(d_model * 2), nn.Linear(d_model * 2, 128),
            nn.GELU(), nn.Dropout(dropout), nn.Linear(128, num_classes))

    def forward(self, x):
        B, L = x.shape
        cs = self.chunk_size
        T = L // cs
        x = x.long()[:, :T * cs].reshape(B, T, cs)
        e = self.embed(x).mean(dim=2)
        z = self.patch_proj(e) + self.pos[:, :T, :]
        z = self.encoder(z)
        pooled = torch.cat([z.mean(dim=1), z.max(dim=1).values], dim=1)
        return self.head(pooled)


class FastMalConv2K512(nn.Module):
    """Gated byte conv (stride 128, kernel 512) + global context gating."""

    def __init__(self, vocab_size=257, embed_dim=8, channels=160, out_size=2):
        super().__init__()
        self.embed = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.conv_main = nn.Conv1d(embed_dim, channels, kernel_size=512, stride=128)
        self.conv_gate = nn.Conv1d(embed_dim, channels, kernel_size=512, stride=128)
        self.context_mlp = nn.Sequential(
            nn.Linear(channels * 2, channels), nn.GELU(), nn.Linear(channels, channels)
        )
        self.head = nn.Sequential(
            nn.Linear(channels * 2, channels), nn.GELU(), nn.Dropout(0.2),
            nn.Linear(channels, out_size),
        )

    def forward(self, x):
        e = self.embed(x.long()).transpose(1, 2)
        z = self.conv_main(e) * torch.sigmoid(self.conv_gate(e))
        ctx = self.context_mlp(torch.cat([z.mean(2), z.max(2).values], dim=1))
        z = z * torch.sigmoid(ctx).unsqueeze(2)
        pooled = torch.cat([z.max(2).values, z.mean(2)], dim=1)
        return self.head(pooled)


class HierarchicalOpcodeLSTM(nn.Module):
    """Conv stem + BiLSTM + attention pooling (4096 -> 32 tokens)."""

    def __init__(self, vocab_size=512, hidden_dim=192, num_layers=2,
                 dropout=0.2, num_classes=2, stride1=32, stride2=4):
        super().__init__()
        self.embed = nn.Embedding(vocab_size, 64, padding_idx=0)
        k1 = 31 if stride1 >= 16 else 15
        self.stem = nn.Sequential(
            nn.Conv1d(64, 128, k1, stride=stride1, padding=k1 // 2),
            nn.BatchNorm1d(128), nn.GELU(),
            nn.Conv1d(128, 128, 5, stride=stride2, padding=2),
            nn.BatchNorm1d(128), nn.GELU(),
        )
        self.lstm = nn.LSTM(128, hidden_dim, num_layers, batch_first=True,
                            bidirectional=True, dropout=dropout)
        self.attn = nn.Linear(hidden_dim * 2, 1)
        self.head = nn.Sequential(
            nn.Linear(hidden_dim * 6, 256), nn.LayerNorm(256), nn.GELU(),
            nn.Dropout(dropout), nn.Linear(256, 64), nn.GELU(),
            nn.Linear(64, num_classes))

    def forward(self, x):
        e = self.embed(x.long()).transpose(1, 2)
        z = self.stem(e).transpose(1, 2)
        z, _ = self.lstm(z)
        a = torch.softmax(self.attn(z), dim=1)
        pooled = torch.cat([z.mean(dim=1), z.max(dim=1).values, (a * z).sum(dim=1)], dim=1)
        return self.head(pooled)


class ConvStemOpcodeTransformer(nn.Module):
    """Convolutional stem + Transformer (4096 -> 32 tokens)."""

    def __init__(self, vocab_size=512, d_model=128, nhead=4, num_layers=3,
                 ff=512, dropout=0.2, num_classes=2, stride1=32, stride2=4):
        super().__init__()
        self.embed = nn.Embedding(vocab_size, 64, padding_idx=0)
        k1 = 31 if stride1 >= 16 else 15
        self.stem = nn.Sequential(
            nn.Conv1d(64, d_model, k1, stride=stride1, padding=k1 // 2),
            nn.BatchNorm1d(d_model), nn.GELU(),
            nn.Conv1d(d_model, d_model, 5, stride=stride2, padding=2),
            nn.BatchNorm1d(d_model), nn.GELU(),
        )
        self.pos = nn.Parameter(torch.randn(1, 512, d_model) * 0.02)
        layer = nn.TransformerEncoderLayer(
            d_model=d_model, nhead=nhead, dim_feedforward=ff,
            dropout=dropout, batch_first=True, activation="gelu")
        self.encoder = nn.TransformerEncoder(layer, num_layers)
        self.norm = nn.LayerNorm(d_model)
        self.head = nn.Sequential(
            nn.Linear(d_model * 2, 128), nn.GELU(), nn.Dropout(dropout),
            nn.Linear(128, num_classes))

    def forward(self, x):
        e = self.embed(x.long()).transpose(1, 2)
        z = self.stem(e).transpose(1, 2)
        z = z + self.pos[:, :z.size(1), :]
        z = self.norm(self.encoder(z))
        pooled = torch.cat([z.mean(dim=1), z.max(dim=1).values], dim=1)
        return self.head(pooled)


class LearnedMetricKNN(nn.Module):
    """Supervised 64-d metric encoder + cosine kNN probability output."""

    def __init__(self, input_dim=776, emb_dim=64, k=21, n_train=58278):
        super().__init__()
        self.emb_dim = int(emb_dim)
        self.k = int(k)
        self.register_buffer("mean", torch.zeros(input_dim, dtype=torch.float32))
        self.register_buffer("scale", torch.ones(input_dim, dtype=torch.float32))
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 512), nn.BatchNorm1d(512), nn.GELU(), nn.Dropout(0.2),
            nn.Linear(512, 256), nn.BatchNorm1d(256), nn.GELU(), nn.Dropout(0.15),
            nn.Linear(256, emb_dim), nn.GELU(),
        )
        self.head = nn.Linear(emb_dim, 2)
        self.register_buffer("train_embeddings", torch.zeros(n_train, emb_dim, dtype=torch.float32))
        self.register_buffer("train_labels", torch.zeros(n_train, dtype=torch.int64))

    def embed(self, x):
        z = torch.clamp((x.float() - self.mean) / self.scale, -10.0, 10.0)
        return F.normalize(self.encoder(z), p=2, dim=1)

    def forward(self, x):
        z = self.embed(x)
        tr = F.normalize(self.train_embeddings.float(), p=2, dim=1)
        sim = z @ tr.t()
        k = min(self.k, sim.shape[1])
        vals, idx = torch.topk(sim, k=k, dim=1, largest=True, sorted=True)
        dist = torch.clamp(1.0 - vals, min=0.0)
        w = 1.0 / (dist + 1e-6)
        labels = self.train_labels[idx].float()
        p = (w * labels).sum(dim=1) / w.sum(dim=1)
        return p.unsqueeze(1)


class FastGBDTBinary:
    """Pure NumPy exported LightGBM binary classifier (trees stored as arrays)."""

    def __init__(self, n_trees, n_features):
        self.n_trees = int(n_trees)
        self.n_features = int(n_features)
        self.n_features_in_ = self.n_features
        self.trees = []
        self.offset = 0.0

    @staticmethod
    def _sum_tree(X, tr):
        out = np.zeros(len(X), dtype=np.float32)
        node = np.zeros(len(X), dtype=np.int32)
        feat, thr, left, right, value = tr["feature"], tr["threshold"], tr["left"], tr["right"], tr["value"]
        while True:
            active = feat[node] >= 0
            if not active.any():
                break
            idx = np.flatnonzero(active)
            n = node[idx]
            go_left = X[idx, feat[n]] <= thr[n]
            node[idx] = np.where(go_left, left[n], right[n])
        return out + value[node]

    def decision_function(self, X):
        X = np.asarray(X, dtype=np.float32)
        out = np.full(len(X), self.offset, dtype=np.float32)
        for tr in self.trees:
            out += self._sum_tree(X, tr)
        return out

    def predict_proba(self, X):
        z = np.clip(self.decision_function(X), -30.0, 30.0)
        p = 1.0 / (1.0 + np.exp(-z))
        return np.stack([1.0 - p, p], axis=1)

    @classmethod
    def from_npz(cls, path, n_features):
        z = np.load(path, allow_pickle=False)
        names = set(z.files)
        indices = sorted({int(k.split("_")[1]) for k in names if k.startswith("t_") and k.endswith("_feature")})
        obj = cls(n_trees=len(indices), n_features=n_features)
        obj.offset = float(z["offset"])
        for i in indices:
            obj.trees.append({
                "feature": np.asarray(z[f"t_{i:04d}_feature"], dtype=np.int32),
                "threshold": np.asarray(z[f"t_{i:04d}_threshold"], dtype=np.float64),
                "left": np.asarray(z[f"t_{i:04d}_left"], dtype=np.int32),
                "right": np.asarray(z[f"t_{i:04d}_right"], dtype=np.int32),
                "value": np.asarray(z[f"t_{i:04d}_value"], dtype=np.float64),
            })
        return obj


class FastForestBinary:
    """Pure NumPy exported RandomForest probability classifier."""

    def __init__(self, n_trees, n_features):
        self.n_trees = int(n_trees)
        self.n_features = int(n_features)
        self.n_features_in_ = self.n_features
        self.trees = []

    def predict_proba(self, X):
        X = np.asarray(X, dtype=np.float32)
        p = np.zeros(len(X), dtype=np.float64)
        for tr in self.trees:
            node = np.zeros(len(X), dtype=np.int32)
            feat, thr, left, right = tr["feature"], tr["threshold"], tr["left"], tr["right"]
            while True:
                active = feat[node] >= 0
                if not active.any():
                    break
                idx = np.flatnonzero(active)
                n = node[idx]
                go_left = X[idx, feat[n]] <= thr[n]
                node[idx] = np.where(go_left, left[n], right[n])
            p += tr["value"][node]
        p /= max(len(self.trees), 1)
        return np.stack([1.0 - p, p], axis=1)

    @classmethod
    def from_npz(cls, path, n_features):
        z = np.load(path, allow_pickle=False)
        names = set(z.files)
        indices = sorted({int(k.split("_")[1]) for k in names if k.startswith("t_") and k.endswith("_feature")})
        obj = cls(n_trees=len(indices), n_features=n_features)
        for i in indices:
            obj.trees.append({
                "feature": np.asarray(z[f"t_{i:04d}_feature"], dtype=np.int32),
                "threshold": np.asarray(z[f"t_{i:04d}_threshold"], dtype=np.float64),
                "left": np.asarray(z[f"t_{i:04d}_left"], dtype=np.int32),
                "right": np.asarray(z[f"t_{i:04d}_right"], dtype=np.int32),
                "value": np.asarray(z[f"t_{i:04d}_value"], dtype=np.float64),
            })
        return obj
