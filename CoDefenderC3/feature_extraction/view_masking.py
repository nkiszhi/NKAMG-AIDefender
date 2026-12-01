# -*- coding: utf-8 -*-
"""Inference-time feature masking (shared by the server and the trainer).

D01/D02/D03/D07 are hashed features.  In the legacy pipeline the hash was
Python's process-random ``hash()``, so a training set assembled from several
worker processes was a mixture of random saltings and no server-side
reproduction was possible.  The stable crc32 hashing removed that problem,
but the weights trained before the fix still carry the noise.

Masking those segments is therefore a *diagnostic / retraining choice*, not a
permanent property of the model.  Which segments are masked is part of the
feature contract (``feature_extraction.cache_contract``), so a masked run and an
unmasked run live in different cache namespaces and cannot be mixed up.

This module is the single implementation; ``engine/view_masking.py`` re-exports
it for the server and ``train/data_loader.py`` uses it when assembling views,
so the training side and the serving side cannot drift apart again.

2026-11-14
"""
from __future__ import annotations

import os
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

# Features whose values came from the process-random hash().
HASH_DEPENDENT_FEATURES: Tuple[str, ...] = ("D01", "D02", "D03", "D07")

ENV_KEY = "CODEFENDER_MASK_VIEWS"

_cache: Dict[str, frozenset] = {}


def enabled_views() -> frozenset:
    """The views whose hash-dependent segments are currently masked.

    The cache is keyed by the raw environment value, so a changed value is
    picked up immediately (the key differs) while repeated reads are cheap.
    """
    raw = (os.environ.get(ENV_KEY) or "").strip()
    if raw not in _cache:
        _cache[raw] = frozenset(v.strip() for v in raw.split(",") if v.strip())
    return _cache[raw]


def mask_features_for_view(view_name: str) -> Tuple[str, ...]:
    """The hash-dependent feature ids to zero out in this view."""
    if view_name not in enabled_views():
        return ()
    return HASH_DEPENDENT_FEATURES


def apply_view_mask(
    view_name: str,
    available_ids: Sequence[str],
    parts: Sequence[np.ndarray],
    masked_features: Optional[Sequence[str]] = None,
) -> Tuple[List[np.ndarray], List[str]]:
    """Zero the masked segments of one view.

    Parameters
    ----------
    view_name    the view being assembled
    available_ids  feature ids of ``parts``, in the same order
    parts        one array per feature id
    masked_features  the ids to mask.  When given, it comes from the frozen
        feature contract and wins over the environment switch; otherwise the
        ``CODEFENDER_MASK_VIEWS`` setting decides.

    Only the ids that are actually present get masked - a missing feature is
    still missing, it is not turned into a zero block.
    """
    targets = (list(masked_features) if masked_features is not None
               else mask_features_for_view(view_name))
    if not targets:
        return list(parts), []

    masked: List[str] = []
    new_parts: List[np.ndarray] = []
    for fid, arr in zip(available_ids, parts):
        if fid in targets:
            masked.append(fid)
            new_parts.append(np.zeros_like(arr))
        else:
            new_parts.append(arr)
    return new_parts, masked


def _self_test() -> None:
    ids = ["D02", "D03", "D04", "D05", "D06"]
    parts = [np.ones(256), np.ones(256), np.full(15, 7.0), np.full(12, 3.0), np.full(10, 5.0)]
    row0 = np.concatenate(parts)

    os.environ.pop(ENV_KEY, None)
    parts1, masked1 = apply_view_mask("V6_opcode_stat", ids, parts)
    assert masked1 == [] and np.array_equal(np.concatenate(parts1), row0), "关闭时不应掩码"

    os.environ[ENV_KEY] = "V6_opcode_stat"
    parts2, masked2 = apply_view_mask("V6_opcode_stat", ids, parts)
    assert masked2 == ["D02", "D03"], f"掩码特征不正确: {masked2}"
    assert np.concatenate(parts2).shape == row0.shape, "掩码不得改变维度"
    assert np.concatenate(parts2)[:512].sum() == 0, "D02/D03 应被置零"
    assert np.array_equal(np.concatenate(parts2)[512:], row0[512:]), "D04/D05/D06 应保持原值"

    parts3, masked3 = apply_view_mask("V6_opcode_seq", ["D01"], [np.ones(4096)])
    assert masked3 == [] and parts3[0].sum() == 4096, "未启用的视图不应被掩码"

    parts4, masked4 = apply_view_mask("V6_func_embed", ["D07"], [np.ones(6144)])
    assert masked4 == [] and parts4[0].sum() == 6144, "未启用的视图不应被掩码"

    os.environ[ENV_KEY] = "V6_opcode_seq,V6_func_embed"
    assert apply_view_mask("V6_opcode_seq", ["D01"], [np.ones(4096)])[1] == ["D01"]
    assert apply_view_mask("V6_func_embed", ["D07"], [np.ones(6144)])[1] == ["D07"]

    # 缺失的特征不应被补成零块
    os.environ[ENV_KEY] = "V6_opcode_stat"
    parts5, masked5 = apply_view_mask("V6_opcode_stat", ["D04", "D05"], [np.ones(15), np.ones(12)])
    assert masked5 == [], f"不在 available_ids 里的特征不应被掩码: {masked5}"

    os.environ.pop(ENV_KEY, None)
    print("view_masking self-test: OK")


if __name__ == "__main__":
    _self_test()
