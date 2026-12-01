# -*- coding: utf-8 -*-
"""Fit the winning fusion rule on the calibration cache and freeze it.

The deployed rule is ``quantile_top5_blend_stack``: quantile-map every model
score with knots fitted on the calibration role, take the mean of the five
models with the best calibration AUC, and average it with a logistic stacker
fitted on the mapped scores.  The threshold is chosen on calibration for a
target false positive rate.

The output is a ``fusion-policy-v1`` document (``engine/fusion_policy.py``):
everything needed to score one sample, and nothing fitted on the test role.

Usage:
    python -B -X utf8 train/export_fusion_policy.py \
        --calibration runs/<run>/scores_calibration.npz \
        --out runs/<run>/fusion_policy.json --target-fpr 0.001 --top-k 5
"""
import argparse
import json
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine.fusion_policy import FusionPolicy, load as load_policy
from train.fusion_lab import (QuantileMap, auc, load_cache, threshold_at_fpr)


def fit(calibration, top_k, target_fpr, min_auc, seed):
    labels = calibration["labels"]
    scores = calibration["scores"]
    models = calibration["models"]
    weights = []
    for index in range(scores.shape[1]):
        value = auc(labels, scores[:, index]) or 0.5
        weights.append(max(value - 0.5, 0.0) ** 2 if value >= min_auc else 0.0)
    weights = np.asarray(weights, dtype=np.float64)
    if weights.sum() <= 0:
        raise SystemExit("[X] no model passes the minimum calibration AUC")
    weights /= weights.sum()
    maps = [QuantileMap(scores[:, index]) for index in range(scores.shape[1])]
    features = np.column_stack([mapping(scores[:, index]) for index, mapping in enumerate(maps)])
    from sklearn.linear_model import LogisticRegression
    stacker = LogisticRegression(max_iter=2000, class_weight="balanced", C=1.0,
                                 random_state=seed)
    stacker.fit(features, labels)
    order = np.argsort(-weights)[:top_k]
    top_mean = features[:, order].mean(axis=1)
    stack = stacker.predict_proba(features)[:, 1]
    fused = 0.5 * stack + 0.5 * top_mean
    threshold = threshold_at_fpr(labels, fused, target_fpr)
    return {
        "schema": "fusion-policy-v1",
        "method": "quantile_top%d_blend_stack" % top_k,
        "model_names": list(models),
        "top_models": [models[index] for index in order],
        "blend": 0.5,
        "knots": dict((name, {"x": map_.x.tolist(), "y": map_.y.tolist()})
                      for name, map_ in zip(models, maps)),
        "stacker": {
            "coefficients": [float(value) for value in stacker.coef_[0]],
            "intercept": float(stacker.intercept_[0]),
        },
        "threshold": float(threshold),
        "selection_role": "calibration",
        "target_fpr": float(target_fpr),
        "min_auc": float(min_auc),
        "training": {
            "rows": int(len(labels)),
            "positives": int(labels.sum()),
            "seed": int(seed),
            "fused_calibration_tpr_at_target": float(
                ((fused > threshold) & (labels == 1)).sum() / max(int(labels.sum()), 1)),
            "fused_calibration_fpr_at_target": float(
                ((fused > threshold) & (labels == 0)).sum() / max(int((labels == 0).sum()), 1)),
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--calibration", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--target-fpr", type=float, default=1e-3)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--min-auc", type=float, default=0.55)
    parser.add_argument("--seed", type=int, default=20261126)
    args = parser.parse_args(argv)

    calibration = load_cache(args.calibration)
    document = fit(calibration, args.top_k, args.target_fpr, args.min_auc, args.seed)
    args.out.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    policy = load_policy(args.out)
    # A quick self-check: the frozen document must reproduce the calibration
    # operating point it was fitted for.
    reproduced = policy.fuse(calibration["scores"], calibration["models"])
    labels = calibration["labels"]
    tpr = float(((reproduced > policy.threshold) & (labels == 1)).sum() / max(int(labels.sum()), 1))
    fpr = float(((reproduced > policy.threshold) & (labels == 0)).sum()
                / max(int((labels == 0).sum()), 1))
    assert abs(tpr - document["training"]["fused_calibration_tpr_at_target"]) < 1e-9
    assert abs(fpr - document["training"]["fused_calibration_fpr_at_target"]) < 1e-9
    print("policy: %s (%d models, top %d)" % (args.out, len(policy.model_names), len(policy.top_models)))
    print("top models: %s" % ", ".join(policy.top_models))
    print("threshold: %.6f, blend: %.2f, fingerprint: %s" % (
        policy.threshold, policy.blend, policy.fingerprint[:16]))
    print("calibration operating point: TPR %.4f / FPR %.4f" % (tpr, fpr))
    return 0


if __name__ == "__main__":
    sys.exit(main())
