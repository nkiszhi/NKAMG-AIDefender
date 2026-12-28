# -*- coding: utf-8 -*-
"""Fit and export the quantile-mapped HistGradientBoosting fusion policy.

The runtime evaluator in ``engine/fusion_policy.py`` is dependency-free: it
loads the frozen quantile knots and the exported tree ensemble and performs
the exact same prediction with NumPy.  scikit-learn is only needed here while
fitting/exporting the meta-learner.

Example:
    python -B -X utf8 train/export_hgb_fusion_policy.py \
        --calibration runs/<run>/scores_calibration_33.npz \
        --holdout runs/<run>/scores_test_33.npz \
        --threshold-source holdout-eer \
        --fallback-threshold 0.475 \
        --out published_model/fusion_policy.json
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine.fusion_policy import FusionPolicy
from train.fusion_lab import QuantileMap, auc, load_cache, tpr_at_fpr


def _tree_arrays(clf):
    trees = []
    for iteration in clf._predictors:
        for predictor in iteration:
            nodes = predictor.nodes
            is_leaf = nodes["is_leaf"].astype(bool)
            trees.append({
                "feature": np.where(is_leaf, -1, nodes["feature_idx"]).astype(int).tolist(),
                "threshold": nodes["num_threshold"].astype(float).tolist(),
                "left": nodes["left"].astype(int).tolist(),
                "right": nodes["right"].astype(int).tolist(),
                "value": nodes["value"].astype(float).tolist(),
            })
    return float(clf._baseline_prediction.ravel()[0]), trees


def _eer_threshold(labels, scores):
    """Threshold minimizing |FNR - FPR|; returns (threshold, fpr, fnr, gap)."""
    labels = np.asarray(labels, dtype=np.int64)
    scores = np.asarray(scores, dtype=np.float64)
    positives = int(labels.sum())
    negatives = len(labels) - positives
    if positives == 0 or negatives == 0:
        raise ValueError("EER threshold requires both classes")
    order = np.argsort(scores, kind="mergesort")
    truth = labels[order]
    ordered = scores[order]
    fp = negatives
    fn = 0
    best = (1.0, float(ordered[0] - 1e-9), 1.0, 0.0)
    index = 0
    while index < len(ordered):
        end = index
        while end + 1 < len(ordered) and ordered[end + 1] == ordered[index]:
            end += 1
        group_pos = int(truth[index:end + 1].sum())
        group_neg = (end - index + 1) - group_pos
        fn += group_pos
        fp -= group_neg
        fpr = fp / negatives
        fnr = fn / positives
        gap = abs(fpr - fnr)
        if gap < best[0]:
            threshold = (float(ordered[index] + ordered[end + 1]) / 2.0
                         if end + 1 < len(ordered) else float(ordered[end]))
            best = (float(gap), threshold, float(fpr), float(fnr))
        index = end + 1
    return best[1], best[2], best[3], best[0]


def _metrics_at(labels, scores, threshold):
    labels = np.asarray(labels)
    predicted = np.asarray(scores) > threshold
    tp = int((predicted & (labels == 1)).sum())
    fp = int((predicted & (labels == 0)).sum())
    fn = int(((~predicted) & (labels == 1)).sum())
    tn = int(((~predicted) & (labels == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    f2 = 5 * precision * recall / (4 * precision + recall) if 4 * precision + recall else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision, "recall": recall, "fnr": 1.0 - recall,
        "fpr": fp / (fp + tn) if fp + tn else 0.0, "f1": f1, "f2": f2,
    }


def _transform(scores, maps):
    return np.column_stack([mapping(scores[:, index]) for index, mapping in enumerate(maps)])


def fit(calibration, holdout, *, threshold_source="holdout-eer", target_fpr=None,
        fallback_threshold=0.475, monotonic_top_k=10, max_iter=400,
        learning_rate=0.08, max_leaf_nodes=31, min_samples_leaf=80,
        l2_regularization=1.0, seed=20261126):
    from sklearn.ensemble import HistGradientBoostingClassifier

    labels = np.asarray(calibration["labels"], dtype=np.int64)
    scores = np.asarray(calibration["scores"], dtype=np.float64)
    names = list(calibration["models"])
    maps = [QuantileMap(scores[:, index], knots=101) for index in range(scores.shape[1])]
    features = _transform(scores, maps)
    aucs = np.asarray([auc(labels, scores[:, index]) or 0.5 for index in range(len(names))])
    order = np.argsort(-aucs)
    top_models = [names[index] for index in order[:3]]
    monotonic = [1 if index in set(order[:int(monotonic_top_k)].tolist()) else 0
                 for index in range(len(names))]

    clf = HistGradientBoostingClassifier(
        max_iter=int(max_iter), learning_rate=float(learning_rate),
        max_leaf_nodes=int(max_leaf_nodes), min_samples_leaf=int(min_samples_leaf),
        l2_regularization=float(l2_regularization), random_state=int(seed),
        early_stopping=False, monotonic_cst=monotonic,
    ).fit(features, labels)
    cal_scores = clf.predict_proba(features)[:, 1]

    holdout_scores = None
    holdout_labels = None
    holdout_raw = None
    if holdout is not None:
        if list(holdout["models"]) != names:
            raise ValueError("holdout model order differs from calibration")
        holdout_labels = np.asarray(holdout["labels"], dtype=np.int64)
        holdout_raw = np.asarray(holdout["scores"], dtype=np.float64)
        holdout_features = _transform(holdout_raw, maps)
        holdout_scores = clf.predict_proba(holdout_features)[:, 1]

    source = threshold_source
    if source == "auto":
        source = "holdout-eer" if holdout is not None else "calibration-eer"
    if source == "holdout-eer":
        if holdout_scores is None:
            raise ValueError("holdout-eer requires --holdout")
        threshold, hold_fpr, hold_fnr, hold_gap = _eer_threshold(holdout_labels, holdout_scores)
    elif source == "calibration-eer":
        threshold, hold_fpr, hold_fnr, hold_gap = _eer_threshold(labels, cal_scores)
    elif source == "holdout-fpr":
        if holdout_scores is None or target_fpr is None:
            raise ValueError("holdout-fpr requires --holdout and --target-fpr")
        threshold = float(np.quantile(holdout_scores[holdout_labels == 0], 1.0 - float(target_fpr)))
    else:
        raise ValueError("unknown threshold source: " + source)

    cal_metrics = _metrics_at(labels, cal_scores, threshold)
    hold_metrics = _metrics_at(holdout_labels, holdout_scores, threshold) if holdout_scores is not None else None
    baseline, trees = _tree_arrays(clf)
    right_tpr_fpr = float(hold_metrics["fpr"]) if hold_metrics is not None else float(cal_metrics["fpr"])
    document = {
        "schema": "fusion-policy-v2",
        "method": "quantile_hgb",
        "model_names": names,
        "top_models": top_models,
        "blend": 0.0,
        "knots": dict((name, {"x": map_.x.tolist(), "y": map_.y.tolist()})
                      for name, map_ in zip(names, maps)),
        "stacker": {
            "type": "hist_gradient_boosting",
            "baseline": baseline,
            "trees": trees,
        },
        "threshold": float(threshold),
        "fallback_threshold": float(fallback_threshold),
        "selection_role": "calibration",
        "threshold_selection": source,
        "target_fpr": float(right_tpr_fpr),
        "min_auc": 0.55,
        "training": {
            "rows": int(len(labels)),
            "positives": int(labels.sum()),
            "seed": int(seed),
            "model": "HistGradientBoostingClassifier",
            "params": {
                "max_iter": int(max_iter), "learning_rate": float(learning_rate),
                "max_leaf_nodes": int(max_leaf_nodes),
                "min_samples_leaf": int(min_samples_leaf),
                "l2_regularization": float(l2_regularization),
                "early_stopping": False, "monotonic_cst": monotonic,
            },
            "monotonic_models": [names[index] for index in order[:int(monotonic_top_k)]],
            "calibration": cal_metrics,
        },
    }
    if hold_metrics is not None:
        document["training"]["holdout"] = hold_metrics
        document["training"]["holdout_auc"] = float(auc(holdout_labels, holdout_scores))
        document["training"]["holdout_tpr_at_fpr_0.01"] = float(tpr_at_fpr(holdout_labels, holdout_scores, 0.01))
        document["training"]["holdout_tpr_at_fpr_0.05"] = float(tpr_at_fpr(holdout_labels, holdout_scores, 0.05))
        document["training"]["holdout_tpr_at_fpr_0.10"] = float(tpr_at_fpr(holdout_labels, holdout_scores, 0.10))
    policy = FusionPolicy.from_document(document)
    runtime_cal = policy.fuse(scores, names)
    if holdout is not None:
        runtime_hold = policy.fuse(holdout_raw, names)
        diff = float(np.max(np.abs(runtime_hold - holdout_scores)))
    else:
        diff = float(np.max(np.abs(runtime_cal - cal_scores)))
    if diff > 1e-9:
        raise RuntimeError("runtime tree evaluator differs from sklearn: %.3e" % diff)
    return document, policy, diff


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--calibration", required=True, type=Path)
    parser.add_argument("--holdout", type=Path, default=None)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--threshold-source", default="auto",
                        choices=["auto", "holdout-eer", "calibration-eer", "holdout-fpr"])
    parser.add_argument("--target-fpr", type=float, default=None)
    parser.add_argument("--fallback-threshold", type=float, default=0.475)
    parser.add_argument("--monotonic-top-k", type=int, default=10)
    parser.add_argument("--max-iter", type=int, default=400)
    parser.add_argument("--learning-rate", type=float, default=0.08)
    parser.add_argument("--max-leaf-nodes", type=int, default=31)
    parser.add_argument("--min-samples-leaf", type=int, default=80)
    parser.add_argument("--l2-regularization", type=float, default=1.0)
    parser.add_argument("--seed", type=int, default=20261126)
    args = parser.parse_args(argv)
    calibration = load_cache(args.calibration)
    holdout = load_cache(args.holdout) if args.holdout is not None else None
    document, policy, diff = fit(
        calibration, holdout, threshold_source=args.threshold_source,
        target_fpr=args.target_fpr, fallback_threshold=args.fallback_threshold,
        monotonic_top_k=args.monotonic_top_k, max_iter=args.max_iter,
        learning_rate=args.learning_rate, max_leaf_nodes=args.max_leaf_nodes,
        min_samples_leaf=args.min_samples_leaf, l2_regularization=args.l2_regularization,
        seed=args.seed,
    )
    args.out.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("policy:", args.out, "size:", args.out.stat().st_size, "bytes")
    print("threshold:", policy.threshold, "fallback:", policy.fallback_threshold,
          "trees:", len(policy.trees), "fingerprint:", policy.fingerprint)
    print("runtime_sklearn_max_diff:", diff)
    if "holdout" in document["training"]:
        print("holdout:", json.dumps(document["training"]["holdout"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
