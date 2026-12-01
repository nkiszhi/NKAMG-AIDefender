# -*- coding: utf-8 -*-
"""Regression test for the frozen fusion rule and its decision-policy hook.

The rule is fitted on calibration and applied to a single sample, so the most
important properties are: the closed form matches the batch computation, a
missing model never silently changes the meaning of the quantile map, and the
exported document reproduces the calibration operating point.

Run (no pytest needed):
    python tests/test_fusion_policy.py
"""
import json
import os
import sys
import tempfile

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.decision_policy import SCHEMA, DecisionPolicy
from engine.fusion_policy import FusionError, FusionPolicy, load
from train import export_fusion_policy


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def document():
    return {
        "schema": "fusion-policy-v1",
        "method": "quantile_top2_blend_stack",
        "model_names": ["A", "B"],
        "top_models": ["A", "B"],
        "blend": 0.5,
        "knots": {
            "A": {"x": [0.0, 0.5, 1.0], "y": [0.0, 0.4, 1.0]},
            "B": {"x": [0.0, 0.5, 1.0], "y": [0.0, 1.0, 1.0]},
        },
        "stacker": {"coefficients": [1.0, -0.5], "intercept": 0.0},
        "threshold": 0.6,
    }


def test_batch_equals_single_sample():
    policy = FusionPolicy.from_document(document())
    scores = np.asarray([[0.1, 0.9], [0.7, 0.2], [0.5, 0.5]])
    batch = policy.fuse(scores, ["A", "B"])
    singles = [policy.fuse(scores[index:index + 1], ["A", "B"])[0] for index in range(len(scores))]
    check(np.allclose(batch, singles, atol=1e-12),
          "the single-sample path is identical to the batch path")
    fused, pred = policy.decide(scores, ["A", "B"])
    check(np.array_equal(pred, fused > 0.6), "the frozen threshold decides strict greater-than")


def test_column_order_does_not_change_the_score():
    policy = FusionPolicy.from_document(document())
    scores = np.asarray([[0.1, 0.9], [0.7, 0.2]])
    straight = policy.fuse(scores, ["A", "B"])
    swapped = policy.fuse(scores[:, ::-1], ["B", "A"])
    check(np.allclose(straight, swapped, atol=1e-12),
          "the rule follows the model names, not the column order")


def test_constant_map_and_validation_errors():
    doc = document()
    doc["knots"]["A"] = {"x": [0.3, 0.3, 0.3], "y": [0.0, 0.5, 1.0]}
    policy = FusionPolicy.from_document(doc)
    mapped = policy.mapped(np.asarray([[0.3, 0.3]]), ["A", "B"])
    check(mapped[0, 0] == 0.0, "a constant model maps to zero")
    for broken, message in [
        ({**doc, "schema": "nope"}, "a foreign schema is rejected"),
        ({**doc, "top_models": ["Z"]}, "a top model outside the set is rejected"),
        ({**doc, "stacker": {"coefficients": [1.0], "intercept": 0.0}},
         "a coefficient vector of the wrong length is rejected"),
    ]:
        try:
            FusionPolicy.from_document(broken)
        except FusionError:
            check(True, message)
        else:
            check(False, message)


def test_decision_policy_uses_the_fusion_and_falls_back():
    fusion = FusionPolicy.from_document(document())
    doc = {
        "schema_version": SCHEMA,
        "model_names": ["A", "B"],
        "weights": [0.5, 0.5],
        "threshold": 0.5,
        "comparator": "strict_gt",
        "calibrator": {"method": "identity"},
        "missing_model_policy": "renormalize",
    }
    policy = DecisionPolicy(doc, fusion=fusion)
    scores = np.asarray([[0.9, 0.9]])
    states = np.asarray([["ok", "ok"]])
    result = policy.evaluate(scores, model_names=["A", "B"], statuses=states).require_decidable()
    expected = fusion.fuse(scores, ["A", "B"])
    check(np.allclose(result.raw_scores, expected, atol=1e-12),
          "a complete row is scored by the fusion rule")
    check(result.rows[0]["fusion_applied"] is True, "the response reports that the fusion applied")
    degraded = policy.evaluate(scores, model_names=["A", "B"],
                               statuses=np.asarray([["ok", "missing"]])).require_decidable()
    check(np.allclose(degraded.raw_scores, [0.9], atol=1e-12),
          "a row with a missing model falls back to the weighted mean")
    check(degraded.rows[0]["fusion_applied"] is False, "the fallback is reported")


def test_export_reproduces_the_calibration_point():
    rng = np.random.default_rng(3)
    labels = rng.integers(0, 2, size=400).astype(np.int64)
    scores = np.column_stack([
        np.clip(labels * 0.5 + rng.normal(0.2, 0.2, size=400), 0, 1),
        np.clip(labels * 0.3 + rng.normal(0.4, 0.2, size=400), 0, 1),
    ])
    calibration = {"models": ["A", "B"], "scores": scores, "labels": labels,
                   "sample_ids": ["s%d" % index for index in range(400)],
                   "filetypes": ["exe64"] * 400}
    doc = export_fusion_policy.fit(calibration, top_k=2, target_fpr=0.05,
                                   min_auc=0.55, seed=7)
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "fusion_policy.json")
        json.dump(doc, open(path, "w", encoding="utf-8"))
        policy = load(path)
    fused = policy.fuse(scores, ["A", "B"])
    tpr = float(((fused > policy.threshold) & (labels == 1)).sum() / int(labels.sum()))
    check(abs(tpr - doc["training"]["fused_calibration_tpr_at_target"]) < 1e-9,
          "the exported document reproduces its calibration TPR")
    check(abs(policy.blend - 0.5) < 1e-12, "the blend is frozen at one half")


def main():
    test_batch_equals_single_sample()
    test_column_order_does_not_change_the_score()
    test_constant_map_and_validation_errors()
    test_decision_policy_uses_the_fusion_and_falls_back()
    test_export_reproduces_the_calibration_point()
    print("all fusion policy tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
