# -*- coding: utf-8 -*-
"""Regression test for the offline fusion laboratory.

The v2 ensemble raised AUC but lowered TPR at a false positive rate of 1e-3.
``train/fusion_lab.py`` re-fuses the cached per-model scores on the
calibration role and evaluates every rule once on the test role, so the
comparison costs no training.  This test drives the tool end to end on a
small synthetic score cache.

Run (no pytest needed):
    python tests/test_fusion_lab.py
"""
import json
import os
import sys
import tempfile

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from train import fusion_lab


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def synthetic(seed, size=1500):
    rng = np.random.default_rng(seed)
    labels = rng.integers(0, 2, size=size).astype(np.int8)
    strong = labels * 5.0 + rng.normal(0.0, 1.0, size=size)
    medium = labels * 2.0 + rng.normal(0.0, 1.0, size=size)
    noise = rng.normal(0.0, 1.0, size=size)
    scores = np.column_stack([strong, medium, noise]).astype(np.float32)
    return labels, scores


def write_cache(path, models, labels, scores, filetypes):
    np.savez_compressed(
        path,
        models=np.asarray(models, dtype=np.str_),
        scores=scores,
        labels=labels,
        sample_ids=np.asarray(["s%06d" % index for index in range(len(labels))], dtype=np.str_),
        filetypes=np.asarray(filetypes, dtype=np.str_),
    )


def test_rank_metrics():
    labels = np.asarray([0, 0, 1, 1])
    check(fusion_lab.auc(labels, np.asarray([0.1, 0.2, 0.3, 0.4])) == 1.0,
          "a perfect ranking has AUC 1")
    check(fusion_lab.auc(labels, np.asarray([0.4, 0.3, 0.2, 0.1])) == 0.0,
          "a reversed ranking has AUC 0")
    check(fusion_lab.tpr_at_fpr(labels, np.asarray([0.1, 0.2, 0.3, 0.4]), 0.0) == 1.0,
          "a perfect ranking reaches TPR 1 before any false positive")


def test_threshold_respects_the_target():
    rng = np.random.default_rng(7)
    labels = rng.integers(0, 2, size=3000)
    scores = labels * 0.8 + rng.normal(0.0, 1.0, size=3000)
    threshold = fusion_lab.threshold_at_fpr(labels, scores, 0.01)
    metrics = fusion_lab.threshold_metrics(labels, scores, threshold)
    check(metrics["fpr"] <= 0.01 + 1e-12, "the calibration threshold stays under the target FPR")


def test_quantile_map_is_monotone_and_survives_a_constant_model():
    scores = np.asarray([0.1, 0.2, 0.3, 0.4, 0.5])
    mapping = fusion_lab.QuantileMap(scores)
    mapped = mapping(scores)
    check(np.all(np.diff(mapped) >= -1e-12), "the quantile map is monotone")
    constant = fusion_lab.QuantileMap(np.zeros(50))
    check(np.all(constant(np.asarray([0.0, 1.0])) == 0.0),
          "a constant model maps to a constant zero")


def test_production_weights_align_to_the_shared_models():
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "decision.json")
        json.dump({"weights": {"model_names": ["Strong", "Noise"],
                               "weights": [0.75, 0.25]}},
                  open(path, "w", encoding="utf-8"))
        weights = fusion_lab.production_weights(path, ["Noise", "Strong", "Absent"])
        check(abs(weights[0] - 0.25) < 1e-9, "the deployed weight follows the model name")
        check(abs(weights[1] - 0.75) < 1e-9, "the order of the shared list is respected")
        check(weights[2] == 0.0, "a model without a deployed weight gets zero")
        check(abs(weights.sum() - 1.0) < 1e-9, "the weights stay normalised")


def test_filter_months_keeps_only_the_requested_window():
    with tempfile.TemporaryDirectory() as folder:
        metadata = os.path.join(folder, "metadata.jsonl")
        with open(metadata, "w", encoding="utf-8") as handle:
            for index, month in enumerate(["2026-08", "2026-09", "2026-10"]):
                handle.write(json.dumps({"sha256": "s%d" % index, "month": month}) + "\n")
        cache = {"models": ["M"], "scores": np.zeros((3, 1)), "labels": np.zeros(3, dtype=np.int64),
                 "sample_ids": ["s0", "s1", "s2"], "filetypes": ["exe64"] * 3}
        kept = fusion_lab.filter_months(cache, metadata, ["2026-09", "2026-10"])
        check(kept["sample_ids"] == ["s1", "s2"], "only the requested months survive")
        check(kept["scores"].shape == (2, 1), "the score matrix follows the filter")


def test_end_to_end():
    with tempfile.TemporaryDirectory() as folder:
        calibration_labels, calibration_scores = synthetic(1)
        test_labels, test_scores = synthetic(2)
        types = ["exe64"] * 700 + ["dll32"] * 800
        calibration = os.path.join(folder, "calibration.npz")
        test = os.path.join(folder, "test.npz")
        write_cache(calibration, ["Strong", "Medium", "Noise"],
                    calibration_labels, calibration_scores, types)
        write_cache(test, ["Strong", "Medium", "Noise"], test_labels, test_scores, types)
        output = os.path.join(folder, "fusion.json")
        code = fusion_lab.main([
            "--calibration", calibration, "--test", test,
            "--targets", "0.001,0.01", "--top-k", "1,2", "--out-json", output,
        ])
        check(code == 0, "the laboratory runs end to end")
        payload = json.load(open(output, encoding="utf-8"))
        check(len(payload["rows"]) > 0, "the report carries rows")
        best = max(payload["rows"], key=lambda row: row["tpr_at_fpr_0.001"])
        check(best["tpr_at_fpr_0.001"] > 0.5,
              "a separable synthetic set reaches a usable low-FPR TPR")
        check(payload["models"] == ["Strong", "Medium", "Noise"],
              "the shared model list is preserved")


def main():
    test_rank_metrics()
    test_threshold_respects_the_target()
    test_quantile_map_is_monotone_and_survives_a_constant_model()
    test_production_weights_align_to_the_shared_models()
    test_filter_months_keeps_only_the_requested_window()
    test_end_to_end()
    print("all fusion laboratory tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
