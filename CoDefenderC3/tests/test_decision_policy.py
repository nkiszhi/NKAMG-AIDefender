# -*- coding: utf-8 -*-
"""Decision policy regression tests (strict upstream contract).

The decision math lives in ``engine/decision_policy.py`` (schema
``decision-policy-v1``).  These tests pin the behaviour that matters:

* the configured weights are applied (the review's minimal case: weights
  [0.9, 0.1] over scores [0.9, 0.1] must give 0.82, not the 0.5 an
  equal-weight mean gives)
* a model that did not answer never casts a vote - the 0.5 placeholder must
  not be mistaken for a score
* a row without a voter is undecidable, never benign
* the document is strict: weights must be normalised, the comparator is always
  strict_gt, the calibrator is explicit
* the online path uses the same policy as the offline path

Run (no pytest needed):
    python tests/test_decision_policy.py
"""
import os
import shutil
import sys
import tempfile
import unittest
from collections import OrderedDict
from types import SimpleNamespace

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.decision_policy import (DecisionPolicy, DecisionUnavailable,
                                     PolicyError, SCHEMA, build_bundle)

#: Older names kept so the test can spell the semantics the way it reads.
DecisionPolicyError = PolicyError
UNDETERMINED = -1
MALICIOUS = 1
BENIGN = 0


def policy_for(weights=None, allowlist=None, threshold=0.5, names=("A", "B"),
               missing_model_policy="renormalize"):
    bundle = build_bundle(model_names=list(names),
                          weights=weights if weights is not None
                          else {n: 1.0 for n in names},
                          model_allowlist=list(allowlist) if allowlist else list(names),
                          threshold=threshold,
                          missing_model_policy=missing_model_policy)
    return DecisionPolicy(bundle)


def evaluate(policy, scores, statuses=None, names=("A", "B")):
    matrix = np.asarray(scores, dtype=np.float64).reshape(1, -1)
    if statuses is None:
        status_matrix = np.full((1, len(names)), "ok", dtype="U16")
    else:
        status_matrix = np.asarray(statuses, dtype="U16").reshape(1, len(names))
    return policy.evaluate(matrix, model_names=list(names), statuses=status_matrix)


class PolicyTests(unittest.TestCase):
    def test_weights_are_applied(self):
        result = evaluate(policy_for({"A": 0.9, "B": 0.1}), [0.9, 0.1])
        self.assertAlmostEqual(float(result.scores[0]), 0.82, places=6)
        self.assertEqual(result.predictions[0], 1)
        self.assertEqual(result.rows[0]["aggregated_models"], ["A", "B"])
        self.assertAlmostEqual(result.rows[0]["effective_weights"]["A"], 0.9, places=6)

    def test_equal_weight_fallback_matches_old_mean(self):
        result = evaluate(policy_for({"A": 0.5, "B": 0.5}), [0.9, 0.1])
        self.assertAlmostEqual(float(result.scores[0]), 0.5, places=6)

    def test_legacy_without_bundle_keeps_equal_weight_mean(self):
        from engine.decision_policy import for_ensemble
        ensemble = SimpleNamespace(_model_names=["A", "B"], _weights=None,
                                   _decision_policy=None)
        policy = for_ensemble(ensemble)
        result = evaluate(policy, [0.9, 0.1])
        self.assertAlmostEqual(float(result.scores[0]), 0.5, places=6)

    def test_document_is_strict(self):
        # weights must be normalised: 0.9 + 0.2 != 1
        with self.assertRaises(DecisionPolicyError):
            DecisionPolicy({"schema_version": SCHEMA, "model_names": ["A", "B"],
                            "weights": [0.9, 0.2], "threshold": 0.5,
                            "comparator": "strict_gt",
                            "calibrator": {"method": "identity"},
                            "missing_model_policy": "renormalize"})
        # only strict_gt is accepted
        with self.assertRaises(DecisionPolicyError):
            DecisionPolicy({"schema_version": SCHEMA, "model_names": ["A", "B"],
                            "weights": [0.9, 0.1], "threshold": 0.5,
                            "comparator": ">=",
                            "calibrator": {"method": "identity"},
                            "missing_model_policy": "renormalize"})
        # an unknown model in the weights is rejected
        with self.assertRaises(DecisionPolicyError):
            policy_for({"Z": 1.0}, names=("A", "B"))
        # a negative weight is rejected
        with self.assertRaises(DecisionPolicyError):
            policy_for({"A": -0.1, "B": 1.0})

    def test_threshold_comes_from_bundle(self):
        policy = policy_for(threshold=0.9)
        self.assertEqual(evaluate(policy, [0.95, 0.90]).predictions[0], 1)
        policy = policy_for(threshold=0.99)
        self.assertEqual(evaluate(policy, [0.95, 0.90]).predictions[0], 0)

    def test_allowlist_excludes_models(self):
        policy = policy_for({"A": 0.9, "B": 0.1}, allowlist=["A"])
        result = evaluate(policy, [0.9, 0.1])
        self.assertEqual(result.rows[0]["aggregated_models"], ["A"])
        self.assertAlmostEqual(float(result.scores[0]), 0.9, places=6)

    def test_failed_model_is_not_a_zero_point_five_placeholder(self):
        policy = policy_for({"A": 0.9, "B": 0.1})
        result = evaluate(policy, [0.9, 0.1], statuses=[["ok", "error"]])
        # only A votes: 0.9, not (0.9 + 0.5) / 2 = 0.7
        self.assertAlmostEqual(float(result.scores[0]), 0.9, places=6)
        self.assertEqual(result.rows[0]["aggregated_models"], ["A"])
        self.assertEqual(result.rows[0]["excluded_models"]["B"], "error")

    def test_missing_model_policy_require_all_makes_a_row_undecidable(self):
        policy = policy_for({"A": 0.9, "B": 0.1},
                            missing_model_policy="require_all")
        result = evaluate(policy, [0.9, 0.1], statuses=[["ok", "error"]])
        self.assertEqual(result.rows[0]["status"], "undecidable")
        self.assertEqual(result.predictions[0], UNDETERMINED)
        with self.assertRaises(DecisionUnavailable):
            result.require_decidable()

    def test_renormalize_keeps_a_partial_row_decidable(self):
        policy = policy_for({"A": 0.9, "B": 0.1},
                            missing_model_policy="renormalize")
        result = evaluate(policy, [0.9, 0.1], statuses=[["ok", "error"]])
        self.assertEqual(result.rows[0]["status"], "ok")
        self.assertTrue(result.rows[0]["degraded"])
        self.assertAlmostEqual(result.rows[0]["coverage"], 0.5, places=6)
        self.assertAlmostEqual(float(result.scores[0]), 0.9, places=6)

    def test_non_finite_score_marked_ok_is_a_contract_violation(self):
        # 声明 ok 却给出非有限概率 = 契约违规，必须报错而不是静默跳过
        policy = policy_for({"A": 0.9, "B": 0.1})
        with self.assertRaises(DecisionPolicyError):
            evaluate(policy, [float("nan"), 0.4], statuses=[["ok", "ok"]])
        # 而模型没有出分（status != ok）时，它的占位值不参与投票
        result = evaluate(policy, [float("nan"), 0.4], statuses=[["error", "ok"]])
        self.assertEqual(result.rows[0]["aggregated_models"], ["B"])
        self.assertAlmostEqual(float(result.scores[0]), 0.4, places=6)

    def test_calibrator_is_monotone_and_keeps_ranking(self):
        policy = policy_for({"A": 0.9, "B": 0.1})
        document = dict(policy.document)
        document["calibrator"] = {"method": "platt_logit", "slope": 1.2,
                                  "intercept": 0.1, "epsilon": 1e-6}
        policy = DecisionPolicy(document)
        low = policy.calibrate(np.array([0.2]))[0]
        high = policy.calibrate(np.array([0.8]))[0]
        self.assertLess(low, high)
        samples = [0.05, 0.2, 0.4, 0.6, 0.8, 0.95]
        mapped = list(policy.calibrate(np.array(samples)))
        self.assertEqual(mapped, sorted(mapped))

    def test_bundle_survives_ensemble_round_trip(self):
        from models.ensemble import MultiModelEnsemble
        ens = MultiModelEnsemble(available_views=["V1_byte"])
        bundle = build_bundle(model_names=["MalConv", "MalConv2"],
                              weights={"MalConv": 0.7, "MalConv2": 0.3},
                              model_allowlist=["MalConv", "MalConv2"])
        ens.set_decision_bundle(bundle)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "ens.pkl")
            ens.save(path)
            loaded = MultiModelEnsemble.load(path)
        self.assertIsNotNone(loaded._decision_bundle)
        self.assertEqual(loaded._decision_bundle["schema_version"], SCHEMA)
        policy = loaded.decision_policy()
        self.assertEqual(sorted(policy.model_names), ["MalConv", "MalConv2"])
        result = evaluate(policy, [0.9, 0.1], names=("MalConv", "MalConv2"))
        self.assertAlmostEqual(float(result.scores[0]), 0.66, places=6)


class OnlinePathTests(unittest.TestCase):
    """The served path must use the same policy as the offline path."""

    def _fake_ensemble(self, bundle):
        ens = SimpleNamespace(
            view_groups=OrderedDict([("V1_byte", ["A", "B"])]),
            _model_names=["A", "B"],
            _models={"A": object(), "B": object()},
            _model_types={"A": "numpy", "B": "numpy"},
            _actual_kwargs={},
            _weights=None,
            _decision_policy=None,
            _decision_bundle=None,
        )
        if bundle is not None:
            ens._decision_bundle = bundle
            ens._decision_policy = DecisionPolicy(bundle)
        return ens

    def _core(self):
        return SimpleNamespace(compute_identifiers=lambda path: {},
                               torch=None,
                               _get_sdd_engine=lambda: None,
                               _expected_dim_for_model=lambda ens, name: None,
                               _coerce_row_dim=lambda row, expected: (row, None),
                               _input_dtype=lambda name: "float32")

    def _format(self, ens, per_model):
        from engine import prediction_policy as policy_module
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "x.exe")
            with open(path, "wb") as handle:
                handle.write(b"MZ")
            from unittest import mock
            with mock.patch("engine.packer_detector.detect_packer",
                            return_value={}):
                return policy_module._format_model_result(
                    self._core(), path, "x.exe", 2, ens, per_model,
                    lambda evidence, *_: {"ScanResult": {}, "evidence": evidence})

    def test_online_applies_bundle_weights(self):
        bundle = build_bundle(model_names=["A", "B"],
                              weights={"A": 0.9, "B": 0.1},
                              model_allowlist=["A", "B"], threshold=0.5)
        ens = self._fake_ensemble(bundle)
        per_model = [{"model": "A", "status": "ok", "score": 0.9},
                     {"model": "B", "status": "ok", "score": 0.1}]
        result = self._format(ens, per_model)
        stats = result["evidence"]["model_stats"]
        self.assertAlmostEqual(float(np.asarray(result["evidence"]["scores"])[0]),
                               0.82, places=5)
        self.assertEqual(stats["AggregationMethod"], "weighted_mean")
        self.assertEqual(stats["DecisionThreshold"], 0.5)
        self.assertEqual(stats["PolicyFingerprint"],
                         ens._decision_policy.fingerprint)
        self.assertEqual(stats["AggregatedModels"], ["A", "B"])

    def test_online_legacy_ensemble_keeps_old_mean(self):
        ens = self._fake_ensemble(None)
        per_model = [{"model": "A", "status": "ok", "score": 0.9},
                     {"model": "B", "status": "ok", "score": 0.1}]
        result = self._format(ens, per_model)
        stats = result["evidence"]["model_stats"]
        self.assertAlmostEqual(float(np.asarray(result["evidence"]["scores"])[0]),
                               0.5, places=5)
        self.assertEqual(stats["AggregationMethod"], "equal_weight_mean")


if __name__ == "__main__":
    unittest.main(verbosity=2)
