# -*- coding: utf-8 -*-
"""Frozen fusion rule for the model scores, as a separate contract.

The decision policy (``decision-policy-v1``) is frozen at seven keys and its
weighted mean is the shipped behaviour.  The 2026-11 experiment showed that a
flat weighted mean flattens the tail: TPR at a false positive rate of 1e-3 is
0.0765, while a per-model quantile map plus the mean of the five best models
and a logistic stacker reaches 0.1559 on a held-out half of the test role.

This module keeps that rule in its own ``fusion-policy-v1`` / ``fusion-policy-v2``
document so the decision policy stays untouched.  Everything the rule needs
(quantile knots, the top model list, the stacker parameters, the threshold) is
fitted on the calibration role and frozen here; applying it to a single sample
is a closed form, no batch-wide ranking and no test data.

Version 2 adds a dependency-free tree-ensemble stacker (exported from scikit-
learn's HistGradientBoostingClassifier) evaluated directly with NumPy.  Version
1 documents remain fully supported with the original linear stacker.

Applying the rule:

1. map every model score through its calibration quantile knots -> [0, 1];
2. ``top_mean`` = mean of the mapped scores of the top models;
3. ``stack`` = sigmoid(intercept + sum(coef_j * mapped_j));
4. ``fused`` = (1 - blend) * stack + blend * top_mean;
5. decide with ``fused > threshold``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import math

import numpy as np

SCHEMA = "fusion-policy-v1"
SCHEMA_V2 = "fusion-policy-v2"
LINEAR_STACKER = "linear"
TREE_STACKER = "hist_gradient_boosting"
TREE_STACKER_ALIASES = {TREE_STACKER, "tree_ensemble"}


class FusionError(ValueError):
    """The fusion document is malformed or does not match the model set."""


def _finite(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


@dataclass(frozen=True)
class FusionPolicy:
    model_names: tuple
    top_models: tuple
    knots: dict = field(repr=False, compare=False)
    coefficients: np.ndarray = field(repr=False, compare=False)
    intercept: float
    blend: float
    threshold: float
    fingerprint: str
    _raw: bytes = field(repr=False, compare=False)
    stacker_type: str = LINEAR_STACKER
    baseline: float = 0.0
    trees: tuple = field(default=(), repr=False, compare=False)
    fallback_threshold: float | None = None

    @classmethod
    def from_document(cls, document):
        if not isinstance(document, dict) or document.get("schema") not in {SCHEMA, SCHEMA_V2}:
            raise FusionError("fusion-policy-v1 or fusion-policy-v2 schema required")
        try:
            raw = json.dumps(document, sort_keys=True, separators=(",", ":"),
                             allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as error:
            raise FusionError("finite JSON fusion policy required") from error
        names = document.get("model_names")
        tops = document.get("top_models")
        if (not isinstance(names, list) or not names or len(set(names)) != len(names)
                or any(not isinstance(name, str) or not name for name in names)):
            raise FusionError("explicit unique model names required")
        if (not isinstance(tops, list) or not tops or len(set(tops)) != len(tops)
                or any(name not in names for name in tops)):
            raise FusionError("top_models must be a non-empty subset of model_names")
        knots = document.get("knots")
        if not isinstance(knots, dict) or set(knots) != set(names):
            raise FusionError("one quantile map per model required")
        clean = {}
        for name in names:
            entry = knots[name]
            if not isinstance(entry, dict) or set(entry) != {"x", "y"}:
                raise FusionError("quantile map needs x and y: " + name)
            x = np.asarray(entry["x"], dtype=np.float64)
            y = np.asarray(entry["y"], dtype=np.float64)
            if (x.ndim != 1 or y.ndim != 1 or len(x) != len(y) or len(x) < 2
                    or not np.isfinite(x).all() or not np.isfinite(y).all()
                    or np.any(np.diff(x) < 0) or np.any(np.diff(y) < 0)):
                raise FusionError("monotone finite quantile map required: " + name)
            clean[name] = (x, y)
        stacker = document.get("stacker")
        if not isinstance(stacker, dict):
            raise FusionError("stacker object required")
        stacker_type = LINEAR_STACKER
        baseline = 0.0
        trees = ()
        if document.get("schema") == SCHEMA_V2 and stacker.get("type") in TREE_STACKER_ALIASES:
            if set(stacker) != {"type", "baseline", "trees"}:
                raise FusionError("tree stacker needs type, baseline and trees")
            if not _finite(stacker["baseline"]):
                raise FusionError("finite tree-stacker baseline required")
            baseline = float(stacker["baseline"])
            raw_trees = stacker["trees"]
            if not isinstance(raw_trees, list) or not raw_trees:
                raise FusionError("nonempty tree list required")
            parsed = []
            for tree in raw_trees:
                if not isinstance(tree, dict) or set(tree) != {"feature", "threshold", "left", "right", "value"}:
                    raise FusionError("each tree needs feature/threshold/left/right/value")
                try:
                    feature = np.asarray(tree["feature"], dtype=np.int64)
                    threshold = np.asarray(tree["threshold"], dtype=np.float64)
                    left = np.asarray(tree["left"], dtype=np.int64)
                    right = np.asarray(tree["right"], dtype=np.int64)
                    value = np.asarray(tree["value"], dtype=np.float64)
                except (TypeError, ValueError) as error:
                    raise FusionError("tree arrays must be numeric") from error
                if (feature.ndim != 1 or len(feature) == 0
                        or any(array.shape != feature.shape for array in (threshold, left, right, value))
                        or not np.isfinite(threshold).all() or not np.isfinite(value).all()):
                    raise FusionError("aligned finite tree arrays required")
                if np.any(feature < -1) or np.any(feature >= len(names)):
                    raise FusionError("tree feature index out of range")
                internal = feature >= 0
                if not np.any(~internal):
                    raise FusionError("tree has no leaf node")
                if internal.any() and (
                        np.any(left[internal] < 0) or np.any(right[internal] < 0)
                        or np.any(left[internal] >= len(feature))
                        or np.any(right[internal] >= len(feature))):
                    raise FusionError("tree child index out of range")
                arrays = []
                for array in (feature.astype(np.int32), threshold.astype(np.float64),
                              left.astype(np.int32), right.astype(np.int32), value.astype(np.float64)):
                    array.setflags(write=False)
                    arrays.append(array)
                parsed.append(tuple(arrays))
            stacker_type = TREE_STACKER
            trees = tuple(parsed)
            coefficients = np.zeros(len(names), dtype=np.float64)
            coefficients.setflags(write=False)
            intercept = 0.0
        else:
            expected_keys = ({"type", "coefficients", "intercept"}
                             if document.get("schema") == SCHEMA_V2 else {"coefficients", "intercept"})
            if set(stacker) != expected_keys:
                raise FusionError("stacker coefficients and intercept required")
            coefficients = np.asarray(stacker["coefficients"], dtype=np.float64)
            if (coefficients.shape != (len(names),) or not np.isfinite(coefficients).all()
                    or not _finite(stacker["intercept"])):
                raise FusionError("one finite stacker coefficient per model required")
            intercept = float(stacker["intercept"])
        blend = document.get("blend")
        threshold = document.get("threshold")
        if not _finite(blend) or not 0 <= blend <= 1:
            raise FusionError("blend must be within [0, 1]")
        if not _finite(threshold) or not 0 < threshold < 1:
            raise FusionError("threshold must be within (0, 1)")
        fallback_threshold = document.get("fallback_threshold")
        if fallback_threshold is not None:
            if not _finite(fallback_threshold) or not 0 < fallback_threshold < 1:
                raise FusionError("fallback_threshold must be within (0, 1)")
            fallback_threshold = float(fallback_threshold)
        return cls(
            tuple(names), tuple(tops), clean, coefficients,
            intercept, float(blend), float(threshold),
            hashlib.sha256(raw).hexdigest(), raw,
            stacker_type=stacker_type, baseline=baseline, trees=trees,
            fallback_threshold=fallback_threshold,
        )

    @property
    def document(self):
        return json.loads(self._raw)

    def mapped(self, scores, model_names):
        """Quantile-map a (rows, models) probability matrix into [0, 1]."""
        scores = np.asarray(scores, dtype=np.float64)
        columns = list(model_names)
        if scores.ndim != 2 or scores.shape[1] != len(columns):
            raise FusionError("score matrix is not aligned with the model names")
        if not np.isfinite(scores).all() or np.any(scores < 0) or np.any(scores > 1):
            raise FusionError("finite probabilities required")
        missing = [name for name in self.model_names if name not in columns]
        if missing:
            raise FusionError("fusion needs every model: " + ", ".join(missing))
        lookup = {name: index for index, name in enumerate(columns)}
        mapped = np.zeros((scores.shape[0], len(self.model_names)), np.float64)
        for j, name in enumerate(self.model_names):
            x, y = self.knots[name]
            if x[-1] - x[0] <= 1e-12:
                continue
            mapped[:, j] = np.interp(scores[:, lookup[name]], x, y, left=0.0, right=1.0)
        return mapped

    def fuse(self, scores, model_names):
        """The fused score of every row; the same math for one row or many."""
        mapped = self.mapped(scores, model_names)
        if self.stacker_type == TREE_STACKER:
            stack = self._tree_stack(mapped)
        else:
            logit = mapped @ self.coefficients + self.intercept
            stack = 1.0 / (1.0 + np.exp(-np.clip(logit, -60.0, 60.0)))
        if self.blend <= 0.0:
            return stack
        order = {name: index for index, name in enumerate(self.model_names)}
        tops = [order[name] for name in self.top_models]
        top_mean = mapped[:, tops].mean(axis=1)
        return (1.0 - self.blend) * stack + self.blend * top_mean

    def _tree_stack(self, mapped):
        """Evaluate the exported tree ensemble without sklearn at runtime."""
        n_rows = mapped.shape[0]
        if n_rows == 1:
            row = mapped[0]
            raw = float(self.baseline)
            for feature, threshold, left, right, value in self.trees:
                node = 0
                while feature[node] >= 0:
                    node = int(left[node]) if row[feature[node]] <= threshold[node] else int(right[node])
                raw += float(value[node])
            raw = max(-60.0, min(60.0, raw))
            return np.asarray([1.0 / (1.0 + math.exp(-raw))], dtype=np.float64)
        raw = np.full(n_rows, self.baseline, dtype=np.float64)
        for feature, threshold, left, right, value in self.trees:
            node = np.zeros(n_rows, dtype=np.int32)
            active = np.ones(n_rows, dtype=bool)
            leaf_value = np.zeros(n_rows, dtype=np.float64)
            max_steps = len(feature) + 1
            steps = 0
            while active.any():
                if steps >= max_steps:
                    raise FusionError("malformed tree ensemble: non-terminating path")
                idx = np.flatnonzero(active)
                nd = node[idx]
                feat = feature[nd]
                is_leaf = feat < 0
                if is_leaf.any():
                    leaf_value[idx[is_leaf]] = value[nd[is_leaf]]
                    active[idx[is_leaf]] = False
                inner = ~is_leaf
                if inner.any():
                    a_idx = idx[inner]
                    a_nd = nd[inner]
                    go_left = mapped[a_idx, feature[a_nd]] <= threshold[a_nd]
                    node[a_idx] = np.where(go_left, left[a_nd], right[a_nd])
                steps += 1
            raw += leaf_value
        return 1.0 / (1.0 + np.exp(-np.clip(raw, -60.0, 60.0)))

    def decide(self, scores, model_names):
        fused = self.fuse(scores, model_names)
        return fused, fused > self.threshold


def load(path):
    with open(path, encoding="utf-8") as handle:
        return FusionPolicy.from_document(json.load(handle))
