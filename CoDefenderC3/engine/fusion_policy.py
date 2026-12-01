# -*- coding: utf-8 -*-
"""Frozen fusion rule for the model scores, as a separate contract.

The decision policy (``decision-policy-v1``) is frozen at seven keys and its
weighted mean is the shipped behaviour.  The 2026-11 experiment showed that a
flat weighted mean flattens the tail: TPR at a false positive rate of 1e-3 is
0.0765, while a per-model quantile map plus the mean of the five best models
and a logistic stacker reaches 0.1559 on a held-out half of the test role.

This module keeps that rule in its own ``fusion-policy-v1`` document so the
decision policy stays untouched.  Everything the rule needs (quantile knots,
the top model list, the stacker coefficients, the threshold) is fitted on the
calibration role and frozen here; applying it to a single sample is a closed
form, no batch-wide ranking and no test data.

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

    @classmethod
    def from_document(cls, document):
        if not isinstance(document, dict) or document.get("schema") != SCHEMA:
            raise FusionError("fusion-policy-v1 schema required")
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
        if not isinstance(stacker, dict) or set(stacker) != {"coefficients", "intercept"}:
            raise FusionError("stacker coefficients and intercept required")
        coefficients = np.asarray(stacker["coefficients"], dtype=np.float64)
        if (coefficients.shape != (len(names),) or not np.isfinite(coefficients).all()
                or not _finite(stacker["intercept"])):
            raise FusionError("one finite stacker coefficient per model required")
        blend = document.get("blend")
        threshold = document.get("threshold")
        if not _finite(blend) or not 0 <= blend <= 1:
            raise FusionError("blend must be within [0, 1]")
        if not _finite(threshold) or not 0 < threshold < 1:
            raise FusionError("threshold must be within (0, 1)")
        return cls(tuple(names), tuple(tops), clean, coefficients,
                   float(stacker["intercept"]), float(blend), float(threshold),
                   hashlib.sha256(raw).hexdigest(), raw)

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
        order = {name: index for index, name in enumerate(self.model_names)}
        tops = [order[name] for name in self.top_models]
        top_mean = mapped[:, tops].mean(axis=1)
        logit = mapped @ self.coefficients + self.intercept
        stack = 1.0 / (1.0 + np.exp(-np.clip(logit, -60.0, 60.0)))
        return (1.0 - self.blend) * stack + self.blend * top_mean

    def decide(self, scores, model_names):
        fused = self.fuse(scores, model_names)
        return fused, fused > self.threshold


def load(path):
    with open(path, encoding="utf-8") as handle:
        return FusionPolicy.from_document(json.load(handle))
