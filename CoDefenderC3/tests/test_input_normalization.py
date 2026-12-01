# -*- coding: utf-8 -*-
"""Regression test for the per-view input standardisation.

The 2026 retrain left eight models at an AUC of about 0.5 because some
frozen views carry values that span many orders of magnitude (the PE
structure view reaches 1e19).  The scaler is fitted on the train split and
travels inside the input contract, so the training side and the serving side
apply the same transform.

Run (no pytest needed):
    python tests/test_input_normalization.py
"""
import base64
import json
import os
import sys

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from models.input_contract import ModelInputContract


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def feature_contract():
    """A minimal frozen feature contract with one float and one token view."""
    return {
        "schema_version": "retrain-features-v1",
        "backend": {"name": "smda", "version": "4.3.10",
                    "config": {"hard_timeout_seconds": 600, "analysis_timeout_seconds": 600,
                               "disassembler": "intel", "api_name_style": "raw"}},
        "extractor": {"revision": "0" * 64,
                      "packages": {"python": "3.11.17", "numpy": "2.2.6", "smda": "4.3.10"}},
        "features": {"F01": {"shape": [4], "dtype": "<f4"},
                     "T01": {"shape": [3], "dtype": "<i4"}},
        "views": {"V_float": {"dtype": "<f4", "features": ["F01"], "length": None,
                              "masked_features": []},
                  "V_token": {"dtype": "<i4", "features": ["T01"], "length": None,
                              "masked_features": []}},
    }


def build_contract():
    identity = {"module": "models.M", "class_name": "M",
                "source": "models/M.py", "source_sha256": "0" * 64}
    document = {
        "schema_version": "model-input-contract-v1",
        "feature_contract": feature_contract(),
        "model_names": ["M_float", "M_token"],
        "models": {
            "M_float": {"view": "V_float", "engine": "pytorch",
                        "constructor": {"input_dim": 4},
                        "class_identity": identity,
                        "tensor_dtype": "float32", "output": "probability_1",
                        "output_container": "first_if_tuple"},
            "M_token": {"view": "V_token", "engine": "pytorch",
                        "constructor": {"input_dim": 3},
                        "class_identity": identity,
                        "tensor_dtype": "int64", "output": "probability_1",
                        "output_container": "first_if_tuple"},
        },
        "packages": {"python": "3.11.17", "numpy": "2.2.6", "torch": "2.6.0"},
        "implementation_revision": "0" * 64,
    }
    return ModelInputContract(document)


def main():
    contract = build_contract()
    raw = np.array([[1e19, 2e19, -1e19, 0.0],
                    [2e19, 1e19, -2e19, 1.0]], dtype=np.float32)
    tokens = np.array([[1, 2, 3], [4, 5, 6]], dtype=np.int32)

    plain = contract.prepare("M_float", raw, batch=True)
    check(np.array_equal(plain, raw), "an unstandardised view is passed through unchanged")
    check(np.array_equal(contract.prepare("M_token", tokens, batch=True), tokens),
          "a token view is never rescaled")

    mean = raw.astype(np.float64).mean(axis=0)
    scale = raw.astype(np.float64).std(axis=0)
    normalization = {"V_float": {
        "count": int(raw.shape[0]),
        "mean": base64.b64encode(mean.astype(np.float32).tobytes()).decode("ascii"),
        "scale": base64.b64encode(scale.astype(np.float32).tobytes()).decode("ascii"),
        "clip": 10.0}}
    scaled = contract.with_normalization(normalization)
    check(scaled.fingerprint != contract.fingerprint,
          "the scaler changes the contract fingerprint")
    check(scaled.normalizer("V_float") is not None,
          "the scaler travels with the contract")
    check(scaled.normalizer("V_token") is None,
          "the token view stays unstandardised")
    values = scaled.prepare("M_float", raw, batch=True)
    check(np.isfinite(values).all(), "the standardised view is finite")
    check(float(np.abs(values).max()) < 10.0,
          "the standardised view has a sane magnitude")
    expected = np.clip((raw.astype(np.float64) - mean) / scale, -10.0, 10.0)
    check(np.allclose(values, expected, rtol=1e-5, atol=1e-4),
          "the standardised view is clip((x - mean) / scale, -10, 10)")
    check(float(np.abs(values).max()) <= 10.0 + 1e-6,
          "the standardised view is bounded by the clip")
    check(np.array_equal(scaled.prepare("M_token", tokens, batch=True), tokens),
          "the token view is still untouched after the scaler was attached")

    broken = [
        {"count": 0, "mean": normalization["V_float"]["mean"],
         "scale": normalization["V_float"]["scale"], "clip": 10.0},
        {"count": 2, "mean": base64.b64encode(b"abc").decode("ascii"),
         "scale": normalization["V_float"]["scale"], "clip": 10.0},
        {"count": 2, "mean": normalization["V_float"]["mean"],
         "scale": base64.b64encode(b"\x00\x00\x00\x00").decode("ascii"), "clip": 10.0},
        {"count": 2, "mean": normalization["V_float"]["mean"],
         "scale": normalization["V_float"]["scale"], "clip": 0.0},
    ]
    for entry in broken:
        rejected = False
        try:
            contract.with_normalization({"V_float": entry})
        except Exception:
            rejected = True
        check(rejected, "a broken scaler is rejected: %s" % sorted(entry))
    check(scaled.normalizer("V_float") is not None,
          "the rejected scalers did not change the original contract")

    raw_document = json.loads(json.dumps(scaled.document))
    check(ModelInputContract(raw_document).fingerprint == scaled.fingerprint,
          "the contract with a scaler round-trips unchanged")
    print("\nAll input normalisation checks passed.")
    return 0


def test_input_normalization():
    """pytest entry point: the same assertions as the standalone script."""
    assert main() == 0


if __name__ == "__main__":
    sys.exit(main())
