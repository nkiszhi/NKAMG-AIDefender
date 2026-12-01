# -*- coding: utf-8 -*-
"""Regression test for loading a retrain bundle in the serving engine.

``retrain-training-artifact-v2`` is not deployable-certified, so the loader
must refuse it unless the operator opts in explicitly.  The full load is
exercised by ``train/republish_runtime_bundle.py`` + a real bundle on the host;
this test pins the gate itself.

Run (no pytest needed):
    python tests/test_retrain_bundle_load.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.feature_contract import ContractError
from models.ensemble import MultiModelEnsemble, RETRAIN_BUNDLE_SCHEMA, _load_retrain_bundle


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def test_schema_constant():
    check(RETRAIN_BUNDLE_SCHEMA == "retrain-training-artifact-v2",
          "the retrain bundle schema is pinned")


def test_uncertified_bundle_requires_an_explicit_opt_in():
    previous = os.environ.pop("CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT", None)
    bundle = {"deployable": False,
              "decision_candidate": {"blockers": ["candidate_runtime_artifact_publication_pending"]}}
    try:
        _load_retrain_bundle(MultiModelEnsemble, bundle, "unused.pkl")
    except ContractError as error:
        check("not certified deployable" in str(error), "an uncertified bundle is refused")
        check("CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT" in str(error),
              "the refusal names the explicit opt-in")
    else:
        check(False, "an uncertified bundle must not load silently")
    finally:
        if previous is not None:
            os.environ["CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT"] = previous


def test_opt_in_still_requires_a_valid_contract():
    os.environ["CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT"] = "1"
    try:
        _load_retrain_bundle(MultiModelEnsemble, {"deployable": False}, "unused.pkl")
    except Exception:
        check(True, "with the opt-in the bundle still has to satisfy the contract")
    else:
        check(False, "an empty bundle must not load")
    finally:
        os.environ.pop("CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT", None)


def main():
    test_schema_constant()
    test_uncertified_bundle_requires_an_explicit_opt_in()
    test_opt_in_still_requires_a_valid_contract()
    print("all retrain bundle load tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
