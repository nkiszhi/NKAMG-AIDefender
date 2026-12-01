# -*- coding: utf-8 -*-
"""Re-publish a retrain bundle with the current implementation revision.

``retrain-training-artifact-v2`` pins ``implementation_revision`` - a digest of
the eight files that define the input contract and the prediction pipeline.
Any later code change (even a CI fix in ``engine/app.py``) makes
``ModelInputContract.validate_runtime()`` reject the bundle.  This tool rewrites
that single field to the current revision after re-validating the contract, so
the trained weights can be served by the current code.

The weights are untouched; run it only when the changed files are known not to
alter feature preparation or model scoring (e.g. fusion loading, CI fixes).

    python -B -X utf8 train/republish_runtime_bundle.py \
        --bundle runs/<run>/trained_models.pkl \
        --out runs/<run>/trained_models_runtime.pkl
"""
import argparse
import pickle
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from models.input_contract import ModelInputContract, implementation_revision


def republish(bundle, revision):
    if not isinstance(bundle, dict) or "input_contract" not in bundle:
        raise SystemExit("[X] not a retrain bundle")
    document = dict(bundle["input_contract"])
    document["implementation_revision"] = revision
    contract = ModelInputContract(document)
    contract.validate_runtime()
    names = set(contract.model_names)
    if set(bundle.get("trained_models") or {}) != names:
        raise SystemExit("[X] model slots do not match the input contract")
    decision = bundle.get("decision_candidate")
    if not isinstance(decision, dict) or not isinstance(decision.get("decision_policy"), dict):
        raise SystemExit("[X] bundle carries no decision policy")
    if list(decision["decision_policy"].get("model_names") or []) != list(contract.model_names):
        raise SystemExit("[X] decision policy allowlist differs from the input contract")
    bundle = dict(bundle)
    bundle["input_contract"] = document
    bundle["input_fingerprint"] = contract.fingerprint
    decision = dict(decision)
    decision["input_contract"] = document
    decision["input_fingerprint"] = contract.fingerprint
    bundle["decision_candidate"] = decision
    return bundle, contract


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    with args.bundle.open("rb") as handle:
        bundle = pickle.load(handle)
    revision = implementation_revision()
    bundle, contract = republish(bundle, revision)
    with args.out.open("wb") as handle:
        pickle.dump(bundle, handle, protocol=pickle.HIGHEST_PROTOCOL)
    print("bundle: %s (%.1f MB)" % (args.out, args.out.stat().st_size / 1e6))
    print("models: %d" % len(contract.model_names))
    print("implementation_revision: %s" % revision)
    print("input_fingerprint: %s" % contract.fingerprint)
    print("deployable flag kept as: %s" % bundle.get("deployable"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
