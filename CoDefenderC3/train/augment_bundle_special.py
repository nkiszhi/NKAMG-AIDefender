# -*- coding: utf-8 -*-
"""Add a special pipeline model (MalGraph) to a trained retrain bundle.

The p10 bundle carries 32 view-based models.  MalGraph is not one of them:
it reads the CFG/FCG graph that its own pipeline produces, so it has no
feature view and no constructor.  This tool adds it as a *special* slot:

* the input contract gains one ``engine: "special"`` spec, so the ordered
  allowlist (and therefore the score matrix and the fusion policy) carries
  the model;
* the bundle carries the pipeline descriptor (checkpoint, vocabulary,
  parameters and their digests) instead of a weight tensor -- the serving
  runtime loads those files;
* the decision policy gains the same ordered allowlist, with a zero weight:
  the special model contributes through the frozen fusion rule, not through
  the weighted mean, so the weighted-mean behaviour is unchanged.

The weights of the 32 view-based models are not touched.

Usage:
    python -B -X utf8 train/augment_bundle_special.py \
        --bundle runs/<run>/trained_models.pkl \
        --out runs/<run>/trained_models_mg.pkl \
        --name MalGraph --pipeline malgraph \
        --checkpoint /app/published_model/malgraph/best_checkpoint.pt \
        --vocab /app/published_model/malgraph/train_external_function_name_vocab.jsonl \
        --params-json '{"gnn_type": "graphsage", ...}'
"""
import argparse
import hashlib
import json
import pickle
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.decision_policy import DecisionPolicy
from models.input_contract import ModelInputContract


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def augment(bundle, name, pipeline, descriptor):
    if not isinstance(bundle, dict) or "input_contract" not in bundle:
        raise SystemExit("[X] not a retrain bundle")
    contract = dict(bundle["input_contract"])
    names = list(contract["model_names"])
    if name in names:
        raise SystemExit("[X] the bundle already carries " + name)
    models = dict(contract["models"])
    models[name] = {"engine": "special", "pipeline": pipeline,
                    "output": "probability_1", "output_container": "first_if_tuple"}
    contract["model_names"] = names + [name]
    contract["models"] = models

    trained = dict(bundle.get("trained_models") or {})
    if set(trained) != set(names):
        raise SystemExit("[X] trained model slots do not match the contract")
    trained[name] = descriptor

    specs = dict(bundle.get("model_specs") or {})
    specs[name] = {"view": None, "engine": "special", "pipeline": pipeline,
                   "kwargs": {}, "checkpoint": descriptor["checkpoint"],
                   "vocab": descriptor["vocab"]}

    decision = dict(bundle["decision_candidate"])
    policy = dict(decision["decision_policy"])
    if list(policy["model_names"]) != names:
        raise SystemExit("[X] the decision policy allowlist differs from the contract")
    policy["model_names"] = names + [name]
    policy["weights"] = list(policy["weights"]) + [0.0]
    decision["decision_policy"] = policy
    decision["weights"] = list(policy["weights"])
    decision["policy_fingerprint"] = DecisionPolicy(policy).fingerprint

    bundle = dict(bundle)
    bundle["input_contract"] = contract
    bundle["trained_models"] = trained
    bundle["model_specs"] = specs
    bundle["decision_candidate"] = decision
    # The contract fingerprint changes with the allowlist; the republish tool
    # rewrites the implementation revision and validates the runtime.
    validated = ModelInputContract(contract)
    bundle["input_fingerprint"] = validated.fingerprint
    decision["input_contract"] = contract
    decision["input_fingerprint"] = validated.fingerprint
    bundle["decision_candidate"] = decision
    return bundle


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--name", default="MalGraph")
    parser.add_argument("--pipeline", default="malgraph")
    parser.add_argument("--checkpoint", required=True, type=Path)
    parser.add_argument("--vocab", required=True, type=Path)
    parser.add_argument("--params-json", default="{}")
    parser.add_argument("--max-vocab-size", type=int, default=1000)
    parser.add_argument("--device", default="cuda")
    args = parser.parse_args(argv)

    params = json.loads(args.params_json)
    descriptor = {
        "kind": "special-pipeline",
        "pipeline": args.pipeline,
        "checkpoint": str(args.checkpoint),
        "checkpoint_sha256": file_sha256(args.checkpoint),
        "vocab": str(args.vocab),
        "vocab_sha256": file_sha256(args.vocab),
        "params": params,
        "max_vocab_size": int(args.max_vocab_size),
        "device": args.device,
    }
    with args.bundle.open("rb") as handle:
        bundle = pickle.load(handle)
    bundle = augment(bundle, args.name, args.pipeline, descriptor)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("wb") as handle:
        pickle.dump(bundle, handle, protocol=pickle.HIGHEST_PROTOCOL)
    contract = bundle["input_contract"]
    print("bundle: %s (%.1f MB)" % (args.out, args.out.stat().st_size / 1e6))
    print("model slots: %d (special: %s)" % (len(contract["model_names"]), args.name))
    print("checkpoint: %s (%s)" % (descriptor["checkpoint"], descriptor["checkpoint_sha256"][:16]))
    print("vocab: %s (%s)" % (descriptor["vocab"], descriptor["vocab_sha256"][:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
