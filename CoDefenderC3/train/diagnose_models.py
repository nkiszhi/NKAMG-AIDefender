# -*- coding: utf-8 -*-
"""Diagnose why a trained model does not learn.

The retrain left eight models at an AUC of about 0.5 that call everything
malicious at the decision threshold.  Before retraining anything it is worth
knowing whether a model

* outputs a constant (the loss never went down), or
* reads a view whose features are all zero (a feature-contract mismatch).

This tool answers both questions from the published artefacts alone: it
restores every checkpoint, scores the model_val role and reports the spread of
the predictions, and it reports the non-zero rate of every view (and of every
feature inside it).

Usage:
    python -B -X utf8 train/diagnose_models.py \
        --dataset /data/v9 --feature-contract /cache/v9_full/feature_contract.json \
        --split-cache-dir /cache/v9_full --run-dir /runs --run-id 2026-full-gpu \
        --role model_val --report-out /runs/2026-full-gpu/diagnosis_model_val.json
"""
from __future__ import annotations

import argparse
import json
import pickle
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from train.retrain_loader import RetrainSplitLoader
from train.retrain_run import EnsembleTrainingBackend
from train.retrain_selection import auc


def published_matrix(loader, role):
    """The matrix generation that belongs to the current dataset and to this role.

    Several generations exist per role: the mini runs left small ones, and
    every role was written twice with a different view order (the matrix
    builder asks for the contract order, the training run for the order in
    which the models first appear).  The right one is the generation whose
    member list is exactly the role's current member list.
    """
    folder = loader.cache_dir / "matrices"
    expected = list(loader.split_ids(role))
    for candidate in sorted(folder.glob("*")):
        pointer_path = candidate / "current.json"
        if not pointer_path.exists():
            continue
        pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
        identity = pointer.get("identity", {})
        if identity.get("split") != role:
            continue
        members = [m["sample_id"] for m in identity.get("members", [])]
        if members != expected:
            continue
        generation = candidate / pointer["generation"]
        if generation.exists():
            return pointer, generation
    return None, None


def matrix_view_order(pointer):
    """The view order the matrix files were written in.

    ``build_matrices.py`` asks the loader for the contract's view order while
    the training run asks for the order in which the models first appear, so
    the file index of a view has to come from the published identity and not
    from the caller's own list.
    """
    return list(pointer["identity"]["ordered_views"])


def view_profile(contract, name, array):
    """Non-zero rate and spread of a view, and of every feature inside it."""
    spec = contract.view_spec(name)
    profile = {"dimension": int(array.shape[1]), "dtype": str(array.dtype)}
    flat = np.asarray(array)
    profile["nonzero_rate"] = float(np.count_nonzero(flat)) / float(max(flat.size, 1))
    profile["min"] = float(flat.min()) if flat.size else 0.0
    profile["max"] = float(flat.max()) if flat.size else 0.0
    profile["std"] = float(flat.std()) if flat.size else 0.0
    features = {}
    offset = 0
    for fid in spec["features"]:
        size = int(np.prod(contract.document["features"][fid]["shape"], dtype=object))
        size = min(size, int(array.shape[1]) - offset)
        if size <= 0:
            break
        part = flat[:, offset:offset + size]
        features[fid] = {
            "nonzero_rate": float(np.count_nonzero(part)) / float(max(part.size, 1)),
            "std": float(part.std()) if part.size else 0.0,
            "mean": float(part.mean()) if part.size else 0.0,
        }
        offset += size
    profile["features"] = features
    return profile


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--feature-contract", required=True, type=Path)
    parser.add_argument("--split-cache-dir", required=True, type=Path)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--role", default="model_val")
    parser.add_argument("--baseline", default="")
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--limit", type=int, default=0, help="0 = all rows")
    parser.add_argument("--report-out", default="")
    args = parser.parse_args(argv)

    run_dir = (args.run_dir / args.run_id).resolve()
    bundle = pickle.load(open(run_dir / "trained_models.pkl", "rb"))
    decision = bundle["decision_candidate"]
    names = list(decision["weights"]["model_names"])
    progress = json.load(open(run_dir / "progress.json"))
    infos = dict((name, progress["models"][name]["info"]) for name in names)

    loader = RetrainSplitLoader(args.dataset, contract=args.feature_contract,
                                cache_dir=args.split_cache_dir)
    loader.load()
    baseline = args.baseline or str(Path(__file__).resolve().parents[1] / "ensemble.pkl")
    backend = EnsembleTrainingBackend(baseline, loader.contract)
    backend.model_specs(names)
    # The run carries its own input contract (including the view scaler that
    # was fitted on the train split); the scoring has to use that one and not
    # a freshly built contract, or the models would see the raw views.
    document = bundle.get("input_contract")
    if isinstance(document, dict):
        contract = ModelInputContract(document)
        contract.validate_runtime()
        backend.input_contract = contract
    models = dict((name, backend.restore(name, bundle["trained_models"][name], infos[name]))
                  for name in names)
    if args.device == "cuda":
        import torch
        if torch.cuda.is_available():
            for name in names:
                if hasattr(models[name], "to"):
                    models[name] = models[name].to("cuda")

    pointer, generation = published_matrix(loader, args.role)
    if generation is None:
        raise SystemExit("[X] no published matrix for role " + args.role)
    matrix_views = matrix_view_order(pointer)
    views = list(dict.fromkeys(spec["view"] for spec in backend.specs.values()))
    total = len(np.load(generation / "labels.npy", mmap_mode="r"))
    limit = min(args.limit, total) if args.limit else total

    class Batch(object):
        pass

    batch = Batch()
    batch.labels = np.asarray(np.load(generation / "labels.npy", mmap_mode="r")[:limit])
    batch.sample_ids = np.asarray(np.load(generation / "sample_ids.npy", mmap_mode="r")[:limit])

    report = {"schema": "retrain-model-diagnosis-v1", "run_id": args.run_id,
              "role": args.role, "samples": int(limit), "population": int(total),
              "threshold": decision["threshold"]["selected"]["threshold"],
              "views": {}, "models": {}}

    groups = {}
    for name in names:
        groups.setdefault(backend.specs[name]["view"], []).append(name)
    for view in views:
        members = groups.get(view, [])
        if not members:
            continue
        array = np.load(generation / ("v%03d.npy" % matrix_views.index(view)), mmap_mode="r")[:limit]
        report["views"][view] = view_profile(loader.contract, view, array)
        batch.views = {view: array}
        for name in members:
            reply = backend.predict(name, models[name], batch)
            scores = np.asarray(reply["scores"], dtype=np.float64).reshape(-1)
            info = infos[name]
            entry = {
                "view": view,
                "score_min": float(scores.min()),
                "score_max": float(scores.max()),
                "score_std": float(scores.std()),
                "constant_output": bool(scores.std() < 1e-9),
                "called_malicious_rate": float(np.mean(scores > report["threshold"])),
                "validation_loss": info.get("best_val"),
                "epochs_run": info.get("epochs_run"),
            }
            try:
                entry["auc"] = auc(batch.labels, scores)
            except Exception as error:
                entry["auc"] = None
                entry["auc_error"] = str(error)
            report["models"][name] = entry
            print("  %-20s auc=%s std=%.4f called_malicious=%.2f"
                  % (name, ("%.4f" % entry["auc"]) if entry["auc"] is not None else "n/a",
                     entry["score_std"], entry["called_malicious_rate"]), flush=True)
        batch.views = {}
        del array

    if args.report_out:
        Path(args.report_out).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                          encoding="utf-8")
        print("report: %s" % args.report_out)
    dead = sorted(name for name, entry in report["models"].items()
                  if entry.get("auc") is not None and entry["auc"] < 0.6)
    print("suspect models (auc<0.6): %s" % ", ".join(dead))
    return 0


if __name__ == "__main__":
    sys.exit(main())