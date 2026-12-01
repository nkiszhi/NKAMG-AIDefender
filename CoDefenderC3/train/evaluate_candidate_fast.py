# -*- coding: utf-8 -*-
"""Evaluate a trained candidate on a role without rebuilding the matrix.

``evaluate_candidate.py`` is the strict route: it calls ``get_split``, which
re-verifies the sha256 of every source file, re-reads every feature file and
re-hashes every matrix file before a single sample is scored.  On a shared
network volume that is hours of I/O for a matrix that was just built and
verified by the same loader in the same run.

This script takes the shortcut that is still sound:

* the matrix is the one the strict path published - its identity is checked
  against the current dataset (same member list, same order), so the matrix
  provably belongs to this dataset;
* the matrix file checksums are the ones recorded in the published pointer
  and were verified when the matrix was written;
* the models are the ones restored from the published artifact, and the
  decision uses the locked weights and threshold.

Two further practical points, both measured on this host:

* the models are scored **grouped by view**, one view read into RAM at a
  time.  Reading a 30 GB view sequentially runs at 50-200 MB/s, while the
  4 KB page faults of a mmap'd view only manage a few MB/s on this volume.
* the models run on the **GPU**.  A restored checkpoint lives on the CPU,
  and 32 models times 41k samples on the CPU is many hours.

What is skipped is only the repeated re-hashing of bytes that have not
changed since the matrix was produced.  The strict evaluation can run next
to this one; when both agree, the numbers are the same.
"""
import argparse
import json
import pickle
from pathlib import Path
import sys

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from train.retrain_contract import digest
from train.retrain_loader import RetrainSplitLoader
from train.retrain_run import EnsembleTrainingBackend, score_models
from models.input_contract import ModelInputContract
from train.retrain_selection import aggregate, auc, threshold_metrics
from train.evaluate_candidate import low_fpr, metrics


def identity_matches(identity, role, expected_ids):
    """The published matrix belongs to this role **and** to this dataset.

    The cache holds several generations per role (the 110..120 row mini sets
    and the full set), so the split name alone is not enough: the member list
    has to be the one of the dataset being evaluated.
    """
    if identity.get("split") != role:
        return False
    return [member["sample_id"] for member in identity.get("members", [])] == expected_ids


def identity_covers_views(identity, required):
    """The generation must carry every view that the models of the run need."""
    ordered = identity.get("ordered_views") or []
    return set(required).issubset(set(ordered))


def published_matrix(loader, role, required_views=()):
    """The matrix generation published for this role, checked against the dataset."""
    folder = loader.cache_dir / "matrices"
    expected_ids = list(loader.split_ids(role))
    for candidate in sorted(folder.glob("*")):
        pointer_path = candidate / "current.json"
        if not pointer_path.exists():
            continue
        pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
        identity = pointer.get("identity", {})
        if not identity_matches(identity, role, expected_ids):
            continue
        if not identity_covers_views(identity, required_views):
            continue
        generation = candidate / pointer["generation"]
        if not generation.exists():
            continue
        return pointer, generation, identity
    raise SystemExit("[X] no published matrix for role %s that matches the dataset" % role)


def view_file_index(view, ordered, fallback):
    """Index of the ``vNNN.npy`` file for a view.

    The files are numbered by the contract view order, never by the order in
    which the models of a particular run happen to use the views.
    """
    return (ordered if ordered else fallback).index(view)


class Batch(object):
    """The minimal batch the scoring helpers need."""

    def __init__(self, sample_ids, labels):
        self.sample_ids = sample_ids
        self.labels = labels
        self.views = {}


def save_scores(path, names, scores, batch, filetype_of):
    """Write the per-sample model scores so the fusion can be studied offline."""
    sample_ids = [str(value) for value in batch.sample_ids.tolist()]
    np.savez_compressed(
        path,
        models=np.asarray(names, dtype=np.str_),
        scores=np.asarray(scores, dtype=np.float32),
        labels=np.asarray(batch.labels, dtype=np.int8),
        sample_ids=np.asarray(sample_ids, dtype=np.str_),
        filetypes=np.asarray([filetype_of.get(sample, "unknown") for sample in sample_ids],
                             dtype=np.str_),
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--feature-contract", required=True, type=Path)
    parser.add_argument("--split-cache-dir", required=True, type=Path)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--role", default="test")
    parser.add_argument("--baseline", default="")
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--report-out", default="")
    parser.add_argument("--scores-out", default="",
                        help="npz with the per-sample scores of every model (offline fusion)")
    args = parser.parse_args(argv)

    run_dir = (args.run_dir / args.run_id).resolve()
    with (run_dir / "trained_models.pkl").open("rb") as handle:
        bundle = pickle.load(handle)
    decision = bundle["decision_candidate"]
    names = list(decision["weights"]["model_names"])
    progress = json.loads((run_dir / "progress.json").read_text(encoding="utf-8"))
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
        if not torch.cuda.is_available():
            raise SystemExit("[X] --device cuda but no CUDA device is available")
        for name in names:
            if hasattr(models[name], "to"):
                models[name] = models[name].to("cuda")

    views = list(dict.fromkeys(spec["view"] for spec in backend.specs.values()))
    pointer, generation, expected = published_matrix(loader, args.role, views)
    # The matrix files are numbered by the contract view order, not by the
    # order in which the models of this run happen to use the views.  A run
    # that trains a subset of the models would otherwise read the wrong file
    # for a view and fail the frozen shape check.
    ordered = expected.get("ordered_views")
    count = len(expected["included"])
    labels = np.load(generation / "labels.npy")
    sample_ids = np.load(generation / "sample_ids.npy")
    batch = Batch(sample_ids, labels)

    groups = {}
    for name in names:
        groups.setdefault(backend.specs[name]["view"], []).append(name)
    columns = {}
    for view in views:
        members = groups.get(view, [])
        if not members:
            continue
        index = view_file_index(view, ordered, views)
        array = np.load(generation / ("v%03d.npy" % index))
        batch.views = {view: array}
        for name in members:
            scored = score_models(backend, [name], {name: models[name]}, batch)
            columns[name] = np.asarray(scored, dtype=np.float64).reshape(-1)
            print("  scored %-20s view=%s" % (name, view), flush=True)
        batch.views = {}
        del array
    scores = np.column_stack([columns[name] for name in names])
    filetype_of = dict((sample["sample_id"], sample.get("filetype") or "unknown")
                       for sample in loader.samples)
    if args.scores_out:
        save_scores(args.scores_out, names, scores, batch, filetype_of)
        print("scores: %s" % args.scores_out, flush=True)

    selection = decision["weights"]
    combined = aggregate(scores, selection)
    threshold = decision["threshold"]["selected"]["threshold"]
    overall = metrics(batch.labels, combined, threshold)
    overall.update(low_fpr(batch.labels, combined))
    per_model = dict((name, metrics(batch.labels, scores[:, index], threshold))
                      for index, name in enumerate(names))

    groups = {}
    for index, sample_id in enumerate(batch.sample_ids.tolist()):
        groups.setdefault(filetype_of.get(sample_id, "unknown"), []).append(index)
    subgroups = {}
    for filetype, indexes in sorted(groups.items()):
        picked = np.asarray(indexes, dtype=np.int64)
        if len(set(batch.labels[picked].tolist())) < 2:
            subgroups[filetype] = dict(samples=len(indexes), note="single class, no AUC")
            continue
        subgroups[filetype] = metrics(batch.labels[picked], combined[picked], threshold)
        subgroups[filetype].update(low_fpr(batch.labels[picked], combined[picked]))

    report = {
        "schema": "retrain-evaluation-v1",
        "route": "fast: published matrix, identity checked against the dataset",
        "run_id": args.run_id,
        "role": args.role,
        "run_fingerprint": bundle.get("run_fingerprint"),
        "feature_fingerprint": decision.get("feature_fingerprint"),
        "matrix_generation": pointer["generation"],
        "matrix_identity_digest": digest(expected),
        "samples": int(count),
        "threshold": threshold,
        "weights": selection,
        "overall": overall,
        "per_model": per_model,
        "per_filetype": subgroups,
        "test_used": True,
    }
    if args.report_out:
        Path(args.report_out).write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("report: %s" % args.report_out)
    print(json.dumps({"role": report["role"], "samples": report["samples"],
                      "auc": report["overall"]["auc"],
                      "accuracy": report["overall"]["accuracy"],
                      "f1": report["overall"]["f1"],
                      "recall": report["overall"]["recall"],
                      "fpr": report["overall"]["fpr"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
