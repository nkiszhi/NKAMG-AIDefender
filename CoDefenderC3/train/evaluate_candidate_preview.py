# -*- coding: utf-8 -*-
"""Quick held-out evaluation on a prefix of the role (mmap, first N rows).

The full evaluation reads every byte of every view; on a shared volume that
is hours.  This variant scores a prefix of the rows with mmap, so only the
pages it touches are fetched - good enough for a preview while the full run
continues in the background.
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
from train.retrain_selection import aggregate
from train.evaluate_candidate import low_fpr, metrics


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--feature-contract", required=True, type=Path)
    parser.add_argument("--split-cache-dir", required=True, type=Path)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--role", default="test")
    parser.add_argument("--baseline", default="")
    parser.add_argument("--device", default="cuda")
    parser.add_argument("--limit", type=int, default=8000)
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
        for name in names:
            if hasattr(models[name], "to"):
                models[name] = models[name].to("cuda")

    folder = loader.cache_dir / "matrices"
    pointer = holder = None
    for candidate in sorted(folder.glob("*")):
        path = candidate / "current.json"
        if path.exists():
            value = json.loads(path.read_text(encoding="utf-8"))
            if value.get("identity", {}).get("split") == args.role:
                pointer, holder = value, candidate
                break
    expected = pointer["identity"]
    generation = holder / pointer["generation"]
    views = list(dict.fromkeys(spec["view"] for spec in backend.specs.values()))
    total = len(expected["included"])
    limit = min(args.limit, total)

    class Batch(object):
        pass

    batch = Batch()
    batch.labels = np.asarray(np.load(generation / "labels.npy", mmap_mode="r")[:limit])
    batch.sample_ids = np.asarray(np.load(generation / "sample_ids.npy", mmap_mode="r")[:limit])

    groups = {}
    for name in names:
        groups.setdefault(backend.specs[name]["view"], []).append(name)
    columns = {}
    for view in views:
        members = groups.get(view, [])
        if not members:
            continue
        array = np.load(generation / ("v%03d.npy" % views.index(view)), mmap_mode="r")[:limit]
        batch.views = {view: array}
        for name in members:
            scored = score_models(backend, [name], {name: models[name]}, batch)
            columns[name] = np.asarray(scored, dtype=np.float64).reshape(-1)
            print("  scored %-20s view=%s" % (name, view), flush=True)
        batch.views = {}
        del array

    scores = np.column_stack([columns[name] for name in names])
    combined = aggregate(scores, decision["weights"])
    threshold = decision["threshold"]["selected"]["threshold"]
    overall = metrics(batch.labels, combined, threshold)
    overall.update(low_fpr(batch.labels, combined))
    per_model = dict((name, metrics(batch.labels, scores[:, index], threshold))
                      for index, name in enumerate(names))
    report = {"schema": "retrain-evaluation-v1", "route": "preview: prefix of the role",
              "role": args.role, "samples": int(limit), "population": int(total),
              "threshold": threshold, "overall": overall, "per_model": per_model,
              "feature_fingerprint": decision.get("feature_fingerprint"),
              "run_fingerprint": bundle.get("run_fingerprint")}
    if args.report_out:
        Path(args.report_out).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                          encoding="utf-8")
        print("report: %s" % args.report_out)
    print(json.dumps({"role": args.role, "samples": limit, "population": total,
                      "auc": overall["auc"], "accuracy": overall["accuracy"],
                      "f1": overall["f1"], "recall": overall["recall"],
                      "fpr": overall["fpr"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())