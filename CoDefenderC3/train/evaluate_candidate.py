"""Evaluate a trained candidate on the held-out role.

The training run freezes the weights and the threshold on ``model_val`` and
``calibration``.  This script is the only place that reads the held-out
role: it restores every trained model from the published artifact, scores
the role with the locked weights and threshold and writes the metrics.

Usage:
    python -B -X utf8 train/evaluate_candidate.py \
        --dataset /data/v9 --feature-contract /cache/v9_full/feature_contract.json \
        --split-cache-dir /cache/v9_full \
        --run-dir /runs --run-id 2026-full-gpu --role test \
        --report-out /runs/2026-full-gpu/evaluation_test.json
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from datetime import datetime, timezone
import pickle
from pathlib import Path
import sys

import numpy as np

try:
    from .retrain_cache import atomic_json, file_sha256
    from .retrain_loader import RetrainSplitLoader
    from .retrain_run import EnsembleTrainingBackend, close_batch, score_models
    from .retrain_selection import aggregate, auc, threshold_metrics
except ImportError:
    from retrain_cache import atomic_json, file_sha256
    from retrain_loader import RetrainSplitLoader
    from retrain_run import EnsembleTrainingBackend, close_batch, score_models
    from retrain_selection import aggregate, auc, threshold_metrics


def metrics(y, scores, threshold):
    values = threshold_metrics(y, scores, threshold)
    values["auc"] = auc(y, scores)
    values["positives"] = int(np.sum(y == 1))
    values["negatives"] = int(np.sum(y == 0))
    return values


def low_fpr(y, scores, levels=(1e-3, 1e-4)):
    """TPR reachable without exceeding a false positive rate.

    The publishing gates ask for the low false positive segment (M2) and the
    sample size bound that goes with it (M7): with n benign samples, the
    one-sided 95% upper bound of a zero-false-positive operating point is
    ``1 - 0.05 ** (1/n)``.  A claimed rate below that bound is not supported.
    """
    positives = int(np.sum(y == 1))
    negatives = int(np.sum(y == 0))
    result = {}
    for level in levels:
        result["zero_fp_bound_%g" % level] = (
            1.0 - 0.05 ** (1.0 / negatives) if negatives else 1.0)
    if positives == 0 or negatives == 0:
        return result
    order = np.argsort(-scores, kind="stable")
    sorted_labels = y[order]
    true_positives = np.cumsum(sorted_labels == 1)
    false_positives = np.cumsum(sorted_labels == 0)
    tpr = true_positives / positives
    fpr = false_positives / negatives
    for level in levels:
        usable = np.where(fpr <= level)[0]
        if len(usable) == 0:
            result["tpr_at_fpr_%g" % level] = 0.0
            result["fpr_at_tpr_%g" % level] = 0.0
            continue
        best = int(usable[int(np.argmax(tpr[usable]))])
        result["tpr_at_fpr_%g" % level] = float(tpr[best])
        result["fpr_at_tpr_%g" % level] = float(fpr[best])
    return result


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
    parser.add_argument("--device", default="cpu",
                        help="where the restored torch models run: cpu or cuda. "
                             "The checkpoints are restored on the CPU, so scoring "
                             "41k samples for 32 models on the CPU is hours; cuda "
                             "is the difference between minutes and hours.")
    parser.add_argument("--report-out", default="")
    args = parser.parse_args(argv)

    run_dir = (args.run_dir / args.run_id).resolve()
    artifact = run_dir / "trained_models.pkl"
    with artifact.open("rb") as handle:
        bundle = pickle.load(handle)          # trusted local artifact only
    decision = bundle["decision_candidate"]
    names = list(decision["weights"]["model_names"])
    progress = json.loads((run_dir / "progress.json").read_text(encoding="utf-8"))
    infos = {name: progress["models"][name]["info"] for name in names}

    loader = RetrainSplitLoader(args.dataset, contract=args.feature_contract,
                                cache_dir=args.split_cache_dir)
    loader.load()
    baseline = args.baseline or str(Path(__file__).resolve().parents[1] / "ensemble.pkl")
    backend = EnsembleTrainingBackend(baseline, loader.contract)
    backend.model_specs(names)
    models = {name: backend.restore(name, bundle["trained_models"][name], infos[name])
              for name in names}
    if args.device == "cuda":
        import torch
        if not torch.cuda.is_available():
            raise SystemExit("[X] --device cuda but no CUDA device is available")
        for name in names:
            model = models[name]
            if hasattr(model, "to"):
                models[name] = model.to("cuda")

    views = list(dict.fromkeys(spec["view"] for spec in backend.specs.values()))
    batch = loader.get_split(args.role, views=views)
    try:
        scores = score_models(backend, names, models, batch)
        selection = decision["weights"]
        combined = aggregate(scores, selection)
        threshold = decision["threshold"]["selected"]["threshold"]
        overall = metrics(batch.labels, combined, threshold)
        overall.update(low_fpr(batch.labels, combined))
        per_model = {name: metrics(batch.labels, scores[:, index], threshold)
                     for index, name in enumerate(names)}

        # per-filetype breakdown: the serving gate asks for it explicitly
        filetype_of = {sample["sample_id"]: sample.get("filetype") or "unknown"
                        for sample in loader.samples}
        groups = defaultdict(list)
        for index, sample_id in enumerate(batch.sample_ids.tolist()):
            groups[filetype_of.get(sample_id, "unknown")].append(index)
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
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "run_id": args.run_id,
            "role": args.role,
            "run_fingerprint": bundle.get("run_fingerprint"),
            "feature_fingerprint": decision.get("feature_fingerprint"),
            "artifact_sha256": file_sha256(artifact),
            "matrix_fingerprint": batch.matrix_fingerprint,
            "samples": int(len(batch.labels)),
            "threshold": threshold,
            "weights": selection,
            "overall": overall,
            "per_model": per_model,
            "per_filetype": subgroups,
            "test_used": True,
        }
    finally:
        close_batch(batch)

    if args.report_out:
        atomic_json(args.report_out, report)
        print("报告: %s" % args.report_out)
    print(json.dumps({"role": report["role"], "samples": report["samples"],
                      "auc": report["overall"]["auc"],
                      "accuracy": report["overall"]["accuracy"],
                      "f1": report["overall"]["f1"],
                      "recall": report["overall"]["recall"],
                      "fpr": report["overall"]["fpr"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
