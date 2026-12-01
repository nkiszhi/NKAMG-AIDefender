# -*- coding: utf-8 -*-
"""Compare ensemble fusion rules offline on a cached score matrix.

The 2026 v2 evaluation raised the overall AUC (0.8936 -> 0.9042) but lowered
TPR at a false positive rate of 1e-3 (0.0934 -> 0.0765).  A flat weighted
average of 32 models flattens the tail of the score distribution, so the
strict low-FPR operating point is exactly where it hurts.  Testing that
hypothesis must not cost another training run:

* ``evaluate_candidate_fast.py --scores-out`` writes the per-sample score of
  every model for the calibration role (July) and for the test role
  (August..October);
* this tool fits every fusion rule on the calibration role and evaluates it
  **once** on the test role.

Everything is fitted on the calibration role; the test role is only read for
the final numbers.  The quantile map and the thresholds are frozen from
calibration, so each rule stays deployable on a single sample.

Usage:
    python -B -X utf8 train/fusion_lab.py \
        --calibration runs/<run>/scores_calibration.npz \
        --test runs/<run>/scores_test.npz \
        --out-md runs/<run>/fusion_report.md --out-json runs/<run>/fusion_report.json
"""
import argparse
import json
from pathlib import Path
import sys

import numpy as np


def load_cache(path):
    """Read the score cache written by ``save_scores``."""
    with np.load(path, allow_pickle=False) as data:
        return {
            "models": [str(value) for value in data["models"]],
            "scores": np.asarray(data["scores"], dtype=np.float64),
            "labels": np.asarray(data["labels"], dtype=np.int64),
            "sample_ids": [str(value) for value in data["sample_ids"]],
            "filetypes": [str(value) for value in data["filetypes"]],
        }


def filter_months(cache, metadata_path, months):
    """Keep the rows of the given months (metadata.jsonl carries ``month``)."""
    wanted = set(months)
    month_of = {}
    with open(metadata_path, encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            month_of[record.get("sha256")] = record.get("month")
    keep = [index for index, sample in enumerate(cache["sample_ids"])
            if month_of.get(sample) in wanted]
    if not keep:
        raise SystemExit("[X] no sample of the requested months")
    keep = np.asarray(keep, dtype=np.int64)
    return dict(cache,
                scores=cache["scores"][keep],
                labels=cache["labels"][keep],
                sample_ids=[cache["sample_ids"][index] for index in keep],
                filetypes=[cache["filetypes"][index] for index in keep])


def auc(labels, scores):
    """Rank AUC (Mann-Whitney), ties handled by average ranks."""
    labels = np.asarray(labels, dtype=np.int64)
    scores = np.asarray(scores, dtype=np.float64)
    positives = int(labels.sum())
    negatives = len(labels) - positives
    if positives == 0 or negatives == 0:
        return None
    order = np.argsort(scores, kind="mergesort")
    ranks = np.empty(len(scores), dtype=np.float64)
    sorted_scores = scores[order]
    start = 0
    while start < len(scores):
        end = start
        while end + 1 < len(scores) and sorted_scores[end + 1] == sorted_scores[start]:
            end += 1
        ranks[order[start:end + 1]] = (start + end) / 2.0 + 1.0
        start = end + 1
    positive_rank_sum = ranks[labels == 1].sum()
    return float((positive_rank_sum - positives * (positives + 1) / 2.0) / (positives * negatives))


def tpr_at_fpr(labels, scores, target):
    """The highest TPR whose false positive rate stays at or below ``target``."""
    labels = np.asarray(labels, dtype=np.int64)
    scores = np.asarray(scores, dtype=np.float64)
    positives = int(labels.sum())
    negatives = len(labels) - positives
    if positives == 0 or negatives == 0:
        return 0.0
    order = np.argsort(-scores, kind="mergesort")
    truth = labels[order]
    tps = np.cumsum(truth)
    fps = np.cumsum(1 - truth)
    allowed = np.nonzero(fps <= target * negatives)[0]
    if len(allowed) == 0:
        return 0.0
    return float(tps[allowed].max() / positives)


def threshold_at_fpr(labels, scores, target):
    """A threshold whose false positive rate on ``labels`` stays at ``target``."""
    labels = np.asarray(labels, dtype=np.int64)
    scores = np.asarray(scores, dtype=np.float64)
    negatives = int((labels == 0).sum())
    if negatives == 0:
        return 0.5
    order = np.argsort(-scores, kind="mergesort")
    truth = labels[order]
    fps = np.cumsum(1 - truth)
    allowed = np.nonzero(fps <= target * negatives)[0]
    if len(allowed) == 0:
        return float(np.max(scores))
    index = allowed[-1]
    if index + 1 < len(scores):
        return float((scores[order[index]] + scores[order[index + 1]]) / 2.0)
    return float(scores[order[index]])


def threshold_metrics(labels, scores, threshold):
    """Threshold based metrics at one operating point."""
    labels = np.asarray(labels, dtype=np.int64)
    predicted = (np.asarray(scores) >= threshold).astype(np.int64)
    tp = int(((predicted == 1) & (labels == 1)).sum())
    fp = int(((predicted == 1) & (labels == 0)).sum())
    fn = int(((predicted == 0) & (labels == 1)).sum())
    tn = int(((predicted == 0) & (labels == 0)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "f1": float(f1),
        "recall": float(recall),
        "precision": float(precision),
        "fpr": float(fp / (fp + tn)) if fp + tn else 0.0,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
    }


class QuantileMap(object):
    """Freeze the calibration score distribution and map any score to [0, 1]."""

    def __init__(self, scores, knots=101):
        scores = np.asarray(scores, dtype=np.float64)
        self.x = np.quantile(scores, np.linspace(0.0, 1.0, knots))
        self.y = np.linspace(0.0, 1.0, knots)
        self.constant = bool(self.x[-1] - self.x[0] <= 1e-12)

    def __call__(self, scores):
        scores = np.asarray(scores, dtype=np.float64)
        if self.constant:
            return np.zeros_like(scores)
        return np.interp(scores, self.x, self.y, left=0.0, right=1.0)


class Fusion(object):
    """One fusion rule, fitted on calibration and applied to any matrix."""

    def __init__(self, name, models, weights, maps=None, top=None, stacker=None, order=None,
                 reduce="mean", blend=0.0):
        self.name = name
        self.models = models
        self.weights = weights
        self.maps = maps
        self.top = top
        self.stacker = stacker
        self.order = order
        self.reduce = reduce
        self.blend = blend

    def normalize(self, scores):
        if self.maps is None:
            return scores
        return np.column_stack([self.maps[index](scores[:, index])
                                for index in range(scores.shape[1])])

    def __call__(self, scores):
        scores = np.asarray(scores, dtype=np.float64)
        values = self.normalize(scores)
        if self.stacker is not None:
            stacked = self.stacker.predict_proba(values)[:, 1]
            if self.blend > 0 and self.top is not None:
                ranking = np.asarray(self.order) if self.order is not None else np.argsort(-np.asarray(self.weights))
                keep = ranking[:self.top]
                simple = values[:, keep].mean(axis=1)
                return (1.0 - self.blend) * stacked + self.blend * simple
            return stacked
        if self.top is not None:
            ranking = np.asarray(self.order) if self.order is not None else np.argsort(-np.asarray(self.weights))
            keep = ranking[:self.top]
            picked = values[:, keep]
            if self.reduce == "median":
                return np.median(picked, axis=1)
            if self.reduce == "max":
                return picked.max(axis=1)
            return picked.mean(axis=1)
        return values @ self.weights


def auc_weights(calibration, min_auc):
    """The current policy: weight = max(AUC - 0.5, 0) ** 2 on calibration."""
    weights = []
    for index in range(calibration["scores"].shape[1]):
        value = auc(calibration["labels"], calibration["scores"][:, index])
        weights.append(max((value or 0.5) - 0.5, 0.0) ** 2 if (value or 0.5) >= min_auc else 0.0)
    weights = np.asarray(weights, dtype=np.float64)
    if weights.sum() <= 0:
        weights = np.ones_like(weights)
    return weights / weights.sum()


def production_weights(path, models):
    """The weights the deployed decision candidate uses, aligned to ``models``."""
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    selection = document["weights"]
    by_name = dict(zip(selection["model_names"], selection["weights"]))
    weights = np.asarray([by_name.get(name, 0.0) for name in models], dtype=np.float64)
    if weights.sum() <= 0:
        return None
    return weights / weights.sum()


def build_fusions(calibration, min_auc, top_values, deployed=None):
    """Every rule learns only from the calibration scores."""
    models = calibration["models"]
    scores = calibration["scores"]
    weights = auc_weights(calibration, min_auc)
    maps = [QuantileMap(scores[:, index]) for index in range(scores.shape[1])]
    library = []
    if deployed is not None:
        library.append(Fusion("production_weighted_mean", models, deployed))
        library.append(Fusion("production_quantile_weighted_mean", models, deployed, maps=maps))
    library += [
        Fusion("weighted_mean_calib", models, weights),
        Fusion("quantile_weighted_mean", models, weights, maps=maps),
        Fusion("max", models, weights, top=1),
        Fusion("quantile_max", models, weights, maps=maps, top=1),
    ]
    for top in top_values:
        library.append(Fusion("top%d_mean" % top, models, weights, top=top))
        library.append(Fusion("quantile_top%d_mean" % top, models, weights, maps=maps, top=top))
        library.append(Fusion("quantile_top%d_median" % top, models, weights, maps=maps,
                              top=top, reduce="median"))
        library.append(Fusion("quantile_top%d_max" % top, models, weights, maps=maps,
                              top=top, reduce="max"))
    tail = np.asarray([tpr_at_fpr(calibration["labels"], scores[:, index], 1e-3)
                       for index in range(scores.shape[1])])
    tail_order = np.argsort(-tail)
    for top in top_values:
        library.append(Fusion("quantile_tail_top%d_mean" % top, models, weights, maps=maps,
                              top=top, order=tail_order))
    try:
        from sklearn.linear_model import LogisticRegression
    except Exception:
        LogisticRegression = None
    if LogisticRegression is not None:
        features = np.column_stack([mapping(scores[:, index])
                                    for index, mapping in enumerate(maps)])
        stacker = LogisticRegression(max_iter=2000, class_weight="balanced", C=1.0)
        stacker.fit(features, calibration["labels"])
        library.append(Fusion("logistic_stack", models, weights, maps=maps, stacker=stacker))
        for top in top_values:
            library.append(Fusion("quantile_top%d_blend_stack" % top, models, weights, maps=maps,
                                  top=top, stacker=stacker, blend=0.5))
    return library


def evaluate(library, calibration, test, targets, filetypes):
    """Fit the threshold on calibration, evaluate once on test."""
    rows = []
    calibration_scores = calibration["scores"]
    test_scores = test["scores"]
    for fusion in library:
        fitted = fusion(calibration_scores)
        applied = fusion(test_scores)
        for target in targets:
            threshold = threshold_at_fpr(calibration["labels"], fitted, target)
            metrics = threshold_metrics(test["labels"], applied, threshold)
            per_type = {}
            for filetype in filetypes:
                indexes = np.asarray([i for i, value in enumerate(test["filetypes"])
                                      if value == filetype], dtype=np.int64)
                if len(indexes) == 0:
                    continue
                group = test["labels"][indexes]
                if group.min() == group.max():
                    per_type[filetype] = {"note": "single class"}
                    continue
                per_type[filetype] = threshold_metrics(group, applied[indexes], threshold)
            rows.append({
                "fusion": fusion.name,
                "threshold_policy": "global",
                "target_fpr": target,
                "threshold": threshold,
                "auc": auc(test["labels"], applied),
                "tpr_at_fpr_0.001": tpr_at_fpr(test["labels"], applied, 1e-3),
                "tpr_at_fpr_0.0001": tpr_at_fpr(test["labels"], applied, 1e-4),
                "metrics": metrics,
                "per_filetype": per_type,
            })
        for target in targets:
            fitted = fusion(calibration_scores)
            applied = fusion(test_scores)
            per_type_thresholds = {}
            for filetype in filetypes:
                indexes = np.asarray([i for i, value in enumerate(calibration["filetypes"])
                                      if value == filetype], dtype=np.int64)
                if len(indexes) == 0:
                    continue
                group = calibration["labels"][indexes]
                if group.min() == group.max():
                    continue
                per_type_thresholds[filetype] = threshold_at_fpr(group, fitted[indexes], target)
            if not per_type_thresholds:
                continue
            fallback = threshold_at_fpr(calibration["labels"], fitted, target)
            predicted = np.asarray([applied[i] >= per_type_thresholds.get(value, fallback)
                                    for i, value in enumerate(test["filetypes"])], dtype=bool)
            labels = test["labels"]
            tp = int(((predicted == 1) & (labels == 1)).sum())
            fp = int(((predicted == 1) & (labels == 0)).sum())
            fn = int(((predicted == 0) & (labels == 1)).sum())
            tn = int(((predicted == 0) & (labels == 0)).sum())
            precision = tp / (tp + fp) if tp + fp else 0.0
            recall = tp / (tp + fn) if tp + fn else 0.0
            f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
            per_type = {}
            for filetype in filetypes:
                indexes = np.asarray([i for i, value in enumerate(test["filetypes"])
                                      if value == filetype], dtype=np.int64)
                if len(indexes) == 0 or filetype not in per_type_thresholds:
                    continue
                group = test["labels"][indexes]
                if group.min() == group.max():
                    continue
                per_type[filetype] = threshold_metrics(group, applied[indexes],
                                                       per_type_thresholds[filetype])
            rows.append({
                "fusion": fusion.name,
                "threshold_policy": "per_filetype",
                "target_fpr": target,
                "thresholds": per_type_thresholds,
                "auc": auc(test["labels"], applied),
                "tpr_at_fpr_0.001": tpr_at_fpr(test["labels"], applied, 1e-3),
                "tpr_at_fpr_0.0001": tpr_at_fpr(test["labels"], applied, 1e-4),
                "metrics": {"f1": float(f1), "recall": float(recall), "precision": float(precision),
                            "fpr": float(fp / (fp + tn)) if fp + tn else 0.0,
                            "tp": tp, "fp": fp, "fn": fn, "tn": tn},
                "per_filetype": per_type,
            })
    return rows


def to_markdown(rows, models):
    lines = ["| fusion | threshold | target FPR | test AUC | TPR@1e-3 | TPR@1e-4 | FPR | recall | F1 |",
             "|---|---|---|---|---|---|---|---|---|"]
    def score(value):
        return "%.4f" % value if value is not None else "-"
    for row in rows:
        metrics = row["metrics"]
        lines.append("| %s | %s | %.4f | %s | %s | %s | %.4f | %.4f | %.4f |" % (
            row["fusion"], row["threshold_policy"], row["target_fpr"],
            score(row["auc"]), score(row["tpr_at_fpr_0.001"]), score(row["tpr_at_fpr_0.0001"]),
            metrics["fpr"], metrics["recall"], metrics["f1"]))
    lines.append("")
    lines.append("models: %d (%s)" % (len(models), ", ".join(models[:6]) + (" ..." if len(models) > 6 else "")))
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--calibration", required=True, type=Path)
    parser.add_argument("--test", required=True, type=Path)
    parser.add_argument("--targets", default="0.001,0.01")
    parser.add_argument("--min-auc", type=float, default=0.55)
    parser.add_argument("--top-k", default="3,5")
    parser.add_argument("--decision", type=Path, default=None,
                        help="decision_candidate.json of the run, for the production baseline")
    parser.add_argument("--metadata", type=Path, default=None,
                        help="dataset metadata.jsonl, to filter the test rows by month")
    parser.add_argument("--months", default="",
                        help="comma separated months for the test rows, e.g. 2026-09,2026-10")
    parser.add_argument("--out-md", type=Path, default=None)
    parser.add_argument("--out-json", type=Path, default=None)
    args = parser.parse_args(argv)

    calibration = load_cache(args.calibration)
    test = load_cache(args.test)
    if args.months:
        if args.metadata is None:
            raise SystemExit("[X] --months needs --metadata")
        months = [value.strip() for value in args.months.split(",") if value.strip()]
        test = filter_months(test, args.metadata, months)
    shared = [name for name in calibration["models"] if name in test["models"]]
    if not shared:
        raise SystemExit("[X] the two caches share no model")
    calibration_index = [calibration["models"].index(name) for name in shared]
    test_index = [test["models"].index(name) for name in shared]
    calibration = dict(calibration, models=shared,
                       scores=calibration["scores"][:, calibration_index])
    test = dict(test, models=shared, scores=test["scores"][:, test_index])

    targets = [float(value) for value in args.targets.split(",") if value.strip()]
    top_values = [int(value) for value in args.top_k.split(",") if value.strip()]
    deployed = production_weights(args.decision, shared) if args.decision else None
    library = build_fusions(calibration, args.min_auc, top_values, deployed)
    filetypes = sorted(set(test["filetypes"]))
    rows = evaluate(library, calibration, test, targets, filetypes)
    rows.sort(key=lambda row: (-(row["tpr_at_fpr_0.001"] or 0), -(row["auc"] or 0)))
    markdown = to_markdown(rows, shared)
    print("test rows: %d, positives: %d" % (len(test["labels"]), int(test["labels"].sum())))
    print(markdown)
    if args.out_md:
        args.out_md.write_text(markdown, encoding="utf-8")
        print("report: %s" % args.out_md)
    if args.out_json:
        args.out_json.write_text(json.dumps({
            "models": shared,
            "targets": targets,
            "min_auc": args.min_auc,
            "rows": rows,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        print("json: %s" % args.out_json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
