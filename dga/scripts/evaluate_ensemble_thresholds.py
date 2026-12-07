#!/usr/bin/env python3
"""Evaluate fixed, validation-selected classical-model score ensembles."""
import argparse
import json
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, f1_score, precision_score
from sklearn.model_selection import StratifiedShuffleSplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.calibrate_model_thresholds import choose_threshold, rates, read_features

TOP4 = {"RF": "RF_model.pkl", "XGBoost": "XGBoost_model.pkl",
        "GBDT": "GBDT_model.pkl", "AdaBoost": "AdaBoost_model.pkl"}
ALL_CLASSICAL = {
    "KNN": "KNN_model.pkl", "SVM": "SVM_model.pkl", "GNB": "GNB_model.pkl",
    "LR": "LR_model.pkl", "DT": "DT_model.pkl", **TOP4,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train-features", required=True)
    parser.add_argument("--holdout-features", required=True)
    parser.add_argument("--model-dir", required=True)
    parser.add_argument("--max-calibration-fpr", type=float, default=0.10)
    parser.add_argument("--seed", type=int, default=27)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    train_frame, x_train, y_train = read_features(args.train_features)
    holdout_frame, x_holdout_raw, y_holdout = read_features(args.holdout_features)
    _, calibration_idx = next(StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=args.seed).split(x_train, y_train))
    y_cal = y_train[calibration_idx]
    with (Path(args.model_dir) / "standardscalar.pkl").open("rb") as handle:
        scaler = pickle.load(handle)
    x_cal, x_holdout = scaler.transform(x_train[calibration_idx]), scaler.transform(x_holdout_raw)

    scores = {"calibration": {}, "holdout": {}}
    for name, filename in ALL_CLASSICAL.items():
        with (Path(args.model_dir) / filename).open("rb") as handle:
            model = pickle.load(handle)
        scores["calibration"][name] = model.predict_proba(x_cal)[:, 1]
        scores["holdout"][name] = model.predict_proba(x_holdout)[:, 1]
        print("Scored {}".format(name), flush=True)

    ensembles = {}
    for label, names in (("top4", list(TOP4)), ("all9", list(ALL_CLASSICAL))):
        cal_matrix = np.column_stack([scores["calibration"][name] for name in names])
        test_matrix = np.column_stack([scores["holdout"][name] for name in names])
        ensembles[label + "_mean_probability"] = (cal_matrix.mean(axis=1), test_matrix.mean(axis=1))
        cal_ranks, test_ranks = [], []
        for index in range(len(names)):
            sorted_cal = np.sort(cal_matrix[:, index])
            cal_ranks.append(np.searchsorted(sorted_cal, cal_matrix[:, index], side="right") / float(len(sorted_cal)))
            test_ranks.append(np.searchsorted(sorted_cal, test_matrix[:, index], side="right") / float(len(sorted_cal)))
        ensembles[label + "_mean_calibration_percentile"] = (np.column_stack(cal_ranks).mean(axis=1), np.column_stack(test_ranks).mean(axis=1))
        if label == "top4":
            ensembles[label + "_max_probability"] = (cal_matrix.max(axis=1), test_matrix.max(axis=1))

    result = {
        "status": "fixed_ensemble_calibration_and_holdout_evaluation",
        "weak_label_warning": "Labels remain Maltrail/Kaspersky intelligence candidates vs ranked-domain candidates; this does not establish verified DGA detection accuracy.",
        "selection_basis": "Top-four classical models fixed from their pre-existing internal tuning-validation AUPRC ranking (RF, XGBoost, GBDT, AdaBoost); ensembles are exploratory and do not alter model artifacts.",
        "calibration_fpr_cap": args.max_calibration_fpr,
        "calibration_rows": int(len(y_cal)), "holdout_rows": int(len(y_holdout)),
        "holdout_label_counts": {str(k): int((y_holdout == k).sum()) for k in (0, 1)},
        "ensembles": {},
    }
    for name, (cal_scores, test_scores) in ensembles.items():
        selected = choose_threshold(y_cal, cal_scores, args.max_calibration_fpr)
        test = rates(y_holdout, test_scores, selected["threshold"])
        result["ensembles"][name] = {"selected_threshold": selected, "holdout": test}
        print("{} cal recall={:.3f}, cal FPR={:.3f}; holdout recall={:.3f}, FPR={:.3f}".format(name, selected["recall"], selected["fpr"], test["recall"], test["fpr"]), flush=True)
    output = Path(args.output)
    if output.exists():
        raise SystemExit("Refusing to overwrite {}".format(output))
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("Wrote {}".format(output), flush=True)


if __name__ == "__main__":
    main()
