#!/usr/bin/env python3
"""Choose per-model thresholds on the untouched training calibration split.

The labels in this project batch are weak intelligence/ranked-domain labels.
This script calibrates on the existing 20% internal calibration partition and
reports once on the disjoint batch holdout. It does not rewrite model weights.
"""
import argparse
import hashlib
import json
import pickle
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import StratifiedShuffleSplit
from keras.preprocessing import sequence

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from feeds.lstm import LSTMClassifier

MODEL_FILES = {
    "KNN": "KNN_model.pkl", "SVM": "SVM_model.pkl", "GNB": "GNB_model.pkl",
    "LR": "LR_model.pkl", "DT": "DT_model.pkl", "RF": "RF_model.pkl",
    "AdaBoost": "AdaBoost_model.pkl", "GBDT": "GBDT_model.pkl",
    "XGBoost": "XGBoost_model.pkl",
}


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_features(path):
    frame = pd.read_csv(path)
    if list(frame.columns[:2]) != ["domain_name", "label"]:
        raise ValueError("Expected domain_name,label first in {}".format(path))
    x = frame.iloc[:, 2:].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=np.float64)
    y = pd.to_numeric(frame["label"], errors="raise").to_numpy(dtype=np.int64)
    if x.shape[1] != 27 or not np.isfinite(x).all() or not set(np.unique(y)).issubset({0, 1}):
        raise ValueError("Invalid 27D feature matrix or binary labels: {}".format(path))
    if frame["domain_name"].duplicated().any():
        raise ValueError("Duplicate domains in {}".format(path))
    return frame, x, y


def rates(y, scores, threshold):
    pred = (scores > threshold).astype(np.int64)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "threshold": float(threshold), "rows": int(len(y)),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        "fpr": float(fp / (fp + tn)) if tn + fp else None,
        "recall": float(tp / (tp + fn)) if tp + fn else None,
        "precision": float(precision_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "accuracy": float(accuracy_score(y, pred)),
    }


def choose_threshold(y, scores, max_fpr):
    # Evaluate every distinct decision boundary using the same strict `>` rule
    # used by the UI wrappers. The selected threshold maximizes recall subject
    # to the calibration FPR cap; ties prefer the lower FPR.
    candidates = np.unique(scores)
    candidates = np.concatenate(([np.nextafter(float(candidates[-1]), np.inf)], candidates[::-1]))
    feasible = []
    for threshold in candidates:
        result = rates(y, scores, float(threshold))
        if result["fpr"] <= max_fpr:
            feasible.append(result)
    if not feasible:
        raise RuntimeError("No threshold satisfies calibration FPR cap {}".format(max_fpr))
    return sorted(feasible, key=lambda row: (-row["recall"], row["fpr"], -row["threshold"]))[0]


def sequence_scores(helper, domains, batch_size=256):
    encoded = []
    for domain in domains:
        processed = helper.data_pro(str(domain))
        unknown = set(processed) - set(helper.valid_chars)
        if unknown:
            raise ValueError("LSTM preprocessing produced unsupported characters: {}".format(sorted(unknown)))
        encoded.append([helper.valid_chars[c] for c in processed])
    padded = sequence.pad_sequences(encoded, maxlen=helper.maxlen)
    return helper.model.predict(padded, batch_size=batch_size, verbose=0).reshape(-1)


def group_metrics(y, scores, threshold, groups):
    result = {}
    for group in sorted(set(groups)):
        mask = groups == group
        result[group] = rates(y[mask], scores[mask], threshold)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--train-features", required=True)
    parser.add_argument("--holdout-features", required=True)
    parser.add_argument("--train-lstm", required=True)
    parser.add_argument("--holdout-lstm", required=True)
    parser.add_argument("--holdout-groups", required=True)
    parser.add_argument("--model-dir", required=True)
    parser.add_argument("--comparison-holdout-features")
    parser.add_argument("--comparison-holdout-lstm")
    parser.add_argument("--max-calibration-fpr", type=float, default=0.10)
    parser.add_argument("--seed", type=int, default=27)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    train_frame, x_train, y_train = read_features(args.train_features)
    holdout_frame, x_holdout_raw, y_holdout = read_features(args.holdout_features)
    if not 0.0 < args.max_calibration_fpr < 1.0:
        raise ValueError("max calibration FPR must be between zero and one")
    split = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=args.seed)
    fit_idx, calibration_idx = next(split.split(x_train, y_train))
    scaler_path = Path(args.model_dir) / "standardscalar.pkl"
    with scaler_path.open("rb") as handle:
        scaler = pickle.load(handle)
    x_cal = scaler.transform(x_train[calibration_idx])
    x_holdout = scaler.transform(x_holdout_raw)
    y_cal = y_train[calibration_idx]

    holdout_groups_frame = pd.read_csv(args.holdout_groups).set_index("domain_name")
    holdout_groups_frame = holdout_groups_frame.reindex(holdout_frame["domain_name"])
    if holdout_groups_frame["group"].isnull().any():
        raise ValueError("Holdout group file does not cover every holdout domain")
    holdout_groups = holdout_groups_frame["group"].astype(str).to_numpy()

    all_scores = {}
    for name, filename in MODEL_FILES.items():
        with (Path(args.model_dir) / filename).open("rb") as handle:
            model = pickle.load(handle)
        all_scores[name] = {
            "calibration": model.predict_proba(x_cal)[:, 1],
            "holdout": model.predict_proba(x_holdout)[:, 1],
        }
        print("Scored {} on calibration and holdout".format(name), flush=True)

    lstm_helper = LSTMClassifier()
    lstm_helper.load(str(args.model_dir))
    train_lstm = pd.read_csv(args.train_lstm).set_index("domain_name", drop=False)
    train_lstm = train_lstm.reindex(train_frame["domain_name"])
    if train_lstm["label"].isnull().any() or train_lstm["label"].astype(int).tolist() != y_train.tolist():
        raise ValueError("Training LSTM rows/labels are not aligned with 27D features")
    holdout_lstm = pd.read_csv(args.holdout_lstm).set_index("domain_name", drop=False)
    holdout_lstm = holdout_lstm.reindex(holdout_frame["domain_name"])
    if holdout_lstm["label"].isnull().any() or holdout_lstm["label"].astype(int).tolist() != y_holdout.tolist():
        raise ValueError("Holdout LSTM rows/labels are not aligned with 27D features")
    all_scores["LSTM"] = {
        "calibration": sequence_scores(lstm_helper, train_lstm.iloc[calibration_idx]["domain_name"].tolist()),
        "holdout": sequence_scores(lstm_helper, holdout_lstm["domain_name"].tolist()),
    }
    print("Scored LSTM on calibration and holdout", flush=True)

    comparison = None
    if args.comparison_holdout_features:
        comp_frame, x_comp_raw, y_comp = read_features(args.comparison_holdout_features)
        x_comp = scaler.transform(x_comp_raw)
        comparison_scores = {}
        for name, filename in MODEL_FILES.items():
            with (Path(args.model_dir) / filename).open("rb") as handle:
                model = pickle.load(handle)
            comparison_scores[name] = model.predict_proba(x_comp)[:, 1]
        if not args.comparison_holdout_lstm:
            raise ValueError("Comparison LSTM CSV required with comparison feature CSV")
        comp_lstm = pd.read_csv(args.comparison_holdout_lstm).set_index("domain_name", drop=False)
        comp_lstm = comp_lstm.reindex(comp_frame["domain_name"])
        if comp_lstm["label"].isnull().any() or comp_lstm["label"].astype(int).tolist() != y_comp.tolist():
            raise ValueError("Comparison LSTM rows/labels are not aligned")
        comparison_scores["LSTM"] = sequence_scores(lstm_helper, comp_lstm["domain_name"].tolist())
        comparison = {"rows": int(len(y_comp)), "metrics": {}}
        for name, scores in comparison_scores.items():
            threshold = choose_threshold(y_cal, all_scores[name]["calibration"], args.max_calibration_fpr)["threshold"]
            comparison["metrics"][name] = rates(y_comp, scores, threshold)

    output = Path(args.output)
    if output.exists():
        raise SystemExit("Refusing to overwrite threshold calibration output: {}".format(output))
    payload = {
        "status": "threshold_calibration_on_internal_calibration_split",
        "weak_label_warning": "Positive labels are Maltrail/Kaspersky threat-intel candidates, not verified DGA. Negative labels are ranked-domain candidates, not guaranteed benign. These metrics do not establish production accuracy.",
        "target_calibration_fpr_cap": args.max_calibration_fpr,
        "split_seed": args.seed,
        "calibration_rows": int(len(calibration_idx)),
        "calibration_labels": {str(k): int((y_cal == k).sum()) for k in (0, 1)},
        "holdout_rows": int(len(y_holdout)),
        "holdout_labels": {str(k): int((y_holdout == k).sum()) for k in (0, 1)},
        "thresholds_selected_without_holdout_labels": {},
        "holdout_metrics_at_selected_threshold": {},
        "holdout_group_metrics_at_selected_threshold": {},
        "previously_reported_frozen_set_repeat_check": comparison,
        "input_hashes": {p: sha256(p) for p in (args.train_features, args.holdout_features, args.train_lstm, args.holdout_lstm, args.holdout_groups)},
    }
    for name, scores in all_scores.items():
        selected = choose_threshold(y_cal, scores["calibration"], args.max_calibration_fpr)
        payload["thresholds_selected_without_holdout_labels"][name] = selected
        payload["holdout_metrics_at_selected_threshold"][name] = rates(y_holdout, scores["holdout"], selected["threshold"])
        payload["holdout_group_metrics_at_selected_threshold"][name] = group_metrics(y_holdout, scores["holdout"], selected["threshold"], holdout_groups)
        print("{} threshold={:.8f}; calibration recall={:.3f}, FPR={:.3f}; holdout recall={:.3f}, FPR={:.3f}".format(
            name, selected["threshold"], selected["recall"], selected["fpr"],
            payload["holdout_metrics_at_selected_threshold"][name]["recall"],
            payload["holdout_metrics_at_selected_threshold"][name]["fpr"]), flush=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print("Wrote threshold analysis: {}".format(output), flush=True)


if __name__ == "__main__":
    main()
