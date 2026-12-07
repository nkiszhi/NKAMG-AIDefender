#!/usr/bin/env python3
"""Train a fresh, isolated 10-model pilot and evaluate it on a holdout CSV.

This is a baseline/feasibility runner, not the production retraining or tuning
pipeline. It writes to a new output directory and never touches model_27d_v1.
The pilot treats Tranco domains as project-defined benign samples. Maltrail
malicious-intelligence positives do not specifically establish DGA generation;
the output manifest records this distinction.
"""
import argparse
import csv
import hashlib
import json
import os
import pickle
import sys
import time
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, average_precision_score,
                             balanced_accuracy_score, confusion_matrix,
                             f1_score, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.base import clone
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
os.chdir(str(ROOT))
sys.path.insert(0, str(ROOT))
os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
os.environ.setdefault("OMP_NUM_THREADS", "2")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "2")

EXPECTED_FEATURES = list(pd.read_csv(ROOT / "data" / "features" / "train_features.csv", nrows=0).columns[2:])
MODEL_TYPES = (
    ("KNN", "KNN_model.pkl", "KNN_train_scores.npy", "feeds.knn", "KNNClassifier", "KNN_clf"),
    ("SVM", "SVM_model.pkl", "SVM_train_scores.npy", "feeds.svm", "SVMClassifier", "SVM_clf"),
    ("GNB", "GNB_model.pkl", "GNB_train_scores.npy", "feeds.naivebayes", "GNBClassifier", "GNB_clf"),
    ("LR", "LR_model.pkl", "LR_train_scores.npy", "feeds.logisticregression", "LRClassifier", "LR_clf"),
    ("DT", "DT_model.pkl", "DT_train_scores.npy", "feeds.decisiontree", "DTClassifier", "DT_clf"),
    ("RF", "RF_model.pkl", "RF_train_scores.npy", "feeds.randomforest", "RFClassifier", "RF_clf"),
    ("AdaBoost", "AdaBoost_model.pkl", "AdaBoost_train_scores.npy", "feeds.adaboost", "ADABoostClassifier", "AdaBoost_clf"),
    ("GBDT", "GBDT_model.pkl", "GBDT_train_scores.npy", "feeds.gbdt", "GBDTClassifier", "GBDT_clf"),
    ("XGBoost", "XGBoost_model.pkl", "XGBoost_train_scores.npy", "feeds.my_xgboost", "XGBoostClassifier", "XGBoost_clf"),
)


def sha256_file(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_feature_csv(path):
    frame = pd.read_csv(path)
    expected = ["domain_name", "label"] + EXPECTED_FEATURES
    if list(frame.columns) != expected:
        raise ValueError("{} must have columns domain_name,label plus the project's ordered 27 features".format(path))
    if frame.empty or frame["label"].nunique() != 2:
        raise ValueError("{} must contain both labels 0 and 1".format(path))
    if frame["domain_name"].isnull().any() or frame["domain_name"].duplicated().any():
        raise ValueError("{} has an empty or duplicate domain_name".format(path))
    x = frame[EXPECTED_FEATURES].apply(pd.to_numeric, errors="coerce").to_numpy(dtype=np.float64)
    y = pd.to_numeric(frame["label"], errors="raise").to_numpy(dtype=np.int64)
    if not np.isfinite(x).all() or not set(np.unique(y)).issubset({0, 1}):
        raise ValueError("{} contains non-finite features or labels outside {0,1}".format(path))
    return frame, x, y


def score_model(model, x, y):
    predicted = model.predict(x).astype(int)
    probability = model.predict_proba(x)[:, 1]
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    return {
        "accuracy": float(accuracy_score(y, predicted)),
        "balanced_accuracy": float(balanced_accuracy_score(y, predicted)),
        "precision": float(precision_score(y, predicted, zero_division=0)),
        "recall": float(recall_score(y, predicted, zero_division=0)),
        "f1": float(f1_score(y, predicted, zero_division=0)),
        "auprc": float(average_precision_score(y, probability)),
        "roc_auc": float(roc_auc_score(y, probability)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else None,
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
        "threshold": 0.5,
    }


TUNING_GRIDS = {
    "KNN": [
        {"n_neighbors": 3, "weights": "uniform"},
        {"n_neighbors": 5, "weights": "distance"},
        {"n_neighbors": 9, "weights": "distance"},
    ],
    # Large C values made the legacy probability-enabled libsvm search
    # disproportionately slow on the full feature batch and did not improve
    # the observed validation AUPRC. Keep the bounded search in the validated
    # low-C range for this CPU-only runtime.
    "SVM": [{"C": 0.01}, {"C": 0.1}],
    "GNB": [{"var_smoothing": 1e-11}, {"var_smoothing": 1e-9}, {"var_smoothing": 1e-7}],
    "LR": [{"C": 0.1}, {"C": 1.0}, {"C": 10.0}],
    "DT": [
        {"max_depth": 8, "min_samples_leaf": 1},
        {"max_depth": 16, "min_samples_leaf": 3},
        {"max_depth": None, "min_samples_leaf": 5},
    ],
    "RF": [
        {"n_estimators": 100, "max_features": "sqrt", "min_samples_leaf": 1},
        {"n_estimators": 200, "max_features": "sqrt", "min_samples_leaf": 2},
        {"n_estimators": 150, "max_features": 0.75, "min_samples_leaf": 2},
    ],
    "AdaBoost": [
        {"n_estimators": 50, "learning_rate": 0.5},
        {"n_estimators": 100, "learning_rate": 0.8},
        {"n_estimators": 200, "learning_rate": 0.5},
    ],
    "GBDT": [
        {"n_estimators": 100, "learning_rate": 0.05, "max_depth": 2},
        {"n_estimators": 150, "learning_rate": 0.1, "max_depth": 2},
        {"n_estimators": 100, "learning_rate": 0.1, "max_depth": 3},
    ],
    "XGBoost": [
        {"n_estimators": 100, "learning_rate": 0.05, "max_depth": 3},
        {"n_estimators": 150, "learning_rate": 0.1, "max_depth": 3},
        {"n_estimators": 100, "learning_rate": 0.1, "max_depth": 5},
    ],
}


def load_class(class_path, class_name):
    module = __import__(class_path, fromlist=[class_name])
    return getattr(module, class_name)


def main():
    parser = argparse.ArgumentParser(description="Freshly train all 10 DGA models in a new pilot directory.")
    parser.add_argument("--train-features", required=True, help="27d CSV: domain_name,label plus ordered features")
    parser.add_argument("--holdout-features", required=True, help="independent 27d holdout CSV")
    parser.add_argument("--train-lstm", required=True, help="LSTM CSV with domain_name,label matching train rows")
    parser.add_argument("--holdout-lstm", required=True, help="LSTM CSV with domain_name,label matching holdout rows")
    parser.add_argument("--output", required=True, help="new output directory; existing directories are refused")
    parser.add_argument("--seed", type=int, default=27)
    parser.add_argument("--lstm-epochs", type=int, default=5, help="small-pilot baseline; not hyperparameter tuning")
    parser.add_argument("--tune", action="store_true", help="run bounded parameter search on an internal validation split")
    parser.add_argument("--holdout-groups", help="optional CSV mapping domain_name to a holdout reporting group")
    parser.add_argument("--comparison-holdout-features", help="optional frozen feature CSV used to compare old/new models on the exact same domains")
    parser.add_argument("--comparison-holdout-lstm", help="optional LSTM CSV aligned with --comparison-holdout-features")
    args = parser.parse_args()

    train_csv, holdout_csv = Path(args.train_features).resolve(), Path(args.holdout_features).resolve()
    train_lstm_csv, holdout_lstm_csv = Path(args.train_lstm).resolve(), Path(args.holdout_lstm).resolve()
    output = Path(args.output).resolve()
    for path in (train_csv, holdout_csv, train_lstm_csv, holdout_lstm_csv):
        if not path.is_file():
            raise SystemExit("Input file does not exist: {}".format(path))
    if output.exists():
        raise SystemExit("Refusing to overwrite existing output: {}".format(output))

    train_frame, x_train_all, y_train_all = read_feature_csv(train_csv)
    holdout_frame, x_holdout_raw, y_holdout = read_feature_csv(holdout_csv)
    holdout_groups = None
    if args.holdout_groups:
        groups_frame = pd.read_csv(args.holdout_groups)
        if list(groups_frame.columns) != ["domain_name", "group"] or groups_frame["domain_name"].duplicated().any():
            raise ValueError("holdout groups must have unique domain_name,group columns")
        groups_frame = groups_frame.set_index("domain_name").reindex(holdout_frame["domain_name"])
        if groups_frame["group"].isnull().any():
            raise ValueError("holdout groups do not cover every holdout feature row")
        holdout_groups = groups_frame["group"].astype(str).to_numpy()
    train_lstm_all = pd.read_csv(train_lstm_csv)
    holdout_lstm_all = pd.read_csv(holdout_lstm_csv)
    aligned_lstm = []
    for frame, names, label_name in (
        (train_lstm_all, train_frame, "train"),
        (holdout_lstm_all, holdout_frame, "holdout"),
    ):
        if list(frame.columns) != ["domain_name", "label"]:
            raise ValueError("LSTM CSV columns must be exactly domain_name,label")
        if frame["domain_name"].duplicated().any() or names["domain_name"].duplicated().any():
            raise ValueError("{} LSTM/feature input contains duplicate domains".format(label_name))
        # Feature extraction can fail on individual domains while retaining their
        # raw/LSTM rows. Align the LSTM view to the successful 27D rows so all ten
        # models train and evaluate on exactly the same samples.
        indexed = frame.set_index("domain_name", drop=False)
        missing = set(names["domain_name"]) - set(indexed.index)
        if missing:
            raise ValueError("{} LSTM input is missing {} domains present in 27D CSV".format(label_name, len(missing)))
        frame = indexed.loc[names["domain_name"].tolist()].reset_index(drop=True)
        if frame["label"].astype(int).tolist() != names["label"].astype(int).tolist():
            raise ValueError("{} LSTM labels do not match corresponding 27D rows".format(label_name))
        aligned_lstm.append(frame)
    train_lstm, holdout_lstm = aligned_lstm
    if set(np.unique(y_train_all)) != {0, 1} or set(np.unique(y_holdout)) != {0, 1}:
        raise ValueError("train and holdout must each contain both classes")

    split = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=args.seed)
    fit_idx, calibration_idx = next(split.split(x_train_all, y_train_all))
    x_fit_raw, x_cal_raw = x_train_all[fit_idx], x_train_all[calibration_idx]
    y_fit, y_cal = y_train_all[fit_idx], y_train_all[calibration_idx]
    scaler = StandardScaler().fit(x_fit_raw)
    x_fit, x_cal, x_holdout = scaler.transform(x_fit_raw), scaler.transform(x_cal_raw), scaler.transform(x_holdout_raw)
    if args.tune:
        tuning_split = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=args.seed + 1)
        search_fit_idx, search_val_idx = next(tuning_split.split(x_fit, y_fit))
        x_search_fit, x_search_val = x_fit[search_fit_idx], x_fit[search_val_idx]
        y_search_fit, y_search_val = y_fit[search_fit_idx], y_fit[search_val_idx]
    tuning_results = {}

    output.mkdir(parents=True)
    results = []
    fitted = {}
    prediction_scores = {}
    for name, model_filename, score_filename, module_name, class_name, attr in MODEL_TYPES:
        wrapper = load_class(module_name, class_name)()
        model = getattr(wrapper, attr)
        if name == "RF":
            model.set_params(n_jobs=2)
        if name == "XGBoost":
            model.set_params(n_jobs=2, use_label_encoder=False, eval_metric="logloss")
        if name == "LR":
            model.set_params(max_iter=2000)
        started = time.time()
        if args.tune:
            trials = []
            best_ap = -1.0
            best_params = None
            best_model = None
            for params in TUNING_GRIDS[name]:
                candidate = clone(model)
                candidate.set_params(**params)
                # libsvm probability=True performs an additional internal
                # cross-validation during every fit. Search the separating
                # margin first, then fit the selected probability model once.
                if name == "SVM":
                    candidate.set_params(probability=False)
                candidate.fit(x_search_fit, y_search_fit)
                validation_scores = (candidate.predict_proba(x_search_val)[:, 1]
                                     if hasattr(candidate, "predict_proba")
                                     else candidate.decision_function(x_search_val))
                validation_ap = float(average_precision_score(y_search_val, validation_scores))
                trials.append({"params": params, "validation_auprc": validation_ap})
                print("{} tuning {} validation AUPRC={:.4f}".format(name, params, validation_ap), flush=True)
                if validation_ap > best_ap:
                    best_ap, best_params = validation_ap, params
                    best_model = candidate
            model = clone(model)
            model.set_params(**best_params)
            model.fit(x_fit, y_fit)
            tuning_results[name] = {"selected_params": best_params, "validation_auprc": best_ap, "trials": trials}
        else:
            model.fit(x_fit, y_fit)
        fit_seconds = time.time() - started
        calibration_scores = model.predict_proba(x_cal)[:, 1]
        np.save(str(output / score_filename), np.sort(calibration_scores))
        with (output / model_filename).open("wb") as handle:
            pickle.dump(model, handle, protocol=pickle.HIGHEST_PROTOCOL)
        fitted[name] = {"wrapper": wrapper, "model": model}
        row = {"model": name, "fit_seconds": fit_seconds, "fit_rows": int(len(fit_idx)),
               "calibration_rows": int(len(calibration_idx)), "holdout_rows": int(len(y_holdout))}
        row.update(score_model(model, x_holdout, y_holdout))
        results.append(row)
        prediction_scores[name] = model.predict_proba(x_holdout)[:, 1]
        print("{} fit {:.2f}s; holdout F1={:.4f}, AUPRC={:.4f}".format(name, fit_seconds, row["f1"], row["auprc"]), flush=True)

    with (output / "standardscalar.pkl").open("wb") as handle:
        pickle.dump(scaler, handle, protocol=pickle.HIGHEST_PROTOCOL)

    # Train LSTM on exactly the same training and calibration row split.
    from keras.callbacks import EarlyStopping
    from keras.preprocessing import sequence
    from feeds.lstm import LSTMClassifier

    lstm_helper = LSTMClassifier()
    raw_domains = train_lstm["domain_name"].astype(str).tolist()
    seqs = []
    for domain in raw_domains:
        processed = lstm_helper.data_pro(domain)
        unknown = set(processed) - set(lstm_helper.valid_chars)
        if unknown:
            raise ValueError("LSTM preprocessing produced unsupported characters: {}".format(sorted(unknown)))
        seqs.append([lstm_helper.valid_chars[c] for c in processed])
    Xseq = sequence.pad_sequences(seqs, maxlen=lstm_helper.maxlen)
    holdout_domains = holdout_lstm["domain_name"].astype(str).tolist()
    holdout_seqs = []
    for domain in holdout_domains:
        processed = lstm_helper.data_pro(domain)
        unknown = set(processed) - set(lstm_helper.valid_chars)
        if unknown:
            raise ValueError("LSTM holdout preprocessing produced unsupported characters: {}".format(sorted(unknown)))
        holdout_seqs.append([lstm_helper.valid_chars[c] for c in processed])
    Xseq_holdout = sequence.pad_sequences(holdout_seqs, maxlen=lstm_helper.maxlen)

    started = time.time()
    if args.tune:
        from sklearn.metrics import average_precision_score as average_precision
        tune_lstm_split = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=args.seed + 2)
        lstm_fit_idx, lstm_val_idx = next(tune_lstm_split.split(Xseq[fit_idx], y_fit))
        lstm_tune_results = []
        best_lstm_ap, best_lstm_epochs = -1.0, 5
        import keras.backend as K
        import tensorflow as tf
        def set_tensorflow_seed(seed):
            if hasattr(tf, "random") and hasattr(tf.random, "set_seed"):
                tf.random.set_seed(seed)
            else:
                tf.compat.v1.set_random_seed(seed)
        for epoch_cap in (3, 5, 8):
            K.clear_session()
            np.random.seed(args.seed)
            set_tensorflow_seed(args.seed)
            trial_lstm = LSTMClassifier()
            trial_lstm.build_binary_model()
            history = trial_lstm.model.fit(
                Xseq[fit_idx][lstm_fit_idx], y_fit[lstm_fit_idx],
                batch_size=min(128, max(8, len(lstm_fit_idx))), epochs=epoch_cap,
                verbose=0, validation_data=(Xseq[fit_idx][lstm_val_idx], y_fit[lstm_val_idx]),
                callbacks=[EarlyStopping(monitor="val_loss", patience=2, restore_best_weights=True)],
            )
            tune_scores = trial_lstm.model.predict(Xseq[fit_idx][lstm_val_idx], batch_size=128, verbose=0).reshape(-1)
            tune_ap = float(average_precision(y_fit[lstm_val_idx], tune_scores))
            trained_epochs = len(history.history.get("loss", []))
            lstm_tune_results.append({"epoch_cap": epoch_cap, "trained_epochs": trained_epochs, "validation_auprc": tune_ap})
            print("LSTM tuning epochs={} validation AUPRC={:.4f}".format(epoch_cap, tune_ap), flush=True)
            if tune_ap > best_lstm_ap:
                best_lstm_ap, best_lstm_epochs = tune_ap, trained_epochs
        K.clear_session()
        np.random.seed(args.seed)
        set_tensorflow_seed(args.seed)
        lstm_helper = LSTMClassifier()
        lstm_helper.build_binary_model()
        lstm_helper.model.fit(
            Xseq[fit_idx], y_fit, batch_size=min(128, max(8, len(fit_idx))),
            epochs=max(1, best_lstm_epochs), verbose=0,
        )
        tuning_results["LSTM"] = {"selected_epochs": max(1, best_lstm_epochs), "validation_auprc": best_lstm_ap, "trials": lstm_tune_results}
    else:
        lstm_helper.build_binary_model()
        lstm_helper.model.fit(
            Xseq[fit_idx], y_fit, batch_size=min(128, max(8, len(fit_idx))),
            epochs=args.lstm_epochs, verbose=0,
            validation_data=(Xseq[calibration_idx], y_cal),
            callbacks=[EarlyStopping(monitor="val_loss", patience=2, restore_best_weights=True)],
        )
    lstm_seconds = time.time() - started
    calibration_lstm_scores = lstm_helper.model.predict(Xseq[calibration_idx], batch_size=128, verbose=0).reshape(-1)
    np.savetxt(str(output / "LSTM_train_scores.csv"), np.sort(calibration_lstm_scores)[::-1], delimiter=",")
    (output / "LSTM_model.json").write_text(lstm_helper.model.to_json(), encoding="utf-8")
    lstm_helper.model.save_weights(str(output / "LSTM_model.h5"))
    holdout_lstm_scores = lstm_helper.model.predict(Xseq_holdout, batch_size=128, verbose=0).reshape(-1)
    prediction_scores["LSTM"] = holdout_lstm_scores
    y_lstm_pred = (holdout_lstm_scores > 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_holdout, y_lstm_pred, labels=[0, 1]).ravel()
    lstm_row = {
        "model": "LSTM", "fit_seconds": lstm_seconds, "fit_rows": int(len(fit_idx)),
        "calibration_rows": int(len(calibration_idx)), "holdout_rows": int(len(y_holdout)),
        "accuracy": float(accuracy_score(y_holdout, y_lstm_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_holdout, y_lstm_pred)),
        "precision": float(precision_score(y_holdout, y_lstm_pred, zero_division=0)),
        "recall": float(recall_score(y_holdout, y_lstm_pred, zero_division=0)),
        "f1": float(f1_score(y_holdout, y_lstm_pred, zero_division=0)),
        "auprc": float(average_precision_score(y_holdout, holdout_lstm_scores)),
        "roc_auc": float(roc_auc_score(y_holdout, holdout_lstm_scores)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else None,
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp), "threshold": 0.5,
    }
    results.append(lstm_row)
    print("LSTM fit {:.2f}s; holdout F1={:.4f}, AUPRC={:.4f}".format(lstm_seconds, lstm_row["f1"], lstm_row["auprc"]), flush=True)

    grouped_results = {}
    if holdout_groups is not None:
        for group in sorted(set(holdout_groups)):
            mask = holdout_groups == group
            if len(np.unique(y_holdout[mask])) < 2:
                grouped_results[group] = {"rows": int(mask.sum()), "label_counts": {str(k): int(v) for k, v in pd.Series(y_holdout[mask]).value_counts().items()}, "models": {}}
                for name, _, _, _, _, _ in MODEL_TYPES:
                    pred = fitted[name]["model"].predict(x_holdout[mask]).astype(int)
                    tn_g, fp_g, fn_g, tp_g = confusion_matrix(y_holdout[mask], pred, labels=[0, 1]).ravel()
                    grouped_results[group]["models"][name] = {"recall_tpr": float(tp_g / (tp_g + fn_g)) if (tp_g + fn_g) else None, "false_positive_rate": float(fp_g / (fp_g + tn_g)) if (fp_g + tn_g) else None, "tn": int(tn_g), "fp": int(fp_g), "fn": int(fn_g), "tp": int(tp_g)}
                pred = (holdout_lstm_scores[mask] > 0.5).astype(int)
                tn_g, fp_g, fn_g, tp_g = confusion_matrix(y_holdout[mask], pred, labels=[0, 1]).ravel()
                grouped_results[group]["models"]["LSTM"] = {"recall_tpr": float(tp_g / (tp_g + fn_g)) if (tp_g + fn_g) else None, "false_positive_rate": float(fp_g / (fp_g + tn_g)) if (fp_g + tn_g) else None, "tn": int(tn_g), "fp": int(fp_g), "fn": int(fn_g), "tp": int(tp_g)}
                continue
            grouped_results[group] = {}
            for name, _, _, module_name, class_name, attr in MODEL_TYPES:
                grouped_results[group][name] = score_model(fitted[name]["model"], x_holdout[mask], y_holdout[mask])
            grouped_results[group]["LSTM"] = {
                "rows": int(mask.sum()),
                "label_counts": {str(k): int(v) for k, v in pd.Series(y_holdout[mask]).value_counts().items()},
                "accuracy": float(accuracy_score(y_holdout[mask], (holdout_lstm_scores[mask] > 0.5).astype(int))),
                "precision": float(precision_score(y_holdout[mask], (holdout_lstm_scores[mask] > 0.5).astype(int), zero_division=0)),
                "recall": float(recall_score(y_holdout[mask], (holdout_lstm_scores[mask] > 0.5).astype(int), zero_division=0)),
                "false_positive_rate": None,
            }
            if set(np.unique(y_holdout[mask])) == {0, 1}:
                pred = (holdout_lstm_scores[mask] > 0.5).astype(int)
                tn_g, fp_g, fn_g, tp_g = confusion_matrix(y_holdout[mask], pred, labels=[0, 1]).ravel()
                grouped_results[group]["LSTM"]["false_positive_rate"] = float(fp_g / (fp_g + tn_g)) if (fp_g + tn_g) else None
                grouped_results[group]["LSTM"]["tn"] = int(tn_g); grouped_results[group]["fp"] = int(fp_g)
                grouped_results[group]["fn"] = int(fn_g); grouped_results[group]["tp"] = int(tp_g)

    comparison_results = {}
    if args.comparison_holdout_features:
        comp_frame, x_comp_raw, y_comp = read_feature_csv(args.comparison_holdout_features)
        x_comp = scaler.transform(x_comp_raw)
        for name, _, _, module_name, class_name, attr in MODEL_TYPES:
            comparison_results[name] = score_model(fitted[name]["model"], x_comp, y_comp)
        if not args.comparison_holdout_lstm:
            raise ValueError("--comparison-holdout-lstm is required with --comparison-holdout-features")
        comp_lstm = pd.read_csv(args.comparison_holdout_lstm)
        comp_lstm = comp_lstm.set_index("domain_name").loc[comp_frame["domain_name"]].reset_index()
        comp_seq = []
        for domain in comp_lstm["domain_name"].astype(str):
            processed = lstm_helper.data_pro(domain)
            comp_seq.append([lstm_helper.valid_chars[c] for c in processed])
        X_comp_seq = sequence.pad_sequences(comp_seq, maxlen=lstm_helper.maxlen)
        comp_scores = lstm_helper.model.predict(X_comp_seq, batch_size=128, verbose=0).reshape(-1)
        comp_pred = (comp_scores > 0.5).astype(int)
        tn_c, fp_c, fn_c, tp_c = confusion_matrix(y_comp, comp_pred, labels=[0, 1]).ravel()
        comparison_results["LSTM"] = {
            "accuracy": float(accuracy_score(y_comp, comp_pred)),
            "precision": float(precision_score(y_comp, comp_pred, zero_division=0)),
            "recall": float(recall_score(y_comp, comp_pred, zero_division=0)),
            "f1": float(f1_score(y_comp, comp_pred, zero_division=0)),
            "auprc": float(average_precision_score(y_comp, comp_scores)),
            "roc_auc": float(roc_auc_score(y_comp, comp_scores)),
            "false_positive_rate": float(fp_c / (fp_c + tn_c)) if (tn_c + fp_c) else None,
            "tn": int(tn_c), "fp": int(fp_c), "fn": int(fn_c), "tp": int(tp_c),
            "rows": int(len(y_comp)),
        }

    # Verify all artifacts reload through the project's existing wrappers.
    reload_checks = {}
    for name, _, _, module_name, class_name, _ in MODEL_TYPES:
        wrapper = load_class(module_name, class_name)()
        wrapper.load(str(output))
        label, score, p_value = wrapper.predict_single_dname(str(output), str(holdout_frame.iloc[0]["domain_name"]))
        reload_checks[name] = {"label": int(label), "score": float(score), "p_value": float(p_value)}
    reloaded_lstm = LSTMClassifier()
    reloaded_lstm.load(str(output))
    label, score, p_value = reloaded_lstm.predict_single_dname(str(output), str(holdout_frame.iloc[0]["domain_name"]))
    reload_checks["LSTM"] = {"label": int(label), "score": float(score), "p_value": float(p_value)}

    metrics_path = output / "metrics.json"
    metrics_payload = {
        "evaluation_status": "weak_label_pilot",
        "warning": "label=0 is a Tranco domain treated as a benign/white sample by the project data definition. label=1 is a Maltrail malicious-intel threat candidate and does not specifically prove DGA generation. Balanced pilot metrics alone do not establish real-world accuracy or deployment performance.",
        "label_semantics": {"1": "malicious_intel_candidate_not_dga_verified", "0": "benign_tranco"},
        "split": "2025 Maltrail train; 2026 Maltrail holdout; Tranco benign samples are disjoint",
        "models": results,
        "parameter_tuning": {"enabled": bool(args.tune), "selection_metric": "internal_validation_AUPRC", "models": tuning_results},
        "artifact_reload_checks": reload_checks,
        "grouped_holdout_metrics": grouped_results,
        "frozen_comparison_holdout": {
            "features_csv": args.comparison_holdout_features,
            "features_sha256": sha256_file(args.comparison_holdout_features) if args.comparison_holdout_features else None,
            "metrics": comparison_results,
        } if args.comparison_holdout_features else None,
    }
    metrics_path.write_text(json.dumps(metrics_payload, ensure_ascii=False, indent=2), encoding="utf-8")
    pd.DataFrame(results).to_csv(output / "metrics.csv", index=False, encoding="utf-8-sig")
    manifest = {
        "created_at": datetime.now().astimezone().isoformat(),
        "all_ten_models_retrained": True,
        "hyperparameter_tuning": bool(args.tune),
        "parameter_tuning": {"enabled": bool(args.tune), "selection_metric": "internal_validation_AUPRC", "models": tuning_results},
        "lstm_epochs_max": max(1, tuning_results.get("LSTM", {}).get("selected_epochs", args.lstm_epochs)),
        "train_features_csv": str(train_csv), "train_features_sha256": sha256_file(train_csv),
        "holdout_features_csv": str(holdout_csv), "holdout_features_sha256": sha256_file(holdout_csv),
        "train_lstm_csv": str(train_lstm_csv), "holdout_lstm_csv": str(holdout_lstm_csv),
        "train_rows": int(len(train_frame)), "holdout_rows": int(len(holdout_frame)),
        "train_label_counts": {str(k): int(v) for k, v in train_frame["label"].value_counts().sort_index().items()},
        "holdout_label_counts": {str(k): int(v) for k, v in holdout_frame["label"].value_counts().sort_index().items()},
        "features": EXPECTED_FEATURES,
        "warning": metrics_payload["warning"],
        "reload_checks": reload_checks,
        "holdout_groups_csv": args.holdout_groups,
        "comparison_holdout_features_csv": args.comparison_holdout_features,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print("All 10 pilot models freshly trained and reload-checked. Candidate artifacts: {}".format(output), flush=True)
    print("Pilot metrics reflect Maltrail threat tags versus Tranco benign samples; Maltrail tags do not specifically prove DGA generation. No existing service models were changed.", flush=True)


if __name__ == "__main__":
    main()
