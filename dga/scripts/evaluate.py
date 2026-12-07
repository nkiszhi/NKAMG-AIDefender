import json
import os
import pickle
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

ROOT = Path(__file__).resolve().parents[1]
os.chdir(str(ROOT))
sys.path.insert(0, str(ROOT))

from feeds.lstm import LSTMClassifier  # noqa: E402
from keras.preprocessing import sequence  # noqa: E402


def metrics(name, model, X, y):
    started = time.perf_counter()
    prediction = np.asarray(model.predict(X)).astype(int).reshape(-1)
    seconds = time.perf_counter() - started
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    return {
        'model': name,
        'n': int(len(y)),
        'accuracy': accuracy_score(y, prediction),
        'precision': precision_score(y, prediction, zero_division=0),
        'recall': recall_score(y, prediction, zero_division=0),
        'f1': f1_score(y, prediction, zero_division=0),
        'tn_fp_fn_tp': [int(tn), int(fp), int(fn), int(tp)],
        'predict_seconds': seconds,
    }


def main():
    model_dir = ROOT / 'data' / 'model_27d_v1'
    frame = pd.read_csv(ROOT / 'data' / 'features' / 'test_features.csv')
    X = frame.drop(columns=['domain_name', 'label']).to_numpy(dtype=float)
    y = frame['label'].to_numpy(dtype=int)
    models = (
        ('KNN', 'KNN_model.pkl'), ('SVM', 'SVM_model.pkl'), ('GaussianNB', 'GNB_model.pkl'),
        ('LR', 'LR_model.pkl'), ('DT', 'DT_model.pkl'), ('RF', 'RF_model.pkl'),
        ('AdaBoost', 'AdaBoost_model.pkl'), ('GBDT', 'GBDT_model.pkl'), ('XGBoost', 'XGBoost_model.pkl'),
    )
    results = []
    for name, filename in models:
        with open(model_dir / filename, 'rb') as handle:
            model = pickle.load(handle)
        results.append(metrics(name, model, X, y))

    lstm = LSTMClassifier()
    lstm.load(str(model_dir))
    text_frame = frame.iloc[:, 0:2].copy()
    text_frame['domain_name'] = text_frame['domain_name'].apply(lstm.data_pro)
    strings = text_frame['domain_name'].tolist()
    sequences = [[lstm.valid_chars[character] for character in value] for value in strings]
    padded = sequence.pad_sequences(sequences, maxlen=lstm.maxlen)
    started = time.perf_counter()
    probabilities = lstm.model.predict_proba(padded, batch_size=lstm.batch_size, verbose=0).flatten()
    seconds = time.perf_counter() - started
    prediction = (probabilities > 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    results.append({
        'model': 'LSTM', 'n': int(len(y)),
        'accuracy': accuracy_score(y, prediction),
        'precision': precision_score(y, prediction, zero_division=0),
        'recall': recall_score(y, prediction, zero_division=0),
        'f1': f1_score(y, prediction, zero_division=0),
        'tn_fp_fn_tp': [int(tn), int(fp), int(fn), int(tp)],
        'predict_seconds': seconds,
    })
    print(json.dumps(results, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
