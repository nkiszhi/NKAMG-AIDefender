import argparse
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.chdir(str(ROOT))
sys.path.insert(0, str(ROOT))
os.environ.setdefault('MPLBACKEND', 'Agg')

BASELINE = ROOT / 'data' / 'model_27d_v1'
TRAIN_CSV = ROOT / 'data' / 'features' / 'train_features.csv'
CARRIED_MODELS = (
    'KNN_model.pkl', 'KNN_train_scores.npy',
    'SVM_model.pkl', 'SVM_train_scores.npy',
    'GNB_model.pkl', 'GNB_train_scores.npy',
    'LSTM_model.json', 'LSTM_model.h5', 'LSTM_train_scores.csv',
    'standardscalar.pkl',
)


def main():
    parser = argparse.ArgumentParser(description='Create a new 27-feature model set; never overwrites an existing output directory.')
    parser.add_argument('--output', default='data/model_27d_v2', help='New output directory (must not already exist)')
    parser.add_argument('--train-csv', default=str(TRAIN_CSV), help='Preprocessed training CSV with domain_name, label and 27 features')
    args = parser.parse_args()

    output = (ROOT / args.output).resolve()
    if output.exists():
        raise SystemExit('Refusing to overwrite existing output: {}'.format(output))
    train_csv = Path(args.train_csv).resolve()
    if not train_csv.is_file():
        raise SystemExit('Training CSV does not exist: {}'.format(train_csv))

    output.mkdir(parents=True)
    try:
        for name in CARRIED_MODELS:
            shutil.copy2(str(BASELINE / name), str(output / name))

        from feeds.logisticregression import LRClassifier
        from feeds.decisiontree import DTClassifier
        from feeds.randomforest import RFClassifier
        from feeds.adaboost import ADABoostClassifier
        from feeds.gbdt import GBDTClassifier
        from feeds.my_xgboost import XGBoostClassifier

        trainers = (
            ('LR', LRClassifier), ('DT', DTClassifier), ('RF', RFClassifier),
            ('AdaBoost', ADABoostClassifier), ('GBDT', GBDTClassifier),
            ('XGBoost', XGBoostClassifier),
        )
        for name, classifier in trainers:
            print('Training {}'.format(name), flush=True)
            classifier().train(str(output), str(train_csv))
    except Exception:
        shutil.rmtree(str(output), ignore_errors=True)
        raise

    print('Created candidate model set at {}'.format(output))
    print('Update config.ini [files] model_path only after validating this candidate.')


if __name__ == '__main__':
    main()
