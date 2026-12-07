import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.chdir(str(ROOT))
sys.path.insert(0, str(ROOT))

from dga_detection import MultiModelDetection  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description='Run the local ten-model DGA detector')
    parser.add_argument('domain', help='A domain name such as example.com (not a full URL)')
    args = parser.parse_args()

    detector = MultiModelDetection()
    per_model, verdict = detector.multi_predict_single_dname(args.domain)
    payload = {'domain': args.domain, 'verdict': verdict, 'models': per_model}
    print(json.dumps(payload, ensure_ascii=False, indent=2, default=lambda value: value.item() if hasattr(value, 'item') else str(value)))


if __name__ == '__main__':
    main()
