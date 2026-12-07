# -*- coding: utf-8 -*-
"""Export one fusion policy per target false-positive-rate tier.

The weights, the quantile knots and the stacker are fitted once on the
calibration role; only the decision threshold changes between tiers.  That
makes the operating point a deployment choice instead of a model-side
constant: the same bundle and the same fusion rule serve every tier, and the
operator selects one with ``CODEFENDER_FUSION_POLICY``.

    python -B -X utf8 train/export_fusion_tiers.py \
        --calibration runs/<run>/scores_calibration.npz \
        --out-dir runs/<run>/fusion_tiers \
        --tiers 0.0005,0.001,0.002,0.005,0.01,0.02

Every tier is fitted on the calibration role only; the test role is never
read here.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import numpy as np

from engine.fusion_policy import FusionPolicy
from train.export_fusion_policy import fit as fit_policy
from train.fusion_lab import load_cache


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--calibration", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--tiers", default="0.0005,0.001,0.002,0.005,0.01,0.02")
    parser.add_argument("--top-k", type=int, default=3)
    parser.add_argument("--min-auc", type=float, default=0.55)
    parser.add_argument("--seed", type=int, default=20261126)
    args = parser.parse_args(argv)

    calibration = load_cache(args.calibration)
    tiers = [float(value) for value in args.tiers.split(",") if value.strip()]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for target in tiers:
        document = fit_policy(calibration, args.top_k, target, args.min_auc, args.seed)
        policy = FusionPolicy.from_document(document)
        fused = policy.fuse(calibration["scores"], calibration["models"])
        labels = calibration["labels"]
        positives = int(labels.sum())
        negatives = len(labels) - positives
        tp = int(((fused > policy.threshold) & (labels == 1)).sum())
        fp = int(((fused > policy.threshold) & (labels == 0)).sum())
        name = "fusion_policy_fpr%g.json" % target
        path = args.out_dir / name
        path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
        rows.append({
            "target_fpr": target,
            "file": name,
            "threshold": round(float(policy.threshold), 6),
            "calibration_fp": fp,
            "calibration_fn": positives - tp,
            "calibration_fpr": round(fp / max(negatives, 1), 6),
            "calibration_recall": round(tp / max(positives, 1), 6),
            "fingerprint": policy.fingerprint,
        })
    print("%-10s %-28s %-10s %-9s %-9s %s" % ("target", "file", "threshold",
                                               "cal_fp", "cal_fpr", "cal_recall"))
    for row in rows:
        print("%-10.4f %-28s %-10.6f %-9d %-9.5f %.4f" % (
            row["target_fpr"], row["file"], row["threshold"], row["calibration_fp"],
            row["calibration_fpr"], row["calibration_recall"]))
    (args.out_dir / "tiers.json").write_text(
        json.dumps({"calibration": str(args.calibration), "top_k": args.top_k,
                    "min_auc": args.min_auc, "seed": args.seed, "tiers": rows},
                   ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())