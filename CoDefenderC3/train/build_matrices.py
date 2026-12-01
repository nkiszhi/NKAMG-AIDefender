"""Materialize the training matrices for the four-role dataset.

``retrain_loader.get_split`` assembles the per-role matrices and publishes
them behind a ``current.json`` pointer, but it only does so when it is called
from inside a training run.  Calling it up front separates the expensive part
(re-reading and re-hashing every source file) from the training itself, so the
run does not start with hours of silence.

Usage:
    python -B -X utf8 train/build_matrices.py \
        --dataset /data/v9 --cache-dir /cache/v9_full \
        --contract /cache/v9_full/feature_contract.json \
        --roles train,model_val,calibration
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time

try:
    from .retrain_loader import RetrainSplitLoader
except ImportError:
    from retrain_loader import RetrainSplitLoader


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--cache-dir", required=True, type=Path)
    parser.add_argument("--contract", required=True, type=Path)
    parser.add_argument("--roles", default="train,model_val,calibration")
    parser.add_argument("--report-out", default="")
    args = parser.parse_args(argv)

    loader = RetrainSplitLoader(args.dataset, contract=args.contract, cache_dir=args.cache_dir)
    loader.load()
    views = list(loader.contract.view_names)
    print("[矩阵] 样本 %d 个，视角 %s" % (len(loader.samples), ", ".join(views)), flush=True)

    report = {"schema": "retrain-matrix-build-v1",
              "timestamp": datetime.now(timezone.utc).isoformat(),
              "dataset": str(args.dataset.resolve()),
              "cache_dir": str(args.cache_dir.resolve()),
              "views": views, "roles": {}}
    for role in [r.strip() for r in args.roles.split(",") if r.strip()]:
        started = time.monotonic()
        batch = loader.get_split(role, views=views)
        elapsed = time.monotonic() - started
        report["roles"][role] = {
            "covered": batch.report["covered"],
            "requested": batch.report["requested"],
            "excluded": batch.report["excluded"],
            "coverage": batch.report["coverage"],
            "seconds": round(elapsed, 1),
            "matrix_fingerprint": batch.matrix_fingerprint,
        }
        print("[矩阵] %-12s 覆盖 %s/%s  用时 %.0fs"
              % (role, batch.report["covered"], batch.report["requested"], elapsed), flush=True)
        for array in list(batch.views.values()):
            if getattr(array, "_mmap", None) is not None:
                array._mmap.close()

    if args.report_out:
        Path(args.report_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report_out).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                                         encoding="utf-8")
    incomplete = [r for r, v in report["roles"].items() if v["excluded"] or v["coverage"] < 1]
    if incomplete:
        print("[X] 这些角色没有取满: %s" % ", ".join(incomplete))
        return 2
    print("[OK] 矩阵全部就绪")
    return 0


if __name__ == "__main__":
    sys.exit(main())
