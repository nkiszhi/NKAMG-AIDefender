"""Build the balanced selection the MalGraph pipeline expects.

``retrain_malgraph_contract.make_plan`` wants a JSONL selection with eight
equal strata (benign/malicious x dll32/dll64/exe32/exe64), every row marked
``final_quota_met`` and carrying the fields the graph extractor needs.  The
upstream builds that selection with its own sampler; this tool derives it from
the same gated manifest the rest of the retrain uses, so MalGraph trains on
the same samples as the other models instead of a parallel, unrelated set.

Only samples whose disassembly succeeded are eligible: MalGraph builds its own
CFG/FCG, and a sample that yields no instructions has no graph.

Usage:
    python -B -X utf8 train/build_malgraph_selection.py \
        --manifest ../docs/test-records/retrain_training_manifest_2026-11-17_v9.csv \
        --extracted ../retrain_audit/extracted_ok_full.txt \
        --out ../retrain_audit/malgraph_selection.jsonl
"""
from __future__ import annotations

import argparse
import csv
from collections import Counter
import json
import os
from pathlib import Path
import sys

csv.field_size_limit(10 * 1024 * 1024)

LABELS = {"0": "benign", "1": "malicious"}
PE_TYPES = ("dll32", "dll64", "exe32", "exe64")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--extracted", required=True, type=Path,
                        help="file with one sha256 per line: the samples that extracted")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--all", action="store_true",
                        help="keep every eligible row per stratum (proportional strata)")
    parser.add_argument("--quota", type=int, default=0,
                        help="samples per stratum (0 = the smallest stratum)")
    args = parser.parse_args(argv)

    extracted = set()
    with args.extracted.open("r", encoding="utf-8") as handle:
        for line in handle:
            value = line.strip().lower()
            if value:
                extracted.add(value)
    if not extracted:
        raise SystemExit("[X] 抽取成功清单为空: %s" % args.extracted)

    strata = Counter()
    rows = []
    with args.manifest.open("r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            sha = (row.get("sha256") or "").strip().lower()
            if sha not in extracted:
                continue
            label = (row.get("label") or "").strip()
            pe_type = (row.get("filetype") or "").strip().lower()
            if label not in LABELS or pe_type not in PE_TYPES:
                continue
            path = (row.get("resolved_path") or "").strip()
            if not path or not os.path.exists(path):
                continue
            size = int(row.get("size") or 0)
            if size <= 0:
                continue
            stat = os.stat(path)
            strata[(LABELS[label], pe_type)] += 1
            rows.append({
                "sha256": sha,
                "label": LABELS[label],
                "pe_type": pe_type,
                "selection_status": "final_quota_met",
                "ssdeep": (row.get("ssdeep") or "").strip(),
                "source_path": path,
                "size_bytes": size,
                "mtime_ns": stat.st_mtime_ns,
                "family": (row.get("family") or "").strip(),
            })

    if len(strata) != 8:
        raise SystemExit("[X] 需要 8 个分层，实际 %d 个: %s" % (len(strata), dict(strata)))
    quota = None if args.all else (args.quota or min(strata.values()))
    if quota is None:
        quota_label = "all"
    if quota is not None and quota <= 0:
        raise SystemExit("[X] 配额为 0")

    kept = Counter()
    selected = []
    for row in sorted(rows, key=lambda r: (r["label"], r["pe_type"], r["sha256"])):
        key = (row["label"], row["pe_type"])
        if quota is not None and kept[key] >= quota:
            continue
        kept[key] += 1
        selected.append(row)

    for key in strata:
        expected = strata[key] if quota is None else quota
        if kept[key] != expected:
            raise SystemExit("[X] 分层 %s 只凑到 %d 条（配额 %s）" % (key, kept[key], expected))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for row in selected:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")

    print("[OK] MalGraph selection: %d 个样本（每层 %s）-> %s"
          % (len(selected), quota if quota is not None else "all", args.out))
    print("     各层供给: %s" % dict(sorted(strata.items())))
    print("     角色比例 train/model_val/calibration/test = 0.60/0.15/0.10/0.15（上游 make_plan 固定）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
