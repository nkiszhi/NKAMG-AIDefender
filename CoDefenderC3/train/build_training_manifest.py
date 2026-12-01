"""Turn a resolved manifest into the final training manifest, with a gate report.

``resolve_sample_paths.py`` maps a selection manifest onto the sample store and
records ``exists`` / ``readable`` / ``length_match`` per row.  That is a
*report*, not a decision: a training manifest must not contain rows whose file
is missing, truncated, unreadable, or whose label is still ambiguous.

Gate rules (all must hold):

* ``exists``    - the file was found in the store
* ``readable``  - the file could be opened
* ``length_match`` - the file size equals the ledger size (truncated archives
  produce shorter files, and one of them also fails its content hash)
* ``label`` in the allowed set - ``plan_retrain_split.py`` flags a row whose
  sha256 also exists in the opposite class with ``label = 2``.  Those rows are
  ambiguous and must not be trained on; note that the loader only skips
  ``label < 0``, so a ``label = 2`` row would otherwise reach the training
  matrix with a target that is neither class.

The excluded rows are written to a separate ledger with their reason, so a
dropped sample is always visible instead of silently shrinking the dataset.

Usage:
    python -B -X utf8 train/build_training_manifest.py \
        --resolved ../retrain_plan/resolve_v8/resolved_manifest.csv \
        --resolution-report ../retrain_plan/resolve_v8/resolution_report.json \
        --out ../retrain_plan/training_manifest_v8.csv
"""
from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
import sys

csv.field_size_limit(10 * 1024 * 1024)

SCHEMA = "retrain-training-gate-v1"


def truthy(value):
    return str(value).strip().lower() in ("1", "true", "yes", "y")


def gate_reason(row, allowed_labels):
    """Return the reason a row must not be trained on, or None when it may."""
    if not truthy(row.get("exists", "")):
        return "missing"
    if not truthy(row.get("readable", "")):
        return "unreadable"
    if not truthy(row.get("length_match", "")):
        return "length_mismatch"
    label = str(row.get("label", "")).strip()
    if label not in allowed_labels:
        return "label_not_allowed"
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--resolved", required=True, help="resolved_manifest.csv")
    parser.add_argument("--resolution-report", default="", help="resolution_report.json")
    parser.add_argument("--out", required=True, help="final training manifest CSV")
    parser.add_argument("--excluded-out", default="", help="excluded rows CSV")
    parser.add_argument("--gate-report", default="", help="gate report JSON")
    parser.add_argument("--allow-labels", default="0,1")
    args = parser.parse_args(argv)

    allowed_labels = {v.strip() for v in args.allow_labels.split(",") if v.strip()}
    if not allowed_labels:
        raise SystemExit("[X] --allow-labels 不能为空")

    kept = []
    excluded = []
    reasons = Counter()
    per_split = defaultdict(Counter)
    per_split_total = defaultdict(Counter)

    def split_counter():
        return Counter({"rows": 0})

    per_split = defaultdict(split_counter)
    per_split_total = defaultdict(split_counter)

    with open(args.resolved, "r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = list(reader.fieldnames or [])
        for row in reader:
            split = (row.get("split") or "").strip()
            label = (row.get("label") or "").strip()
            per_split_total[split]["rows"] += 1
            per_split_total[split]["label_" + label] += 1
            reason = gate_reason(row, allowed_labels)
            if reason is None:
                kept.append(row)
                per_split[split]["rows"] += 1
                per_split[split]["label_" + label] += 1
            else:
                reasons[reason] += 1
                excluded.append({"sha256": (row.get("sha256") or "").strip(),
                                 "label": label, "split": split,
                                 "scope": (row.get("month") or "").strip(),
                                 "reason": reason,
                                 "resolved_path": (row.get("resolved_path") or "").strip()})

    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in kept:
            writer.writerow(row)

    excluded_path = args.excluded_out
    if not excluded_path:
        excluded_path = os.path.join(out_dir or ".", "excluded_rows.csv")
    with open(excluded_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["sha256", "label", "split", "scope",
                                                    "reason", "resolved_path"])
        writer.writeheader()
        for row in excluded:
            writer.writerow(row)

    resolution = {}
    if args.resolution_report and os.path.exists(args.resolution_report):
        with open(args.resolution_report, "r", encoding="utf-8") as handle:
            resolution = json.load(handle)

    report = {
        "schema": SCHEMA,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "resolved": os.path.abspath(args.resolved),
        "training_manifest": os.path.abspath(args.out),
        "excluded_ledger": os.path.abspath(excluded_path),
        "allowed_labels": sorted(allowed_labels),
        "rows_in": sum(c["rows"] for c in per_split_total.values()),
        "rows_kept": len(kept),
        "rows_excluded": len(excluded),
        "excluded_by_reason": dict(reasons.most_common()),
        # Every split that appeared in the input is reported, even when it
        # kept nothing: a split vanishing from the report is exactly the
        # "silently smaller dataset" this tool exists to prevent.
        "per_split_kept": {k: dict(per_split[k]) for k in sorted(per_split_total)},
        "per_split_total": {k: dict(v) for k, v in sorted(per_split_total.items())},
        "resolution": {
            "hash_checked": resolution.get("hash_checked"),
            "hash_mismatch": resolution.get("hash_mismatch", []),
            "not_found": resolution.get("not_found", []),
            "length_mismatch": resolution.get("length_mismatch", []),
            "unreadable": resolution.get("unreadable", []),
        },
    }
    if args.gate_report:
        with open(args.gate_report, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")

    print("[OK] 输入 %d 行 -> 保留 %d 行，剔除 %d 行 %s"
          % (report["rows_in"], report["rows_kept"], report["rows_excluded"],
             dict(reasons.most_common())))
    for split in sorted(per_split_total):
        counts = per_split[split]
        print("    %-6s 保留 %7d 行 (benign %6d / malicious %6d)"
              % (split, counts["rows"], counts["label_0"], counts["label_1"]))
    print("写出: %s" % args.out)
    print("剔除台账: %s" % excluded_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
