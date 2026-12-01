"""Search the split layout (month windows x benign year cuts) for the biggest 1:1 set.

The sampler pairs ``min(malicious, benign)`` inside every
``filetype x size_bucket`` cell of every split, so the number of pairs a plan
can produce is decided by two independent assignments:

* **malicious side** - which months go to train / val / test
* **benign side**  - which production years go to train / val / test

When those two assignments are misaligned the plan throws away samples it
already has.  The 2026-11-17 T4 plan lost ~10k pairs that way: its benign
validation year was 2023, which only holds 3,028 samples, while the matching
malicious months offered 209,893.

This tool enumerates the candidate layouts and reports the achievable pair
count for each, so the window is chosen from measurements instead of from a
guess.  It is an *upper bound*: near-duplicate group isolation and the
availability filter are applied afterwards by ``plan_retrain_split.py``, which
is the authority for the final manifest.

Usage:
    python -B -X utf8 train/optimize_split_windows.py \
        --manifest-dir ../retrain \
        --available-dir <server listing dir> \
        --top 20
"""
from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
import re
import sys

csv.field_size_limit(10 * 1024 * 1024)

SCHEMA = "retrain-split-window-search-v1"

SIZE_BUCKETS = [(0, 64), (64, 256), (256, 1024), (1024, 4096), (4096, 16384),
                (16384, 65536), (65536, None)]
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def size_bucket(size):
    size_kb = size // 1024
    for low, high in SIZE_BUCKETS:
        if size_kb >= low and (high is None or size_kb < high):
            return "%d-%sKB" % (low, high if high is not None else "inf")
    return "unknown"


def read_rows(path):
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            yield row


def be_filetype(ext, arch):
    ext = (ext or "").strip().upper()
    arch = (arch or "").strip().lower()
    bit = "64" if arch in ("amd64", "x64", "x86_64") else "32"
    if ext == "EXE":
        return "exe" + bit
    if ext == "DLL":
        return "dll" + bit
    return (ext.lower() or "unknown") + bit


def load_available(listing_dir):
    available = {}
    if not listing_dir:
        return available
    if not os.path.isdir(listing_dir):
        raise SystemExit("[X] 可用性清单目录不存在: %s" % listing_dir)
    for name in sorted(os.listdir(listing_dir)):
        if not name.endswith(".txt"):
            continue
        stem = name[:-4]
        if stem == "benign_samples":
            scope = "benign"
        elif stem.startswith("malware_"):
            scope = stem[len("malware_"):].replace("_", "-")
        else:
            scope = stem.replace("_", "-")
        names = set()
        with open(os.path.join(listing_dir, name), "r", encoding="utf-8") as handle:
            for line in handle:
                value = line.strip().lower()
                if value:
                    names.add(value)
        available[scope] = names
    return available


def scan_malicious(manifest_dir, available, max_bytes, ood_sources):
    """Per-month supply per (filetype, size bucket) on the readable store."""
    supply = defaultdict(Counter)
    by_month_filetype = defaultdict(Counter)
    excluded = Counter()
    malicious_sha = set()
    for name in sorted(os.listdir(manifest_dir)):
        if not re.match(r"^malicious_pe_\d{4}_\d{2}\.csv$", name):
            continue
        month = name[len("malicious_pe_"):-len(".csv")].replace("_", "-")
        pool = available.get(month) if available else None
        for row in read_rows(os.path.join(manifest_dir, name)):
            sha = (row.get("sha256") or "").strip().lower()
            if not sha:
                continue
            malicious_sha.add(sha)
            try:
                size = int(row.get("length") or 0)
            except ValueError:
                size = 0
            if size <= 0 or size > max_bytes:
                excluded["too_big"] += 1
                continue
            if (row.get("source") or "").strip() in ood_sources:
                excluded["ood_source"] += 1
                continue
            if pool is not None and sha not in pool:
                excluded["not_in_store"] += 1
                continue
            filetype = (row.get("filetype") or "?").strip().lower()
            supply[month][(filetype, size_bucket(size))] += 1
            by_month_filetype[month][filetype] += 1
    return supply, by_month_filetype, excluded, malicious_sha


def scan_benign(manifest_dir, max_bytes, exclude_arch, malicious_sha):
    """Per-year supply per (filetype, size bucket); year "" means 'no year'."""
    supply = defaultdict(Counter)
    excluded = Counter()
    seen = set()
    for name in sorted(os.listdir(manifest_dir)):
        if not re.match(r"^benign.*\.csv$", name):
            continue
        for row in read_rows(os.path.join(manifest_dir, name)):
            sha = (row.get("sha256") or row.get("SHA256") or "").strip().lower()
            if not SHA_RE.match(sha):
                continue
            if sha in seen:
                excluded["duplicate_sha256"] += 1
                continue
            seen.add(sha)
            if sha in malicious_sha:
                excluded["cross_class_contamination"] += 1
                continue
            arch = (row.get("Arch") or "").strip()
            if arch in exclude_arch:
                excluded["non_x86_arch"] += 1
                continue
            try:
                size = int(row.get("length") or row.get("Size in bytes") or 0)
            except ValueError:
                size = 0
            if size <= 0 or size > max_bytes:
                excluded["too_big"] += 1
                continue
            filetype = (row.get("filetype") or "").strip().lower()
            if not filetype:
                filetype = be_filetype(row.get("File extension"), arch)
            year = (row.get("Year") or "").strip()
            supply[year][(filetype, size_bucket(size))] += 1
    return supply, excluded


def month_plan(months, train_end, val_end):
    mapping = {}
    for month in months:
        if month <= train_end:
            mapping[month] = "train"
        elif month <= val_end:
            mapping[month] = "val"
        else:
            mapping[month] = "test"
    return mapping


def year_plan(years, train_max_year, val_year):
    """NA rows (no production year) always go to train, as in the sampler."""
    mapping = {}
    for year in years:
        if not year:
            mapping[year] = "train"
        elif year <= train_max_year:
            mapping[year] = "train"
        elif year == val_year:
            mapping[year] = "val"
        else:
            mapping[year] = "test"
    return mapping


def evaluate(mal_supply, ben_supply, month_map, year_map):
    """Pairs per split under the per-cell min rule, plus the binding side."""
    mal_by_split = defaultdict(Counter)
    ben_by_split = defaultdict(Counter)
    for month, counter in mal_supply.items():
        split = month_map.get(month)
        if split:
            mal_by_split[split].update(counter)
    for year, counter in ben_supply.items():
        split = year_map.get(year)
        if split:
            ben_by_split[split].update(counter)

    result = {}
    total = 0
    for split in ("train", "val", "test"):
        mal = mal_by_split[split]
        ben = ben_by_split[split]
        cells = set(mal) | set(ben)
        pairs = sum(min(mal[cell], ben[cell]) for cell in cells)
        mal_total = sum(mal.values())
        ben_total = sum(ben.values())
        result[split] = {
            "pairs": pairs,
            "malicious_supply": mal_total,
            "benign_supply": ben_total,
            "malicious_idle": mal_total - pairs,
            "benign_idle": ben_total - pairs,
            "binding": "malicious" if mal_total <= ben_total else "benign",
        }
        total += pairs
    return total, result


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest-dir", default="../retrain", type=os.path.abspath)
    parser.add_argument("--available-dir", default="", type=os.path.abspath)
    parser.add_argument("--max-bytes", type=int, default=128 * 1024 * 1024)
    parser.add_argument("--ood-source", default="Sophos-ReversingLabs")
    parser.add_argument("--exclude-arch", default="ARMNT,ARM64")
    parser.add_argument("--min-test-pairs", type=int, default=8000)
    parser.add_argument("--min-val-pairs", type=int, default=2000)
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--out", type=os.path.abspath)
    args = parser.parse_args()

    if not os.path.isdir(args.manifest_dir):
        raise SystemExit("[X] 清单目录不存在: %s" % args.manifest_dir)

    available = load_available(args.available_dir)
    ood_sources = {s.strip() for s in args.ood_source.split(",") if s.strip()}
    exclude_arch = {a.strip() for a in args.exclude_arch.split(",") if a.strip()}

    print("[1/3] 扫描恶意清单（逐月 x filetype x size bucket）...")
    mal_supply, mal_month_ft, mal_excluded, malicious_sha = scan_malicious(
        args.manifest_dir, available, args.max_bytes, ood_sources)
    months = sorted(mal_supply)
    print("      恶意在盘 %d 条，%d 个月"
          % (sum(sum(c.values()) for c in mal_supply.values()), len(months)))

    print("[2/3] 扫描良性清单（逐年 x filetype x size bucket）...")
    ben_supply, ben_excluded = scan_benign(
        args.manifest_dir, args.max_bytes, exclude_arch, malicious_sha)
    years = sorted(ben_supply)
    print("      良性可用 %d 条，%d 个年份档（含无年份）"
          % (sum(sum(c.values()) for c in ben_supply.values()), len(years)))

    print("[3/3] 枚举切分布局（月份窗口 x 年份切分）...")
    candidates = []
    numeric_years = sorted(y for y in years if y.isdigit())
    for train_end in months[:-2]:
        for val_end in months:
            if val_end <= train_end:
                continue
            month_map = month_plan(months, train_end, val_end)
            for train_max_year in numeric_years:
                val_year = "%04d" % (int(train_max_year) + 1)
                if val_year not in numeric_years:
                    continue
                year_map = year_plan(years, train_max_year, val_year)
                total, detail = evaluate(mal_supply, ben_supply, month_map, year_map)
                if detail["test"]["pairs"] < args.min_test_pairs:
                    continue
                if detail["val"]["pairs"] < args.min_val_pairs:
                    continue
                candidates.append({
                    "train_end": train_end,
                    "val_end": val_end,
                    "benign_train_max_year": train_max_year,
                    "benign_val_year": val_year,
                    "total_pairs": total,
                    "splits": detail,
                })

    candidates.sort(key=lambda c: c["total_pairs"], reverse=True)
    print("      合法候选 %d 个" % len(candidates))
    print("")
    print("%-8s %-8s %-6s %-6s %9s %9s %9s %9s"
          % ("train_end", "val_end", "y<=tr", "y=val", "总计对", "train", "val", "test"))
    for item in candidates[:args.top]:
        print("%-8s %-8s %-6s %-6s %9d %9d %9d %9d"
              % (item["train_end"], item["val_end"],
                 item["benign_train_max_year"], item["benign_val_year"],
                 item["total_pairs"],
                 item["splits"]["train"]["pairs"], item["splits"]["val"]["pairs"],
                 item["splits"]["test"]["pairs"]))

    report = {
        "schema": SCHEMA,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "inputs": {
            "manifest_dir": args.manifest_dir,
            "available_dir": args.available_dir,
            "max_bytes": args.max_bytes,
            "min_test_pairs": args.min_test_pairs,
            "min_val_pairs": args.min_val_pairs,
        },
        "malicious_by_month_filetype": {k: dict(v) for k, v in sorted(mal_month_ft.items())},
        "malicious_excluded": dict(mal_excluded.most_common()),
        "benign_by_year": {k: sum(c.values()) for k, c in sorted(ben_supply.items())},
        "benign_excluded": dict(ben_excluded.most_common()),
        "candidates": candidates[:args.top],
    }
    if args.out:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        print("\n写出: %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
