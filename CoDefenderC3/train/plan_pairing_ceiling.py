"""Compute the exact 1:1 pairing ceiling of the retrain pool before training.

The sampler can only emit ``min(malicious, benign)`` pairs inside every
``filetype x size_bucket`` cell.  The achievable pair count is therefore
bounded by the **pool**, not by the schedule, so this tool computes that
bound up front: a plan that promises 100k pairs against a 66k ceiling is a
plan that fails silently halfway through.

This tool never touches sample binaries.  It reads the CSV ledgers and the
server-side "what is actually on disk" listings only, and reports:

* the malicious supply that is genuinely present (per month, per filetype);
* the usable benign supply per filetype;
* the exact per-cell ceiling and the looser per-filetype ceiling;
* the gap against a requested pair target, per side.

Usage:
    python -B -X utf8 train/plan_pairing_ceiling.py \
        --manifest-dir ../retrain \
        --available-dir <server listing dir> \
        --benign-extra ../retrain/benign1.csv \
        --out ../retrain_plan/pairing_ceiling.json
"""
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
import re
import sys

csv.field_size_limit(10 * 1024 * 1024)

SCHEMA = "retrain-pairing-ceiling-v1"

# Same buckets as plan_retrain_split.py so the two tools cannot drift.
SIZE_BUCKETS = [(0, 64), (64, 256), (256, 1024), (1024, 4096), (4096, 16384),
                (16384, 65536), (65536, None)]

SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MONTH_RE = re.compile(r"^(\d{4})-(\d{2})$")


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


def load_available(listing_dir):
    """Per-month sha256 sets of the samples that are really on the disk."""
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


def be_filetype(ext, arch):
    """BE rows carry the extension and the CPU architecture separately."""
    ext = (ext or "").strip().upper()
    arch = (arch or "").strip().lower()
    bit = "64" if arch in ("amd64", "x64", "x86_64") else "32"
    if ext == "EXE":
        return "exe" + bit
    if ext == "DLL":
        return "dll" + bit
    return (ext.lower() or "unknown") + bit


def load_malicious(manifest_dir, available, max_bytes, ood_sources):
    """Malicious supply split into 'present on disk' and 'ledger only'."""
    cells = defaultdict(Counter)
    by_month = defaultdict(Counter)
    excluded = Counter()
    seen = set()
    all_sha = set()
    total = 0
    for name in sorted(os.listdir(manifest_dir)):
        if not re.match(r"^malicious_pe_\d{4}_\d{2}\.csv$", name):
            continue
        month = name[len("malicious_pe_"):-len(".csv")].replace("_", "-")
        month_set = available.get(month) if available else None
        for row in read_rows(os.path.join(manifest_dir, name)):
            sha = (row.get("sha256") or "").strip().lower()
            if not SHA_RE.match(sha):
                excluded["invalid_sha256"] += 1
                continue
            if sha in seen:
                excluded["duplicate_sha256"] += 1
                continue
            seen.add(sha)
            all_sha.add(sha)
            total += 1
            source = (row.get("source") or "").strip()
            if source in ood_sources:
                excluded["ood_source"] += 1
                continue
            try:
                size = int(row.get("length") or 0)
            except ValueError:
                size = 0
            if size <= 0:
                excluded["invalid_size"] += 1
                continue
            if size > max_bytes:
                excluded["too_big"] += 1
                continue
            if month_set is not None and sha not in month_set:
                excluded["not_in_store"] += 1
                continue
            filetype = (row.get("filetype") or "?").strip().lower()
            cells[filetype][size_bucket(size)] += 1
            by_month[month][filetype] += 1
    return cells, by_month, excluded, total, all_sha


def load_benign(manifest_dir, extra_paths, contaminated, max_bytes, exclude_arch):
    """Usable benign supply: de-duplicated, non-contaminated, x86 only."""
    cells = defaultdict(Counter)
    excluded = Counter()
    seen = set()

    def add(row):
        """One benign row, in either the legacy or the BE ledger schema."""
        sha = (row.get("sha256") or row.get("SHA256") or "").strip().lower()
        if not SHA_RE.match(sha):
            excluded["invalid_sha256"] += 1
            return
        if sha in seen:
            excluded["duplicate_sha256"] += 1
            return
        seen.add(sha)
        if sha in contaminated:
            excluded["cross_class_contamination"] += 1
            return
        arch = (row.get("Arch") or "").strip()
        if arch in exclude_arch:
            excluded["non_x86_arch"] += 1
            return
        try:
            size = int(row.get("length") or row.get("Size in bytes") or 0)
        except ValueError:
            size = 0
        if size <= 0:
            excluded["invalid_size"] += 1
            return
        if size > max_bytes:
            excluded["too_big"] += 1
            return
        filetype = (row.get("filetype") or "").strip().lower()
        if not filetype:
            filetype = be_filetype(row.get("File extension"), arch)
        cells[filetype][size_bucket(size)] += 1

    for name in sorted(os.listdir(manifest_dir)):
        if not re.match(r"^benign.*\.csv$", name):
            continue
        path = os.path.join(manifest_dir, name)
        for row in read_rows(path):
            add(row)
    for path in extra_paths:
        for row in read_rows(path):
            add(row)
    return cells, excluded, seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-dir", default="../retrain", type=os.path.abspath)
    parser.add_argument("--available-dir", default="", type=os.path.abspath)
    parser.add_argument("--benign-extra", action="append", default=[], type=os.path.abspath)
    parser.add_argument("--max-bytes", type=int, default=128 * 1024 * 1024)
    parser.add_argument("--ood-source", default="Sophos-ReversingLabs")
    parser.add_argument("--exclude-arch", default="ARMNT,ARM64")
    parser.add_argument("--target-pairs", type=int, default=100000)
    parser.add_argument("--out", type=os.path.abspath)
    args = parser.parse_args()

    if not os.path.isdir(args.manifest_dir):
        raise SystemExit("[X] 清单目录不存在: %s" % args.manifest_dir)

    available = load_available(args.available_dir)
    ood_sources = {s.strip() for s in args.ood_source.split(",") if s.strip()}
    exclude_arch = {a.strip() for a in args.exclude_arch.split(",") if a.strip()}

    mal_cells, mal_month, mal_excluded, mal_total, mal_sha = load_malicious(
        args.manifest_dir, available, args.max_bytes, ood_sources)
    ben_cells, ben_excluded, ben_usable = load_benign(
        args.manifest_dir, args.benign_extra, mal_sha, args.max_bytes, exclude_arch)

    per_cell = 0
    per_filetype = 0
    by_filetype = {}
    for filetype in sorted(set(mal_cells) | set(ben_cells)):
        buckets = set(mal_cells[filetype]) | set(ben_cells[filetype])
        malicious = sum(mal_cells[filetype].values())
        benign = sum(ben_cells[filetype].values())
        cell_ceiling = sum(min(mal_cells[filetype][b], ben_cells[filetype][b]) for b in buckets)
        per_cell += cell_ceiling
        per_filetype += min(malicious, benign)
        by_filetype[filetype] = {
            "malicious_supply": malicious,
            "benign_supply": benign,
            "cell_ceiling": cell_ceiling,
            "binding_side": "malicious" if malicious <= benign else "benign",
        }

    dll_malicious = sum(v["malicious_supply"] for k, v in by_filetype.items() if k.startswith("dll"))
    exe_malicious = sum(v["malicious_supply"] for k, v in by_filetype.items() if k.startswith("exe"))
    dll_benign = sum(v["benign_supply"] for k, v in by_filetype.items() if k.startswith("dll"))
    exe_benign = sum(v["benign_supply"] for k, v in by_filetype.items() if k.startswith("exe"))

    report = {
        "schema": SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "inputs": {
            "manifest_dir": args.manifest_dir,
            "available_dir": args.available_dir,
            "benign_extra": args.benign_extra,
            "max_bytes": args.max_bytes,
            "ood_source": sorted(ood_sources),
            "exclude_arch": sorted(exclude_arch),
        },
        "malicious": {
            "ledger_rows": mal_total,
            "on_disk": sum(sum(c.values()) for c in mal_cells.values()),
            "by_filetype": {k: sum(c.values()) for k, c in sorted(mal_cells.items())},
            "by_month": {k: dict(sorted(c.items())) for k, c in sorted(mal_month.items())},
            "excluded": dict(mal_excluded.most_common()),
        },
        "benign": {
            "usable": sum(sum(c.values()) for c in ben_cells.values()),
            "by_filetype": {k: sum(c.values()) for k, c in sorted(ben_cells.items())},
            "excluded": dict(ben_excluded.most_common()),
        },
        "ceiling": {
            "per_cell": per_cell,
            "per_filetype": per_filetype,
            "by_filetype": by_filetype,
        },
        "target": {
            "pairs": args.target_pairs,
            "reachable": per_cell >= args.target_pairs,
            "shortfall": max(0, args.target_pairs - per_cell),
            "gaps": {
                "malicious_dll": max(0, args.target_pairs - dll_malicious),
                "benign_dll": max(0, args.target_pairs - dll_benign),
                "malicious_exe": max(0, args.target_pairs - exe_malicious),
                "benign_exe": max(0, args.target_pairs - exe_benign),
            },
            "supply": {
                "malicious_dll": dll_malicious,
                "malicious_exe": exe_malicious,
                "benign_dll": dll_benign,
                "benign_exe": exe_benign,
            },
        },
    }

    text = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)
    if args.out:
        os.makedirs(os.path.dirname(args.out), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    else:
        print(text)
    print("[OK] 配平上限: 逐格 %d 对 / 仅 filetype %d 对" % (per_cell, per_filetype))
    if not report["target"]["reachable"]:
        print("[X] 目标 %d 对不可达, 缺口 %d 对" % (args.target_pairs, report["target"]["shortfall"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
