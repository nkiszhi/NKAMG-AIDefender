# -*- coding: utf-8 -*-
"""Resolve a selection manifest to real sample files, with integrity checks.

The retrain manifests (CSV ledgers) list sha256 + length but no usable path for
the malicious side, and the benign side points at a Linux sample store.  The
dataset builder therefore cannot know whether a selected sample actually exists
or matches its recorded size.  This tool closes that gap (plan gap G13).

It takes a selection manifest (the output of ``plan_retrain_split.py``), maps
every row to a file under a sample store root, and checks:

* the file exists
* its size equals the size recorded in the ledger
* optionally (sampled) its sha256 equals the file name / ledger value

Output
------
``resolved_manifest.csv``  one row per input row, with ``resolved_path``,
                          ``exists``, ``length_match``
``resolution_report.json`` counts per split / month, the excluded rows with a
                          reason, and the hash-verification sample result

Usage (on the machine that holds the sample store)
    python -B -X utf8 train/resolve_sample_paths.py \
        --manifest ../CoDefenderC3/docs/test-records/retrain_selection_manifest_2026-11-13.csv \
        --root /home/zeh \
        --month-dir malware_2026_01=malware_2026_01 \
        --month-dir malware_2026_02=malware_2026_02 \
        --benign-dir benign/samples \
        --out-dir /home/zeh/retrain_audit/resolved

The tool never writes to the sample store and never modifies the input manifest.
"""
from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
import random
import sys

csv.field_size_limit(10 * 1024 * 1024)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, help="selection manifest CSV")
    parser.add_argument("--root", required=True, help="sample store root")
    parser.add_argument("--month-dir", action="append", default=[],
                        metavar="NAME=DIR",
                        help="map a month key to a directory under --root (repeatable)")
    parser.add_argument("--benign-dir", default=None,
                        help="directory under --root holding the benign samples")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--hash-sample", type=int, default=0,
                        help="re-hash this many rows per split to prove content identity")
    parser.add_argument("--hash-all", action="store_true",
                        help="re-hash every resolved row (slow but is the final "
                             "integrity gate for a training set)")
    parser.add_argument("--hash-workers", type=int, default=16,
                        help="parallel hash workers for --hash-all")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--label-field", default="label")
    parser.add_argument("--month-field", default="month")
    parser.add_argument("--sha-field", default="sha256")
    parser.add_argument("--size-field", default="size")
    parser.add_argument("--split-field", default="split")
    parser.add_argument("--row-dir-field", default="path",
                        help="manifest column holding the directory a row's sample "
                             "lives in; when set, it wins over the scope mapping "
                             "(the 2026 BE benign samples live in their own store)")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    os.makedirs(args.out_dir, exist_ok=True)

    month_dirs = {}
    for item in args.month_dir:
        if "=" not in item:
            print("[X] --month-dir 需要 NAME=DIR 形式: %r" % item)
            return 2
        name, directory = item.split("=", 1)
        month_dirs[name.strip()] = os.path.join(args.root, directory.strip())

    # ── 1. 读入需要解析的行 ────────────────────────────────────────────
    wanted = defaultdict(set)          # scope -> set(sha256)
    per_row_dir = {}                   # (scope, sha) -> directory
    rows = []
    with open(args.manifest, "r", encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            sha = (row.get(args.sha_field) or "").strip().lower()
            label = str(row.get(args.label_field, "")).strip()
            scope = "benign" if label in ("0", "benign", "false") else \
                (row.get(args.month_field) or "").strip()
            if not sha:
                continue
            wanted[scope].add(sha)
            row["_scope"] = scope
            row["_sha"] = sha
            # 行内目录优先（多良性源时各自在不同库里）
            row_dir = (row.get(args.row_dir_field) or "").strip()
            if row_dir:
                per_row_dir[(scope, sha)] = row_dir
            rows.append(row)
    print("清单 %d 行，涉及 %d 个 scope" % (len(rows), len(wanted)))

    # ── 2. 在样本库里定位并取大小 ─────────────────────────────────────
    usable_row_dirs = set()
    for row_dir in {d for d in per_row_dir.values() if d}:
        if os.path.isdir(row_dir):
            usable_row_dirs.add(row_dir)
        else:
            print("  [跳过] 行内目录不存在: %s" % row_dir)
    index = {}
    missing_scope = []
    for scope, shas in wanted.items():
        if scope == "benign":
            directory = os.path.join(args.root, args.benign_dir) if args.benign_dir else None
        else:
            directory = month_dirs.get(scope)
        if not directory or not os.path.isdir(directory):
            missing_scope.append(scope)
            index[scope] = {}
            print("  [警告] 样本目录不存在: %s" % (directory or "<未配置>"))
            continue
        found = {}
        for sha in shas:
            candidates = []
            row_dir = per_row_dir.get((scope, sha))
            # 行内目录只认**存在**的那些：旧清单的 path 指向已不存在的
            # nkrepo 路径，在网络挂载上每次负查找都很慢，会把整轮解析拖死。
            if row_dir and row_dir in usable_row_dirs:
                candidates.append(os.path.join(row_dir, sha))
            if directory:
                candidates.append(os.path.join(directory, sha))
            for path in candidates:
                try:
                    size = os.path.getsize(path)
                except OSError:
                    continue
                found[sha] = (path, size)
                break
        index[scope] = found
        print("  %-10s 需要 %7d  命中 %7d (%.2f%%)  <- %s"
              % (scope, len(shas), len(found), 100.0 * len(found) / max(len(shas), 1),
                 directory))

    # ── 3. 逐行解析 + 长度校验 ────────────────────────────────────────
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "manifest": os.path.abspath(args.manifest),
        "root": args.root,
        "month_dirs": month_dirs,
        "benign_dir": args.benign_dir,
        "rows": len(rows),
        "missing_scopes": missing_scope,
        "per_split": {},
        "per_scope": {},
        "length_mismatch": [],
        "not_found": [],
        "unreadable": [],
        "hash_checked": 0,
        "hash_mismatch": [],
    }
    resolved = []
    per_split = defaultdict(lambda: {"total": 0, "found": 0, "length_ok": 0})
    per_scope = defaultdict(lambda: {"total": 0, "found": 0, "length_ok": 0})

    for row in rows:
        scope = row["_scope"]
        sha = row["_sha"]
        entry = index.get(scope, {}).get(sha)
        split = row.get(args.split_field, "")
        per_split[split]["total"] += 1
        per_scope[scope]["total"] += 1
        exists = entry is not None
        readable = False
        length_match = False
        path = ""
        if exists:
            path, size = entry
            per_split[split]["found"] += 1
            per_scope[scope]["found"] += 1
            # 存在但读不了（中断解压留下的 root/nkamg 属主 0600 半截文件）：
            # 长度可能对得上，但训练时读不出来，必须单独标出来。
            try:
                with open(path, "rb") as handle:
                    handle.read(1)
                readable = True
            except OSError:
                readable = False
                report["unreadable"].append(
                    {"sha256": sha, "split": split, "scope": scope, "path": path,
                     "file_size": size})
            try:
                want = int(float(row.get(args.size_field) or 0))
            except (TypeError, ValueError):
                want = -1
            length_match = (want < 0) or (want == size)
            if length_match:
                per_split[split]["length_ok"] += 1
                per_scope[scope]["length_ok"] += 1
            else:
                report["length_mismatch"].append(
                    {"sha256": sha, "split": split, "scope": scope,
                     "ledger_size": want, "file_size": size, "path": path})
        else:
            report["not_found"].append({"sha256": sha, "split": split, "scope": scope})
        row["resolved_path"] = path
        row["exists"] = "1" if exists else "0"
        row["readable"] = "1" if readable else "0"
        row["length_match"] = "1" if length_match else "0"
        resolved.append(row)

    # ── 4. 抽样重算 sha256 ────────────────────────────────────────────
    def _hash_one(row):
        digest = hashlib.sha256()
        try:
            with open(row["resolved_path"], "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
        except OSError as exc:
            return row, None, str(exc)
        return row, digest.hexdigest(), None

    todo = []
    if args.hash_all:
        todo = [r for r in resolved if r["exists"] == "1"]
    elif args.hash_sample > 0:
        rng = random.Random(args.seed)
        by_split = defaultdict(list)
        for row in resolved:
            if row["exists"] == "1":
                by_split[row.get(args.split_field, "")].append(row)
        for split, items in sorted(by_split.items()):
            todo.extend(rng.sample(items, min(args.hash_sample, len(items))))

    if todo:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=max(1, args.hash_workers)) as pool:
            results = list(pool.map(_hash_one, todo))
        for row, actual, error in results:
            report["hash_checked"] += 1
            if error:
                report["hash_mismatch"].append(
                    {"sha256": row["_sha"], "error": error,
                     "path": row["resolved_path"]})
            elif actual != row["_sha"]:
                report["hash_mismatch"].append(
                    {"sha256": row["_sha"], "actual": actual,
                     "path": row["resolved_path"]})

    # ── 5. 写出 ───────────────────────────────────────────────────────
    out_fields = []
    with open(args.manifest, "r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        out_fields = list(reader.fieldnames or [])
    for extra in ("resolved_path", "exists", "readable", "length_match"):
        if extra not in out_fields:
            out_fields.append(extra)
    resolved_path = os.path.join(args.out_dir, "resolved_manifest.csv")
    with open(resolved_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=out_fields, extrasaction="ignore")
        writer.writeheader()
        for row in resolved:
            writer.writerow(row)

    report["per_split"] = {k: dict(v) for k, v in sorted(per_split.items())}
    report["per_scope"] = {k: dict(v) for k, v in sorted(per_scope.items())}
    report["resolved_manifest"] = resolved_path
    report_path = os.path.join(args.out_dir, "resolution_report.json")
    with open(report_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)

    print("\n=== 解析结果 ===")
    for split, v in sorted(per_split.items()):
        print("  %-8s 总 %6d  命中 %6d (%.2f%%)  长度一致 %6d (%.2f%%)"
              % (split, v["total"], v["found"], 100.0 * v["found"] / max(v["total"], 1),
                 v["length_ok"], 100.0 * v["length_ok"] / max(v["total"], 1)))
    print("  长度不一致 %d  未找到 %d  不可读 %d  重算 hash %d 处（不一致 %d）"
          % (len(report["length_mismatch"]), len(report["not_found"]),
             len(report["unreadable"]),
             report["hash_checked"], len(report["hash_mismatch"])))
    print("  写出: %s" % resolved_path)
    print("  报告: %s" % report_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
