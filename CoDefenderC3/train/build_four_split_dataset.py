"""Materialize the gated retrain selection into the upstream four-role dataset.

``retrain_loader.py`` (upstream) reads a dataset directory that speaks the
``retrain-four-split-v1`` contract: ``metadata.json``, ``metadata.jsonl``,
``verified_selection_manifest.csv``, ``split_plan.json`` and ``path_audit.json``.
``plan_retrain_split.py`` (local) produces a *three*-role selection manifest
(train / val / test) whose layout does not match that contract, and the two
never met: the optimized 2026-11-17 split could not be trained on.

This tool is the missing link.  It converts the gated selection into the
four-role contract without re-sampling anything:

* ``train`` / ``test`` keep their roles;
* ``val`` is split into ``model_val`` and ``calibration`` by a deterministic
  hash of the sample id, so the two roles stay inside the same time window and
  the split is reproducible;
* every row gets the upstream identity fields (``group_id``, ``group_rule``,
  ``timestamp``, ``timestamp_kind``, ``path_status``) and the group is
  verified not to span two roles;
* the samples are hard-linked (or copied) into ``samples/`` so the loader can
  extract features from relative paths.

The upstream temporal check assumes one month per role.  A real split needs
several (the 2026 test window is three months), so the month lists are
written into the plan and the loader accepts both spellings.

Usage:
    python -B -X utf8 train/build_four_split_dataset.py \
        --manifest <gated selection manifest> \
        --plan <split_plan.json> \
        --out <dataset dir> --link
"""
from __future__ import annotations

import argparse
import csv
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

csv.field_size_limit(10 * 1024 * 1024)

try:
    from .retrain_manifest import FIELDS, GROUP_RULE, SPLITS, fingerprint, prepare_output, write_json
    from .verify_retrain_manifest import pe_header_type
except ImportError:
    from retrain_manifest import FIELDS, GROUP_RULE, SPLITS, fingerprint, prepare_output, write_json
    from verify_retrain_manifest import pe_header_type

SCHEMA = "retrain-four-split-dataset-v1"

ROLE_OF = {"train": "train", "val": "model_val", "test": "test"}


def valid_ssdeep(value):
    if not value:
        return False
    parts = value.split(":")
    if len(parts) != 3:
        return False
    try:
        n = int(parts[0])
    except ValueError:
        return False
    return n >= 3 and n % 3 == 0 and ((n // 3) & ((n // 3) - 1)) == 0


def group_id(sha, ssdeep):
    if valid_ssdeep(ssdeep):
        return "ssdeep:" + hashlib.sha256(ssdeep.encode()).hexdigest()
    return "sha256:" + sha


def hash_role(group, calibration_ratio, seed):
    """Deterministic model_val / calibration assignment inside the val role.

    The unit of the decision is the **near-duplicate group**, not the sample:
    splitting sample by sample would put two members of one group into two
    roles, and the upstream loader rejects a group that spans roles.
    """
    if calibration_ratio <= 0:
        return "model_val"
    digest = hashlib.sha256(("%d:%s" % (seed, group)).encode()).hexdigest()
    cut = int(calibration_ratio * (1 << 32))
    return "calibration" if int(digest[:8], 16) < cut else "model_val"


def role_months(plan):
    """Role -> list of months.

    Two plan spellings are accepted: the upstream one (``train_months`` plus a
    single ``development_month`` / ``test_month``) and the local sampler's
    ``month_to_split`` map, which the 2026-11-17 split plan uses.
    """
    months = {}
    months["train"] = list(plan.get("train_months") or [])
    dev = plan.get("development_months")
    if not dev and plan.get("development_month"):
        dev = [plan["development_month"]]
    months["model_val"] = list(dev or [])
    months["calibration"] = list(dev or [])
    test = plan.get("test_months")
    if not test and plan.get("test_month"):
        test = [plan["test_month"]]
    months["test"] = list(test or [])
    mapping = plan.get("month_to_split") or {}
    if mapping:
        if not months["train"]:
            months["train"] = sorted(m for m, s in mapping.items() if s == "train")
        if not months["model_val"]:
            months["model_val"] = sorted(m for m, s in mapping.items() if s == "val")
            months["calibration"] = list(months["model_val"])
        if not months["test"]:
            months["test"] = sorted(m for m, s in mapping.items() if s == "test")
    return months


def filter_by_extraction_status(rows, status_dir, keep_splits=()):
    """Keep only the samples whose features were actually extracted.

    The SMDA profile cannot cover every sample - packed and truncated inputs
    yield no instructions - and the training runner demands full coverage of
    the role it reads.  Dropping the failures here, before the dataset is
    materialized, keeps the contract honest: the dataset then *is* the
    feature-extractable subset, instead of the trainer discovering the gap.
    """
    statuses = {}
    for path in sorted(Path(status_dir).glob("*.json")):
        try:
            with path.open("r", encoding="utf-8") as handle:
                value = json.load(handle)
        except (OSError, ValueError):
            continue
        sample_id = value.get("sample_id")
        if sample_id:
            statuses[sample_id] = value.get("status")
    if not statuses:
        raise SystemExit("[X] 抽取状态目录里没有可用记录: %s" % status_dir)
    kept = []
    dropped = Counter()
    for row in rows:
        sha = (row.get("sha256") or "").strip().lower()
        status = statuses.get(sha)
        split = (row.get("split") or "").strip()
        if status in ("ok", "cached") or split in keep_splits:
            kept.append(row)
        else:
            dropped[status or "missing_status"] += 1
    return kept, dropped


def filter_by_extraction_list(rows, list_path, keep_splits=()):
    """Same rule as ``filter_by_extraction_status``, from a plain sha256 list.

    Scanning the per-sample status files over the network filesystem takes
    about half an hour for 127k samples, so the scan is done once and the
    result reused.
    """
    successful = set()
    with Path(list_path).open("r", encoding="utf-8") as handle:
        for line in handle:
            value = line.strip().lower()
            if value:
                successful.add(value)
    if not successful:
        raise SystemExit("[X] 抽取成功清单为空: %s" % list_path)
    kept = []
    dropped = Counter()
    for row in rows:
        sha = (row.get("sha256") or "").strip().lower()
        split = (row.get("split") or "").strip()
        if sha in successful or split in keep_splits:
            kept.append(row)
        else:
            dropped["not_extracted"] += 1
    return kept, dropped


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path,
                        help="gated selection manifest (train/val/test)")
    parser.add_argument("--plan", required=True, type=Path, help="split_plan.json")
    parser.add_argument("--out", required=True, type=Path, help="new or empty dataset dir")
    parser.add_argument("--link", action="store_true",
                        help="hardlink where possible; fall back to copy")
    parser.add_argument("--calibration-ratio", type=float, default=0.5,
                        help="share of the val role that becomes calibration")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-materialize", action="store_true",
                        help="write the contract files without linking the samples")
    parser.add_argument("--reuse-samples", action="store_true",
                        help="keep an already materialized samples/ directory and only "
                             "verify it instead of linking again")
    parser.add_argument("--keep-successful", default=None, type=Path,
                        help="directory of per-sample extraction statuses; only samples "
                             "whose features were extracted are kept")
    parser.add_argument("--keep-successful-list", default=None, type=Path,
                        help="file with one sha256 per line: the samples whose features "
                             "were extracted (cheaper than rescanning the status dir)")
    parser.add_argument("--keep-unextracted-splits", default="",
                        help="source splits whose samples are kept even when they have no "
                             "features yet; the test role can then be extracted while the "
                             "training roles are already being trained")
    args = parser.parse_args(argv)

    if not 0.0 <= args.calibration_ratio < 1.0:
        raise SystemExit("[X] --calibration-ratio 必须在 [0,1)")

    manifest = args.manifest.resolve()
    plan_path = args.plan.resolve()
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    months = role_months(plan)
    for role, values in months.items():
        if not values:
            raise SystemExit("[X] 切分方案缺少 %s 的月份" % role)

    with manifest.open("r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    if not rows:
        raise SystemExit("[X] 选样清单为空")

    dropped = Counter()
    keep_splits = {s.strip() for s in args.keep_unextracted_splits.split(",") if s.strip()}
    if args.keep_successful is not None:
        rows, dropped = filter_by_extraction_status(rows, args.keep_successful, keep_splits)
        print("    按抽取结果筛选: 保留 %d 条，剔除 %s"
              % (len(rows), dict(dropped.most_common())))
    elif args.keep_successful_list is not None:
        rows, dropped = filter_by_extraction_list(rows, args.keep_successful_list, keep_splits)
        print("    按抽取结果筛选: 保留 %d 条，剔除 %s"
              % (len(rows), dict(dropped.most_common())))

    prepared = []
    groups = {}
    counts = {role: {"0": 0, "1": 0} for role in SPLITS}
    for index, row in enumerate(rows, start=2):
        sha = (row.get("sha256") or "").strip().lower()
        label = (row.get("label") or "").strip()
        source_split = (row.get("split") or "").strip()
        if label not in ("0", "1"):
            raise SystemExit("[X] 第 %d 行标签不是 0/1: %s" % (index, label))
        if source_split not in ROLE_OF:
            raise SystemExit("[X] 第 %d 行 split 不可识别: %s" % (index, source_split))
        role = ROLE_OF[source_split]
        ssdeep = (row.get("ssdeep") or "").strip()
        gid = group_id(sha, ssdeep)
        if role == "model_val":
            # Split by near-duplicate group, not by sample: a group may not
            # span two roles.
            role = hash_role(gid, args.calibration_ratio, args.seed)
        month = (row.get("month") or "").strip()
        if label == "1":
            if month not in months[role]:
                raise SystemExit("[X] 第 %d 行月份 %s 不属于 %s 的时间窗 %s"
                                 % (index, month, role, months[role]))
            timestamp = month + "-01"
            timestamp_kind = "manifest_month_granularity"
        else:
            month = ""
            timestamp = ""
            timestamp_kind = "unavailable"
        if gid in groups and groups[gid] != (role, label):
            raise SystemExit("[X] 近重复组的角色或标签不一致: %s (%s/%s vs %s/%s)"
                             % (gid, groups[gid][0], groups[gid][1], role, label))
        groups[gid] = (role, label)
        size = int(row.get("size") or 0)
        if size <= 0:
            raise SystemExit("[X] 第 %d 行 size 非法" % index)
        counts[role][label] += 1
        prepared.append({
            "sample_id": sha, "sha256": sha, "label": label, "split": role,
            "group_id": gid, "group_rule": GROUP_RULE,
            "filetype": (row.get("filetype") or "").strip().lower(),
            "parsed_filetype": "", "size": size,
            "size_bucket": (row.get("size_bucket") or "").strip(),
            "timestamp": timestamp, "timestamp_kind": timestamp_kind,
            "month": month, "source": (row.get("source") or "").strip(),
            "family": (row.get("family") or "").strip(), "ssdeep": ssdeep,
            "path": (row.get("resolved_path") or "").strip(),
            "resolved_path": (row.get("resolved_path") or "").strip(),
            "path_status": "verified", "label_provenance": "selection_manifest_label",
            "label_confidence": "verified", "manifest": manifest.name,
            "row_number": index, "exclusion_reason": "",
        })

    for role in SPLITS:
        for label in ("0", "1"):
            if counts[role][label] <= 0:
                raise SystemExit("[X] 角色 %s 缺少标签 %s 的样本" % (role, label))

    if args.reuse_samples:
        out = Path(args.out).resolve()
        out.mkdir(parents=True, exist_ok=True)
    else:
        out = prepare_output(args.out)
    selection = out / "verified_selection_manifest.csv"
    with selection.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        for row in prepared:
            writer.writerow({k: row.get(k, "") for k in FIELDS})

    plan_out = dict(plan)
    plan_out["schema_version"] = plan.get("schema_version", "retrain-split-plan-v1")
    plan_out["train_months"] = months["train"]
    plan_out["development_months"] = months["model_val"]
    plan_out["test_months"] = months["test"]
    plan_out["matched_counts"] = {"%s:%s" % (role, label): counts[role][label]
                                  for role in SPLITS for label in ("0", "1")}
    plan_out["outputs"] = dict(plan.get("outputs") or {})
    plan_out["outputs"]["selection"] = {"path": selection.name, "sha256": fingerprint(selection)}
    plan_file = out / "split_plan.json"
    write_json(plan_file, plan_out)

    if not args.no_materialize:
        samples = out / "samples"
        samples.mkdir(exist_ok=True)
        reused = 0
        for row in prepared:
            source = Path(row["resolved_path"])
            destination = samples / row["sha256"]
            if destination.exists() and destination.stat().st_size == row["size"]:
                reused += 1
            elif args.link:
                try:
                    os.link(source, destination)
                except OSError:
                    shutil.copy2(source, destination)
            else:
                shutil.copy2(source, destination)
            if destination.stat().st_size != row["size"]:
                raise SystemExit("[X] 物化后大小不一致: " + row["sha256"])
        print("    样本物化: %d 个（复用 %d 个）" % (len(prepared), reused))

    metadata_rows = []
    for row in prepared:
        record = dict(row)
        record["label"] = int(row["label"])
        record["size"] = int(row["size"])
        record["path"] = "samples/" + row["sha256"]
        metadata_rows.append(record)
    with (out / "metadata.jsonl").open("w", encoding="utf-8") as handle:
        for record in metadata_rows:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")

    audit = {
        "schema": "retrain-path-audit-v1",
        "build_allowed": True,
        # Without materialization the bytes were not re-read, so the audit must
        # not claim otherwise: the loader refuses a dataset whose audit says
        # the bytes were not verified.
        "all_bytes_verified": not args.no_materialize,
        "all_roles_have_both_labels": True,
        "total": len(prepared),
        # The loader checks plan.outputs.selection.sha256 == audit.input.sha256,
        # so the audited input IS the selection manifest that was written.
        "input": {"path": selection.name, "sha256": fingerprint(selection)},
        "output": {"path": selection.name, "sha256": fingerprint(selection)},
        "source_manifest": {"path": manifest.name, "sha256": fingerprint(manifest)},
        "counts": {"%s:%s" % (role, label): counts[role][label]
                   for role in SPLITS for label in ("0", "1")},
        "roles": {role: sorted(months[role]) for role in SPLITS},
        "materialization": "hardlink_preferred" if args.link else "copy",
    }
    if args.no_materialize:
        audit["materialization"] = "not_materialized"
    elif args.reuse_samples:
        audit["materialization"] = "reused_existing"
    write_json(out / "path_audit.json", audit)

    meta = {
        "split_contract": "retrain-four-split-v1",
        "schema_version": SCHEMA,
        "selection_fingerprint": fingerprint(selection),
        "split_plan_fingerprint": fingerprint(plan_file),
        "path_audit_fingerprint": fingerprint(out / "path_audit.json"),
        "counts": counts,
        "training_ready": False,
        "blockers": ["feature_contract_not_validated"],
        "feature_extraction_performed": False,
        "materialization": audit["materialization"],
        "calibration_ratio": args.calibration_ratio,
        "seed": args.seed,
    }
    write_json(out / "metadata.json", meta)

    print("[OK] 四角色数据集: %d 个样本 -> %s" % (len(prepared), out))
    for role in SPLITS:
        print("    %-12s benign %6d / malicious %6d  月份 %s"
              % (role, counts[role]["0"], counts[role]["1"], ",".join(months[role])))
    print("    物化方式: %s" % audit["materialization"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
