#!/usr/bin/env python3
"""Create a bounded, family-stratified DRIFT 27D feature batch.

This reads only seeded Parquet row groups, samples within each year/class/family,
and never scans the complete dataset. Output is an experimental feature batch,
not a model test set or final training set. Source files are read-only.
"""

import argparse
import csv
import hashlib
import json
import math
import os
import random
import sys
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
FEATURES = [
    "domain_len", "sld_len", "tld_len", "uni_domain", "uni_sld", "uni_tld",
    "flag_dga", "flag_dig", "sym", "hex", "dig", "vow", "con",
    "rep_char_ratio", "cons_con_ratio", "cons_dig_ratio", "tokens_sld",
    "digits_sld", "ent", "gni", "cer", "gram2_med", "gram3_med",
    "gram2_cmed", "gram3_cmed", "hmm_prob", "sld_gib",
]
BASE_FIELDS = [
    "sample_id", "raw_domain", "canonical_domain", "domain_name", "label",
    "dataset_year", "dataset_class", "family", "source", "source_file",
    "row_group", "row_in_group", "sampling_seed",
]
FEATURE_FIELDS = BASE_FIELDS + FEATURES


def seed_for(seed, *parts):
    value = "|".join([str(seed)] + [str(part) for part in parts]).encode("utf-8")
    return int.from_bytes(hashlib.sha256(value).digest()[:8], "big")


def stat_identity(path, pf):
    stat = path.stat()
    return {
        "path": str(path.resolve()),
        "size_bytes": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        "rows": pf.metadata.num_rows,
        "row_groups": pf.metadata.num_row_groups,
        "schema": str(pf.schema_arrow),
        "hash_strategy": "Full SHA256 intentionally omitted to avoid an additional full read of multi-gigabyte Parquet. Identity uses resolved path, size, mtime_ns, Parquet row/group metadata and schema; selected row-group indexes and seed are recorded.",
    }


def family_quotas(counts, target, min_family_rows, reservoir_cap):
    """Allocate minimum coverage to each family, then round-robin remaining slots."""
    avail = {family: min(count, reservoir_cap) for family, count in counts.items()}
    if not avail or target <= 0:
        return {}
    base = min(min_family_rows, max(1, target // len(avail)))
    quotas = {family: min(n, base) for family, n in avail.items()}
    remaining = min(target, sum(avail.values())) - sum(quotas.values())
    order = sorted(avail, key=lambda fam: (counts[fam], fam))
    while remaining > 0:
        changed = False
        for family in order:
            if quotas[family] < avail[family]:
                quotas[family] += 1
                remaining -= 1
                changed = True
                if remaining == 0:
                    break
        if not changed:
            break
    return quotas


def sample_file(path, year, category, target, row_groups_per_file, min_family_rows,
                reservoir_cap, seed, pq, batch_size):
    pf = pq.ParquetFile(str(path))
    identity = stat_identity(path, pf)
    columns = set(pf.schema_arrow.names)
    required = {"domain", "label", "family"}
    if not required.issubset(columns):
        raise ValueError("{} missing columns {}".format(path, sorted(required - columns)))
    expected_label = 0 if category == "benign" else 1
    group_count = pf.metadata.num_row_groups
    chosen = sorted(random.Random(seed_for(seed, year, category, "groups")).sample(
        range(group_count), min(row_groups_per_file, group_count)
    ))
    reservoir_limit = max(reservoir_cap, target)
    fam_counts = Counter()
    fam_reservoirs = defaultdict(list)
    seen_domains = set()
    stats = Counter()
    seen = 0

    for rg_index in chosen:
        row_offset = 0
        rngs = {}
        for batch in pf.iter_batches(
            batch_size=batch_size,
            row_groups=[rg_index],
            columns=["domain", "label", "family"],
            use_threads=False,
        ):
            data = batch.to_pydict()
            domains = data["domain"]
            labels = data["label"]
            families = data["family"]
            for idx, raw in enumerate(domains):
                stats["rows_read_selected_groups"] += 1
                if raw is None:
                    stats["missing_domain"] += 1
                    continue
                raw_domain = str(raw)
                canonical = raw_domain.strip().lower().rstrip(".")
                if not canonical or any(ch.isspace() for ch in canonical):
                    stats["invalid_domain"] += 1
                    continue
                try:
                    label = int(labels[idx])
                except (TypeError, ValueError):
                    stats["invalid_label"] += 1
                    continue
                if label != expected_label:
                    stats["label_mismatch"] += 1
                    continue
                family = (families[idx] or "").strip() if families[idx] is not None else ""
                family_key = family or "<missing-family>"
                if not family:
                    stats["missing_family"] += 1
                if canonical in seen_domains:
                    stats["duplicate_domain_within_file_sample_frame"] += 1
                    continue
                seen_domains.add(canonical)
                fam_counts[family_key] += 1
                seen += 1
                if family_key not in rngs:
                    rngs[family_key] = random.Random(seed_for(seed, year, category, family_key, "reservoir"))
                row = {
                    "sample_id": hashlib.sha256(("DRIFT|{}|{}|{}|{}|{}".format(
                        year, category, expected_label, family_key, canonical
                    )).encode("utf-8")).hexdigest()[:24],
                    "raw_domain": raw_domain,
                    "canonical_domain": canonical,
                    "domain_name": canonical,
                    "label": expected_label,
                    "dataset_year": year,
                    "dataset_class": category,
                    "family": family,
                    "source": "DRIFT-DSN-2026 public dataset",
                    "source_file": path.name,
                    "row_group": rg_index,
                    "row_in_group": row_offset + idx,
                    "sampling_seed": seed,
                }
                reservoir = fam_reservoirs[family_key]
                if len(reservoir) < reservoir_limit:
                    reservoir.append(row)
                else:
                    replacement = rngs[family_key].randrange(fam_counts[family_key])
                    if replacement < reservoir_limit:
                        reservoir[replacement] = row
            row_offset += len(domains)

    quotas = family_quotas(fam_counts, target, min_family_rows, reservoir_limit)
    selected = []
    family_sample_counts = {}
    for family_key in sorted(quotas):
        pool = fam_reservoirs[family_key]
        rng = random.Random(seed_for(seed, year, category, family_key, "final-order"))
        rng.shuffle(pool)
        take = min(quotas[family_key], len(pool))
        selected.extend(pool[:take])
        family_sample_counts[family_key] = take
    selected.sort(key=lambda row: (row["family"], row["sample_id"]))
    identity_after = stat_identity(path, pf)
    if (identity["size_bytes"], identity["mtime_ns"]) != (identity_after["size_bytes"], identity_after["mtime_ns"]):
        raise RuntimeError("Source changed during read: {}".format(path))
    return selected, {
        "year": year,
        "category": category,
        "identity": identity,
        "selected_row_groups": chosen,
        "target_rows": target,
        "selected_rows": len(selected),
        "stats": dict(stats),
        "family_unique_in_selected_frame": len(fam_counts),
        "family_counts_selected_frame": dict(sorted(fam_counts.items())),
        "family_sample_counts": dict(sorted(family_sample_counts.items())),
        "family_rows_available_in_reservoir": {family: len(rows) for family, rows in sorted(fam_reservoirs.items())},
    }


def write_csv(path, rows, fields):
    with Path(path).open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description="Build a bounded, family-stratified DRIFT feature batch; not a model test set.")
    parser.add_argument("--input-dir", default=r"H:\dga\dga-detection-drift26dsn\raw_including_TLD")
    parser.add_argument("--output", default=r"H:\dga\processed\drift-feature-batch-20261203-v1")
    parser.add_argument("--years", default="2017,2018,2019,2020,2021,2022,2023,2024,2025")
    parser.add_argument("--per-year-class-target", type=int, default=8000)
    parser.add_argument("--row-groups-per-file", type=int, default=2)
    parser.add_argument("--min-per-family", type=int, default=100)
    parser.add_argument("--family-reservoir-cap", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20261203)
    parser.add_argument("--batch-size", type=int, default=16384)
    parser.add_argument("--max-runtime-seconds", type=int, default=7200)
    parser.add_argument("--feature-pythonpath", default=r"H:\dga\tmp-pydeps-tld")
    args = parser.parse_args()
    if min(args.per_year_class_target, args.row_groups_per_file, args.min_per_family, args.family_reservoir_cap, args.batch_size, args.max_runtime_seconds) < 1:
        raise SystemExit("All count, batch and timeout options must be >= 1")
    try:
        years = sorted({int(v.strip()) for v in args.years.split(",") if v.strip()})
    except ValueError:
        raise SystemExit("--years must be comma-separated integers")
    if not years or any(y < 2017 or y > 2025 for y in years):
        raise SystemExit("Supported DRIFT years are 2017 through 2025")
    input_dir = Path(args.input_dir).resolve()
    output = Path(args.output).resolve()
    if not input_dir.is_dir():
        raise SystemExit("Input directory not found: {}".format(input_dir))
    if output.exists():
        raise SystemExit("Refusing to overwrite existing output: {}".format(output))
    try:
        import pyarrow
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise SystemExit("pyarrow is required: {}".format(exc))

    output.parent.mkdir(parents=True, exist_ok=True)
    staging = output.parent / ("." + output.name + ".staging-" + uuid.uuid4().hex[:8])
    staging.mkdir()
    started = time.monotonic()
    input_audits = []
    sampled = []
    try:
        for year in years:
            for category in ("benign", "dga"):
                path = input_dir / "T{}_{}.parquet".format(str(year)[-2:], category)
                if not path.is_file():
                    raise FileNotFoundError("Missing expected input: {}".format(path))
                rows, audit = sample_file(
                    path, year, category, args.per_year_class_target,
                    args.row_groups_per_file, args.min_per_family,
                    args.family_reservoir_cap, args.seed, pq, args.batch_size,
                )
                sampled.extend(rows)
                input_audits.append(audit)
                print("Sampled {} {} rows={} families={} row_groups={}".format(
                    year, category, len(rows), audit["family_unique_in_selected_frame"],
                    audit["selected_row_groups"],
                ), flush=True)

        # Keep every sampled row auditable; conflicts and same-label duplicates are written separately.
        by_domain = defaultdict(list)
        for row in sampled:
            by_domain[row["canonical_domain"]].append(row)
        conflict_domains = set()
        duplicate_rows = []
        conflict_rows = []
        feature_rows = []
        for domain, variants in by_domain.items():
            labels = {r["label"] for r in variants}
            families = {r["family"] for r in variants if r["label"] == 1}
            if len(labels) > 1 or len(families) > 1:
                conflict_domains.add(domain)
                conflict_rows.extend(variants)
                continue
            ordered = sorted(variants, key=lambda r: (r["dataset_year"], r["dataset_class"], r["source_file"], r["row_group"], r["row_in_group"]))
            feature_rows.append(ordered[0])
            duplicate_rows.extend(ordered[1:])

        write_csv(staging / "sampled_source_rows.csv", sampled, BASE_FIELDS)
        write_csv(staging / "duplicate_domain_rows.csv", duplicate_rows, BASE_FIELDS)
        write_csv(staging / "domain_conflicts.csv", conflict_rows, BASE_FIELDS)

        repo_root = REPO_ROOT.resolve()
        original_cwd = Path.cwd()
        if args.feature_pythonpath:
            sys.path.insert(0, str(Path(args.feature_pythonpath).resolve()))
        os.chdir(str(repo_root))
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        feature_source = repo_root / "feature_extraction.py"
        feature_sha = hashlib.sha256(feature_source.read_bytes()).hexdigest()
        try:
            import feature_extraction
            feature_started = time.monotonic()
            successes = 0
            failures = Counter()
            per_stratum = defaultdict(Counter)
            with (staging / "features_27d.csv").open("w", encoding="utf-8-sig", newline="") as feature_handle, \
                 (staging / "feature_failures.csv").open("w", encoding="utf-8-sig", newline="") as fail_handle:
                feature_writer = csv.DictWriter(feature_handle, fieldnames=FEATURE_FIELDS, extrasaction="ignore")
                failure_fields = BASE_FIELDS + ["error"]
                fail_writer = csv.DictWriter(fail_handle, fieldnames=failure_fields, extrasaction="ignore")
                feature_writer.writeheader()
                fail_writer.writeheader()
                for index, row in enumerate(feature_rows, 1):
                    if time.monotonic() - started >= args.max_runtime_seconds:
                        raise TimeoutError("Configured runtime limit reached after {} feature attempts".format(index - 1))
                    try:
                        values = feature_extraction.get_feature(row["canonical_domain"])
                        if len(values) != 27:
                            raise ValueError("Expected 27 features, got {}".format(len(values)))
                        values = [float(v) for v in values]
                        if not all(math.isfinite(v) for v in values):
                            raise ValueError("Non-finite feature value")
                        feature_writer.writerow({**row, **dict(zip(FEATURES, values))})
                        successes += 1
                        per_stratum[(row["dataset_year"], row["dataset_class"])]["feature_success"] += 1
                        per_stratum[(row["dataset_year"], row["dataset_class"], row["family"])]["feature_success"] += 1
                    except Exception as exc:
                        fail_writer.writerow({**row, "error": "{}: {}".format(type(exc).__name__, str(exc)[:400])})
                        failures[type(exc).__name__] += 1
                        per_stratum[(row["dataset_year"], row["dataset_class"])]["feature_failure"] += 1
                        per_stratum[(row["dataset_year"], row["dataset_class"], row["family"])]["feature_failure"] += 1
                    if index == 1 or index % 1000 == 0 or index == len(feature_rows):
                        feature_handle.flush()
                        fail_handle.flush()
                        elapsed = time.monotonic() - feature_started
                        print("Features {}/{} success={} failures={} elapsed={:.1f}s".format(
                            index, len(feature_rows), successes, sum(failures.values()), elapsed
                        ), flush=True)
        finally:
            os.chdir(str(original_cwd))

        per_year_class = {}
        family_counts = {}
        for audit in input_audits:
            key = "{}-{}".format(audit["year"], audit["category"])
            strata = per_stratum[(audit["year"], audit["category"])]
            per_year_class[key] = {
                "selected_before_global_dedup": audit["selected_rows"],
                "feature_success": strata["feature_success"],
                "feature_failure": strata["feature_failure"],
                "family_unique_in_selected_row_groups": audit["family_unique_in_selected_frame"],
                "selected_row_groups": audit["selected_row_groups"],
                "candidate_rows_read": audit["stats"]["rows_read_selected_groups"],
                "same_file_duplicate_domains": audit["stats"].get("duplicate_domain_within_file_sample_frame", 0),
            }
            family_counts[key] = {
                "source_frame_counts": audit["family_counts_selected_frame"],
                "selected_counts": audit["family_sample_counts"],
                "available_reservoir_counts": audit["family_rows_available_in_reservoir"],
            }

        status = "complete"
        manifest = {
            "schema_version": 1,
            "status": status,
            "dataset_role": "DRIFT分层大样本特征试验集",
            "is_full_dataset": False,
            "is_final_training_set": False,
            "is_model_test_set": False,
            "model_training_started": False,
            "input_source": str(input_dir),
            "years": years,
            "class_mapping": {"Benign": 0, "DGA": 1},
            "sampling": {
                "seed": args.seed,
                "row_groups_per_year_class": args.row_groups_per_file,
                "per_year_class_target": args.per_year_class_target,
                "minimum_per_family_when_available": args.min_per_family,
                "family_reservoir_cap": max(args.family_reservoir_cap, args.per_year_class_target),
                "method": "Seeded scattered row-group selection, followed by streaming domain de-duplication and per-family reservoir sampling; allocate a minimum to every family represented in the selected row-group frame, then round-robin remaining slots. Benign has the single benign family stratum.",
                "limitations": "Only selected row groups were scanned; the sample frame is not the full yearly population. Within-file family balance is deliberate and differs from natural prevalence. Results are not a model test or final training dataset.",
            },
            "input_file_identity": [dict(audit["identity"], year=audit["year"], category=audit["category"], selected_row_groups=audit["selected_row_groups"]) for audit in input_audits],
            "per_year_class": per_year_class,
            "family_strata": family_counts,
            "duplicates_and_conflicts": {
                "sampled_rows": len(sampled),
                "same_label_duplicate_rows_removed_from_feature_file": len(duplicate_rows),
                "conflict_domain_count": len(conflict_domains),
                "conflict_rows_preserved_separately": len(conflict_rows),
            },
            "feature_result": {
                "attempted_unique_nonconflict_domains": len(feature_rows),
                "success": successes,
                "failures": sum(failures.values()),
                "failure_types": dict(failures),
                "feature_count": 27,
                "columns_in_order": FEATURE_FIELDS,
                "source_file": str(feature_source),
                "source_sha256": feature_sha,
            },
            "timing_seconds": {
                "feature_extraction": round(time.monotonic() - feature_started, 3),
                "total_elapsed": round(time.monotonic() - started, 3),
                "feature_rows_per_second": round(successes / max(time.monotonic() - feature_started, 1e-9), 3),
                "configured_max_runtime_seconds": args.max_runtime_seconds,
            },
            "environment": {"python": sys.version, "pyarrow": pyarrow.__version__, "feature_pythonpath": args.feature_pythonpath},
            "files": {
                "combined_features": "features_27d.csv",
                "sampled_source_rows": "sampled_source_rows.csv",
                "same_label_duplicate_rows": "duplicate_domain_rows.csv",
                "label_or_family_conflicts": "domain_conflicts.csv",
                "feature_failures": "feature_failures.csv",
            },
            "notes": [
                "Uses complete domain values from raw_including_TLD; DRIFT_input_eSLD was not used.",
                "Raw full domain, normalized domain, year, label, family, source, source file, row-group location and stable sample_id are retained.",
                "Input Parquet was not modified. Full-file SHA256 was intentionally not computed; path/size/mtime/Parquet metadata plus sampled row-group indexes are recorded.",
                "This is a stratified large-sample feature extraction experiment only. It is not a full dataset, final training set, model test set or model performance result.",
                "No scaler is fit here; downstream training must fit any preprocessing on training data only.",
            ],
        }
        (staging / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        (staging / "README.md").write_text(
            "# DRIFT分层大样本特征试验集\n\n"
            "本目录是基于`raw_including_TLD`完整域名的有界27维特征提取试验，不是全量数据、最终训练集或模型测试集。"
            "各年份/类别从固定随机种子的离散row group取样，再按family做小家族优先的分层抽样。\n\n"
            "`features_27d.csv`为合并特征表；`sampled_source_rows.csv`保留抽样来源；同标签重复和标签/family冲突分别保留在独立CSV；"
            "`feature_failures.csv`保留特征失败；`manifest.json`记录row group、抽样参数、层计数、耗时、文件身份及限制。\n",
            encoding="utf-8",
        )
        staging.rename(output)
    except Exception:
        checkpoint = {
            "status": "incomplete",
            "reason": "Extraction did not reach the final manifest step; partial files, if any, are retained in this task staging directory.",
            "elapsed_seconds": round(time.monotonic() - started, 3),
        }
        try:
            (staging / "checkpoint.json").write_text(json.dumps(checkpoint, indent=2), encoding="utf-8")
        except Exception:
            pass
        print("Stopped without modifying source Parquet; staging retained: {}".format(staging), file=sys.stderr)
        raise

    print("Completed bounded DRIFT feature batch: {}".format(output))
    print("sampled={} unique_feature_inputs={} success={} failures={} elapsed={:.1f}s".format(
        len(sampled), len(feature_rows), successes, sum(failures.values()), time.monotonic() - started
    ))
    print("This is a stratified feature experiment, not a full or final model dataset.")


if __name__ == "__main__":
    main()
