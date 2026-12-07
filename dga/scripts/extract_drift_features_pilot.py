#!/usr/bin/env python3
"""Extract bounded 27D feature samples from DRIFT raw_including_TLD Parquet.

This is a feature-extraction technical pilot, not a model training or test set.
It reads a seeded subset of row groups per year/class file (not all Parquet rows),
then performs deterministic reservoir sampling within those row groups. Source
Parquet files are read-only; outputs are atomically published to a new directory.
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
FEATURE_NAMES = [
    "domain_len", "sld_len", "tld_len", "uni_domain", "uni_sld", "uni_tld",
    "flag_dga", "flag_dig", "sym", "hex", "dig", "vow", "con",
    "rep_char_ratio", "cons_con_ratio", "cons_dig_ratio", "tokens_sld",
    "digits_sld", "ent", "gni", "cer", "gram2_med", "gram3_med",
    "gram2_cmed", "gram3_cmed", "hmm_prob", "sld_gib",
]
SAMPLE_FIELDS = [
    "domain_name", "label", "dataset_year", "dataset_class", "family",
    "source_file", "row_group", "row_in_group", "sample_seed",
]
FEATURE_FIELDS = ["domain_name", "label"] + FEATURE_NAMES


def deterministic_rng(seed, year, category):
    digest = hashlib.sha256("{}:{}:{}".format(seed, year, category).encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def file_identity(path, parquet_file):
    stat = path.stat()
    return {
        "path": str(path.resolve()),
        "size_bytes": stat.st_size,
        "mtime_ns": stat.st_mtime_ns,
        "parquet_num_rows": parquet_file.metadata.num_rows,
        "parquet_num_row_groups": parquet_file.metadata.num_row_groups,
        "schema": str(parquet_file.schema_arrow),
        "hash_strategy": "No full-file SHA256: hashing would require a separate full read of large source Parquet files. Identity is recorded as resolved path + size + mtime_ns + Parquet row/schema metadata; selected rowgroup indexes and sampling seed are recorded separately.",
    }


def select_samples(path, year, category, count, row_group_count, seed, pq):
    parquet_file = pq.ParquetFile(str(path))
    identity_before = file_identity(path, parquet_file)
    fields = set(parquet_file.schema_arrow.names)
    required = {"domain", "label", "family"}
    if not required.issubset(fields):
        raise ValueError("{} lacks expected fields: {}".format(path, sorted(required - fields)))

    rg_total = parquet_file.metadata.num_row_groups
    if rg_total <= 0:
        raise ValueError("No row groups in {}".format(path))
    k = min(row_group_count, rg_total)
    rng = deterministic_rng(seed, year, category)
    selected_groups = sorted(rng.sample(range(rg_total), k))
    reservoir = []
    seen_domains = set()
    stats = Counter()
    row_details = {}
    row_seen_global = 0

    for rg_index in selected_groups:
        table = parquet_file.read_row_group(rg_index, columns=["domain", "label", "family"])
        # pyarrow converts only the bounded selected row groups to Python objects.
        for row_index, record in enumerate(table.to_pylist()):
            stats["rows_read_from_selected_row_groups"] += 1
            domain = (record.get("domain") or "").strip().lower().rstrip(".")
            family = (record.get("family") or "").strip()
            try:
                label = int(record.get("label"))
            except (ValueError, TypeError):
                stats["invalid_label"] += 1
                continue
            expected_label = 0 if category == "benign" else 1
            if label != expected_label:
                stats["label_mismatch_for_file_class"] += 1
                continue
            if not domain or any(ch.isspace() for ch in domain):
                stats["invalid_domain"] += 1
                continue
            if not family:
                stats["missing_family"] += 1
            if domain in seen_domains:
                stats["duplicate_domain_in_selected_groups"] += 1
                continue
            seen_domains.add(domain)
            row_seen_global += 1
            row = {
                "domain_name": domain,
                "label": label,
                "dataset_year": year,
                "dataset_class": category,
                "family": family,
                "source_file": path.name,
                "row_group": rg_index,
                "row_in_group": row_index,
                "sample_seed": seed,
            }
            if len(reservoir) < count:
                reservoir.append(row)
                row_details[domain] = row
            else:
                replacement = rng.randrange(row_seen_global)
                if replacement < count:
                    old_domain = reservoir[replacement]["domain_name"]
                    row_details.pop(old_domain, None)
                    reservoir[replacement] = row
                    row_details[domain] = row

    stats["unique_valid_domains_seen_in_selected_groups"] = row_seen_global
    stats["selected_unique_domains"] = len(reservoir)
    stats["selected_row_groups"] = len(selected_groups)
    stats["family_unique_in_sample"] = len({r["family"] for r in reservoir if r["family"]})
    stats["family_missing_in_sample"] = sum(not r["family"] for r in reservoir)
    identity_after = file_identity(path, parquet_file)
    if (identity_before["size_bytes"], identity_before["mtime_ns"]) != (identity_after["size_bytes"], identity_after["mtime_ns"]):
        raise RuntimeError("Source file changed during bounded read; refusing to use it: {}".format(path))
    return sorted(reservoir, key=lambda r: r["domain_name"]), {
        "identity": identity_before,
        "category": category,
        "year": year,
        "selected_row_groups": selected_groups,
        "stats": dict(stats),
        "sampled_family_counts": dict(sorted(Counter(r["family"] or "<missing>" for r in reservoir).items())),
    }


def extract_features(rows, repo_root, dependency_path=None):
    if dependency_path:
        sys.path.insert(0, str(Path(dependency_path).resolve()))
    repo_root = Path(repo_root).resolve()
    original_cwd = Path.cwd()
    os.chdir(str(repo_root))
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    try:
        import feature_extraction
        features, failures = [], []
        started = time.monotonic()
        for index, row in enumerate(rows, 1):
            try:
                values = feature_extraction.get_feature(row["domain_name"])
                if len(values) != 27:
                    raise ValueError("Expected 27 features; got {}".format(len(values)))
                values = [float(value) for value in values]
                if not all(math.isfinite(value) for value in values):
                    raise ValueError("Feature vector contains non-finite values")
                features.append({"domain_name": row["domain_name"], "label": row["label"], **dict(zip(FEATURE_NAMES, values))})
            except Exception as exc:
                failures.append({
                    "domain_name": row["domain_name"],
                    "label": row["label"],
                    "dataset_year": row["dataset_year"],
                    "dataset_class": row["dataset_class"],
                    "family": row["family"],
                    "source_file": row["source_file"],
                    "error": "{}: {}".format(type(exc).__name__, str(exc)[:400]),
                })
            if index == 1 or index % 250 == 0 or index == len(rows):
                print("Feature extraction {}/{} elapsed={:.1f}s".format(index, len(rows), time.monotonic() - started), flush=True)
        return features, failures, time.monotonic() - started
    finally:
        os.chdir(str(original_cwd))


def write_csv(path, rows, fields):
    with Path(path).open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description="Bounded DRIFT 27D feature extraction pilot. Not a model test set.")
    parser.add_argument("--input-dir", default=r"H:\dga\dga-detection-drift26dsn\raw_including_TLD")
    parser.add_argument("--output", default=r"H:\dga\processed\drift-feature-pilot-20261203-rerun1")
    parser.add_argument("--years", default="2017,2018,2019,2020,2021,2022,2023,2024,2025", help="Comma-separated years")
    parser.add_argument("--per-file-cap", type=int, default=1000, help="Maximum unique rows per year/category")
    parser.add_argument("--row-groups-per-file", type=int, default=1, help="Seeded row-group subsample count; avoids full-file scans")
    parser.add_argument("--seed", type=int, default=20261203)
    parser.add_argument("--feature-pythonpath", default=r"H:\dga\tmp-pydeps-tld", help="Optional existing dependency directory, e.g. previously installed tld package; no install is performed")
    args = parser.parse_args()
    if args.per_file_cap < 1 or args.row_groups_per_file < 1:
        raise SystemExit("--per-file-cap and --row-groups-per-file must be >= 1")
    try:
        years = sorted({int(value.strip()) for value in args.years.split(",") if value.strip()})
    except ValueError:
        raise SystemExit("--years must be comma-separated integers")
    if not years or any(year < 2017 or year > 2025 for year in years):
        raise SystemExit("--years must select one or more years from 2017 through 2025")

    input_dir = Path(args.input_dir).resolve()
    if not input_dir.is_dir():
        raise SystemExit("Input directory does not exist: {}".format(input_dir))
    output = Path(args.output).resolve()
    if output.exists():
        raise SystemExit("Refusing to overwrite existing output directory: {}".format(output))
    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise SystemExit("pyarrow is required in the chosen runtime: {}".format(exc))

    output.parent.mkdir(parents=True, exist_ok=True)
    staging = output.parent / ("." + output.name + ".staging-" + uuid.uuid4().hex[:8])
    staging.mkdir()
    started = time.monotonic()
    all_rows, input_records = [], []
    try:
        for year in years:
            for category in ("benign", "dga"):
                path = input_dir / "T{}_{}.parquet".format(str(year)[-2:], category)
                if not path.is_file():
                    raise FileNotFoundError("Missing expected DRIFT input: {}".format(path))
                rows, record = select_samples(
                    path, year, category, args.per_file_cap,
                    args.row_groups_per_file, args.seed, pq,
                )
                record["stats"]["selected_year_class_records"] = len(rows)
                all_rows.extend(rows)
                input_records.append(record)
                print("Selected year={} category={} rows={} from row_groups={}/{}".format(
                    year, category, len(rows), len(record["selected_row_groups"]),
                    record["identity"]["parquet_num_row_groups"],
                ), flush=True)

        # Detect any normalized-domain label conflicts across the bounded selection.
        labels_by_domain = defaultdict(set)
        for row in all_rows:
            labels_by_domain[row["domain_name"]].add(row["label"])
        conflicting = {domain for domain, labels in labels_by_domain.items() if len(labels) > 1}
        conflict_rows = [row for row in all_rows if row["domain_name"] in conflicting]
        feature_input = [row for row in all_rows if row["domain_name"] not in conflicting]
        # Deduplicate same-domain/same-label rows across years, keeping earliest year.
        dedup = {}
        duplicate_count = 0
        for row in sorted(feature_input, key=lambda r: (r["dataset_year"], r["dataset_class"], r["domain_name"])):
            key = row["domain_name"]
            if key in dedup:
                duplicate_count += 1
                continue
            dedup[key] = row
        feature_input = list(dedup.values())

        write_csv(staging / "sampled_source_rows.csv", all_rows, SAMPLE_FIELDS)
        write_csv(staging / "label_conflicts.csv", conflict_rows, SAMPLE_FIELDS)
        feature_rows, failures, feature_elapsed = extract_features(
            feature_input, REPO_ROOT, args.feature_pythonpath
        )
        write_csv(staging / "features_27d.csv", feature_rows, FEATURE_FIELDS)
        write_csv(staging / "feature_failures.csv", failures, [
            "domain_name", "label", "dataset_year", "dataset_class", "family", "source_file", "error"
        ])

        per_year_class = {}
        family_coverage = {}
        feature_domain_year_class = {
            row["domain_name"]: (row["dataset_year"], row["dataset_class"])
            for row in feature_input
        }
        feature_success_counts = Counter(
            feature_domain_year_class[row["domain_name"]]
            for row in feature_rows
        )
        for record in input_records:
            key = "{}-{}".format(record["year"], record["category"])
            per_year_class[key] = {
                "selected": record["stats"]["selected_unique_domains"],
                "feature_success": feature_success_counts[(record["year"], record["category"])],
                "feature_failed": sum(1 for row in failures if row["dataset_year"] == record["year"] and row["dataset_class"] == record["category"]),
                "rows_read_from_selected_row_groups": record["stats"]["rows_read_from_selected_row_groups"],
                "selected_row_groups": record["selected_row_groups"],
            }
            family_coverage[key] = record["sampled_family_counts"]

        try:
            import feature_extraction as _fe  # optional only for best-effort version fingerprint below
            feature_source = Path(_fe.__file__).resolve()
            feature_sha = hashlib.sha256(feature_source.read_bytes()).hexdigest()
        except Exception:
            feature_source = REPO_ROOT / "feature_extraction.py"
            feature_sha = None

        manifest = {
            "schema_version": 1,
            "purpose": "bounded_27d_feature_extraction_technical_pilot",
            "is_model_test_set": False,
            "model_training_started": False,
            "input_source": str(input_dir),
            "years": years,
            "class_mapping": {"Benign": 0, "DGA": 1},
            "sampling": {
                "method": "For each annual/category Parquet file, deterministically choose row-group indexes using SHA256-derived seed; read only those row groups; perform seeded reservoir sampling of unique normalized domains within selected row groups; cap selected rows at per-file-cap.",
                "seed": args.seed,
                "per_file_cap": args.per_file_cap,
                "row_groups_per_file": args.row_groups_per_file,
                "not_full_file_random_sample": True,
                "warning": "Row-group subsampling limits I/O but may be biased by Parquet row ordering/group construction. This output is for feature pipeline feasibility only, not a statistically representative benchmark or model test set.",
            },
            "input_file_identity": input_records,
            "per_year_class": per_year_class,
            "family_coverage_in_selected_rows": family_coverage,
            "totals": {
                "sampled_source_rows_before_cross_file_dedup": len(all_rows),
                "label_conflict_domain_count": len(conflicting),
                "same_domain_same_label_cross_file_duplicates_removed": duplicate_count,
                "unique_feature_attempts": len(feature_input),
                "feature_success": len(feature_rows),
                "feature_failure": len(failures),
                "feature_count": 27,
            },
            "timing_seconds": {
                "feature_extraction": round(feature_elapsed, 3),
                "total_script_elapsed": round(time.monotonic() - started, 3),
                "feature_rows_per_second": round(len(feature_input) / feature_elapsed, 3) if feature_elapsed else None,
            },
            "feature_contract": {
                "source_file": str(feature_source),
                "source_sha256": feature_sha,
                "feature_names_in_order": FEATURE_NAMES,
                "dependency_environment": {
                    "python": sys.version,
                    "pyarrow": __import__("pyarrow").__version__,
                    "feature_pythonpath": args.feature_pythonpath,
                },
                "note": "Uses existing legacy feature_extraction.get_feature without changing its implementation. Features are not scaled; any scaler must be fit on training data only.",
            },
            "known_limits": [
                "No full-file SHA256 was computed because that would require an additional full read of multi-gigabyte source files; source identity uses resolved path, size, mtime_ns, Parquet row/group metadata and schema.",
                "At most selected row groups were read; most source rows were not scanned.",
                "This is not a train/validation/test split and no model was trained or scored.",
                "Feature extraction depends on legacy HMM/Gib/TLD/wordfreq resources and installed package compatibility.",
                "Domain normalization here is lower-case and strips a trailing dot; this is a bounded technical pilot, not a finalized canonicalization audit.",
            ],
        }
        (staging / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        readme = """# DRIFT 27维特征提取技术试跑\n\n本目录只验证有界抽样和现有27维特征提取器能否处理DRIFT完整域名数据。它不是模型训练集、验证集或测试集，也没有模型效果指标。\n\n- `sampled_source_rows.csv`：抽中的原始域名、Benign/DGA标签、family、年份和Parquet行组位置。\n- `features_27d.csv`：成功提取的27维特征。\n- `feature_failures.csv`：提取失败详情。\n- `label_conflicts.csv`：同一规范化域名出现标签冲突的样本。\n- `manifest.json`：固定seed、抽样row group、文件身份、家族覆盖、行数、耗时、代码指纹及限制。\n\n抽样先固定随机row group，再在所选行组内做reservoir。因为为降低I/O没有扫描每个年度文件的全部行，它可能受原Parquet排序影响，只用于技术可行性检查。\n"""
        (staging / "README.md").write_text(readme, encoding="utf-8")
        staging.rename(output)
    except Exception:
        print("Pilot stopped; source Parquet files were not modified. Staging retained for diagnosis: {}".format(staging), file=sys.stderr)
        raise

    print("Feature pilot complete: {}".format(output))
    print("Sample rows={} feature_success={} feature_failures={} elapsed={:.1f}s".format(
        len(all_rows), len(feature_rows), len(failures), time.monotonic() - started
    ))
    print("This directory is a feature extraction pilot only; no model testing was performed.")


if __name__ == "__main__":
    main()
