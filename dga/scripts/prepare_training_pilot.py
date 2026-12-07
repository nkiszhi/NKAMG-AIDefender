#!/usr/bin/env python3
"""Build a small, reproducible weak-label pilot dataset from dated domain feeds.

The output is intended for pipeline feasibility experiments only. Maltrail's
malicious tag and Tranco membership are retained as provisional label bases;
neither is promoted to verified DGA/benign ground truth by this script.
Raw source files are read-only and an existing output directory is never
overwritten.
"""

import argparse
import csv
import hashlib
import heapq
import json
import math
import os
import random
import sys
import uuid
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
MALICIOUS_TAG = "malicious_intel_tag"
RAW_FIELDS = [
    "domain_ascii", "label", "label_basis", "split", "observed_date",
    "source_year", "tag_raw", "source_raw", "dga_family",
    "evaluation_status",
]
FEATURE_NAMES = [
    "domain_len", "sld_len", "tld_len", "uni_domain", "uni_sld",
    "uni_tld", "flag_dga", "flag_dig", "sym", "hex", "dig", "vow",
    "con", "rep_char_ratio", "cons_con_ratio", "cons_dig_ratio",
    "tokens_sld", "digits_sld", "ent", "gni", "cer", "gram2_med",
    "gram3_med", "gram2_cmed", "gram3_cmed", "hmm_prob", "sld_gib",
]


def stable_score(seed, *parts):
    payload = "\0".join([str(seed)] + [str(part) for part in parts]).encode("utf-8")
    return int.from_bytes(hashlib.sha256(payload).digest()[:8], "big")


def parse_day(value, field):
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        raise ValueError("{} must be YYYY-MM-DD, got {!r}".format(field, value))


def sample_year(path, year, start_day, end_day, sample_count, per_day_cap, seed):
    """Sample unique malicious-tag domains with bounded retained memory per day."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(
            "Candidate gzip not found: {}. Wait for the existing yearly extraction to "
            "finish and publish its final directory; do not read its live staging file.".format(path)
        )

    selected_by_day = defaultdict(list)
    counters = Counter()
    last_day = None
    with path.open("rb") as raw_handle:
        import gzip
        with gzip.GzipFile(fileobj=raw_handle, mode="rb") as binary:
            import io
            text = io.TextIOWrapper(binary, encoding="utf-8-sig", newline="")
            reader = csv.DictReader(text)
            required = {"observed_date", "domain_ascii", "tag_raw", "source_raw", "tag_class"}
            missing = required - set(reader.fieldnames or [])
            if missing:
                raise ValueError("{} is missing required columns: {}".format(path, sorted(missing)))

            active_day = None
            day_seen = set()
            day_heap = []
            day_quota = max(1, per_day_cap)

            def finish_day(day, heap):
                if day is None or not (start_day <= day <= end_day):
                    return
                rows = [entry[2] for entry in heap]
                # Keep deterministic priority order so subsequent truncation is stable.
                rows.sort(key=lambda item: (stable_score(seed, year, item["domain_ascii"]), item["domain_ascii"]))
                selected_by_day[day.isoformat()] = rows

            for row in reader:
                counters["rows_scanned"] += 1
                raw_day = row.get("observed_date", "")
                current_day = parse_day(raw_day, "observed_date")
                if current_day.year != year:
                    raise ValueError("Unexpected {} row in {} input: {}".format(current_day.year, year, raw_day))
                if last_day is not None and current_day < last_day:
                    raise ValueError("Candidate file is not ordered by observed_date: {} then {}".format(last_day, current_day))
                last_day = current_day

                if current_day > end_day:
                    # clean_maltrail_domains.py emits sorted dates; this stops a pilot scan early.
                    break
                if current_day < start_day:
                    counters["outside_date_range"] += 1
                    continue

                if active_day != current_day:
                    finish_day(active_day, day_heap)
                    active_day = current_day
                    day_seen = set()
                    day_heap = []

                if row.get("tag_class") != MALICIOUS_TAG:
                    counters["excluded_non_malicious_tag"] += 1
                    continue
                domain = (row.get("domain_ascii") or "").strip().lower().rstrip(".")
                if not domain:
                    counters["excluded_empty_domain"] += 1
                    continue
                if domain in day_seen:
                    counters["duplicate_domain_same_day"] += 1
                    continue
                day_seen.add(domain)
                counters["unique_malicious_domains_by_day"] += 1

                clean_row = {
                    "domain_ascii": domain,
                    "label": 1,
                    "label_basis": "malicious_intel_candidate",
                    "split": "train" if year == start_day.year else "holdout",
                    "observed_date": current_day.isoformat(),
                    "source_year": year,
                    "tag_raw": (row.get("tag_raw") or "").strip(),
                    "source_raw": (row.get("source_raw") or "").strip(),
                    "dga_family": "",
                    "evaluation_status": "weak_label_pilot",
                }
                priority = stable_score(seed, year, current_day.isoformat(), domain)
                item = (priority, domain, clean_row)
                if len(day_heap) < day_quota:
                    heapq.heappush(day_heap, (-priority, domain, clean_row))
                elif priority < -day_heap[0][0]:
                    heapq.heapreplace(day_heap, (-priority, domain, clean_row))
                counters["sample_candidates_seen"] += 1

            finish_day(active_day, day_heap)

    combined = []
    for day in sorted(selected_by_day):
        combined.extend(selected_by_day[day])
    # Remove cross-day duplicates, keeping the earliest observation in the selected date range.
    unique = {}
    for row in sorted(combined, key=lambda item: (item["observed_date"], item["domain_ascii"])):
        unique.setdefault(row["domain_ascii"], row)
    rows = list(unique.values())
    rows.sort(key=lambda item: (stable_score(seed, year, item["domain_ascii"]), item["domain_ascii"]))
    rows = rows[:sample_count]
    counters["selected_unique_domains"] = len(rows)
    counters["selected_date_count"] = len(selected_by_day)
    return rows, dict(counters)


def sample_tranco(path, count, excluded_domains, seed):
    """Take a deterministic sample across the full rank list without loading it all."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError("Tranco CSV not found: {}".format(path))
    heap = []
    counters = Counter()
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        for row in reader:
            counters["rows_scanned"] += 1
            if len(row) < 2:
                counters["malformed_rows"] += 1
                continue
            try:
                rank = int(row[0].strip())
            except ValueError:
                counters["malformed_rows"] += 1
                continue
            domain = row[1].strip().lower().rstrip(".")
            if not domain or any(ch.isspace() for ch in domain) or "/" in domain or ":" in domain:
                counters["malformed_rows"] += 1
                continue
            if domain in excluded_domains:
                counters["overlap_with_maltrail_sample"] += 1
                continue
            # A stable hash gives a broad deterministic sample across the full rank list.
            priority = stable_score(seed, "tranco", rank, domain)
            record = {
                "domain_ascii": domain,
                "label": 0,
                "label_basis": "benign_tranco",
                "split": "",
                "observed_date": "",
                "source_year": "",
                "tag_raw": "",
                "source_raw": "Tranco rank {} (snapshot date not recorded in source file)".format(rank),
                "dga_family": "",
                "evaluation_status": "weak_label_pilot",
            }
            if len(heap) < count:
                heapq.heappush(heap, (-priority, domain, record))
            elif priority < -heap[0][0]:
                heapq.heapreplace(heap, (-priority, domain, record))
    rows = [entry[2] for entry in heap]
    rows.sort(key=lambda item: (stable_score(seed, "tranco-output", item["domain_ascii"]), item["domain_ascii"]))
    counters["selected_unique_domains"] = len(rows)
    return rows, dict(counters)


def attach_features(rows, repo_root):
    """Generate the current 27D contract while retaining a failure ledger."""
    if not rows:
        return [], []
    os.chdir(str(repo_root))
    sys.path.insert(0, str(repo_root))
    import feature_extraction
    valid, failures = [], []
    for index, row in enumerate(rows, 1):
        try:
            values = feature_extraction.get_feature(row["domain_ascii"])
            if len(values) != 27:
                raise ValueError("Expected 27 features, got {}".format(len(values)))
            clean_values = [float(value) for value in values]
            if not all(math.isfinite(value) for value in clean_values):
                raise ValueError("Feature vector contains NaN or infinity")
            valid.append({"domain_name": row["domain_ascii"], "label": int(row["label"]), **dict(zip(FEATURE_NAMES, clean_values))})
        except Exception as exc:
            failures.append({"domain_ascii": row["domain_ascii"], "split": row["split"], "label": row["label"], "error": "{}: {}".format(type(exc).__name__, str(exc)[:300])})
        if index % 100 == 0:
            print("Feature extraction {}/{}".format(index, len(rows)), flush=True)
    return valid, failures


def write_csv(path, rows, fields):
    with Path(path).open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser(description="Build small 2025-train / 2026-holdout candidate data for CPDGA pipeline testing.")
    parser.add_argument("--maltrail-2025", default=r"H:\dga\processed\2025-smoke-10days\domain_candidates_2025.csv.gz")
    parser.add_argument("--maltrail-2026", default=r"H:\dga\processed\2026-domain-candidates\domain_candidates_2026.csv.gz", help="Use the finalized yearly output, not an active staging gzip")
    parser.add_argument("--tranco", default=r"H:\dga\top-1m.csv")
    parser.add_argument("--start-2025", default="2025-01-01")
    parser.add_argument("--end-2025", default="2025-01-10")
    parser.add_argument("--start-2026", default="2026-01-01")
    parser.add_argument("--end-2026", default="2026-01-10")
    parser.add_argument("--per-class", type=int, default=500, help="Maximum malicious-tag candidates and Tranco candidates per split")
    parser.add_argument("--seed", type=int, default=27)
    parser.add_argument("--output", default=r"H:\dga\processed\training-pilot-20261202")
    args = parser.parse_args()
    if args.per_class <= 0:
        raise SystemExit("--per-class must be positive")

    start25, end25 = parse_day(args.start_2025, "--start-2025"), parse_day(args.end_2025, "--end-2025")
    start26, end26 = parse_day(args.start_2026, "--start-2026"), parse_day(args.end_2026, "--end-2026")
    if start25.year != 2025 or end25.year != 2025 or start25 > end25:
        raise SystemExit("2025 date range must be ordered and within 2025")
    if start26.year != 2026 or end26.year != 2026 or start26 > end26:
        raise SystemExit("2026 date range must be ordered and within 2026")

    output = Path(args.output).resolve()
    if output.exists():
        raise SystemExit("Refusing to overwrite existing output directory: {}".format(output))
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = output.parent / ("." + output.name + ".staging-" + uuid.uuid4().hex[:8])
    staging.mkdir()
    try:
        train_pos, stats25 = sample_year(args.maltrail_2025, 2025, start25, end25, args.per_class, max(args.per_class, 1), args.seed)
        holdout_pos, stats26 = sample_year(args.maltrail_2026, 2026, start26, end26, args.per_class, max(args.per_class, 1), args.seed)

        cross_year_overlap = {r["domain_ascii"] for r in train_pos} & {r["domain_ascii"] for r in holdout_pos}
        if cross_year_overlap:
            train_pos = [r for r in train_pos if r["domain_ascii"] not in cross_year_overlap]
            holdout_pos = [r for r in holdout_pos if r["domain_ascii"] not in cross_year_overlap]

        if not train_pos or not holdout_pos:
            raise RuntimeError("Not enough malicious-intelligence candidates in selected date windows (train={}, holdout={})".format(len(train_pos), len(holdout_pos)))

        excluded = {r["domain_ascii"] for r in train_pos + holdout_pos}
        # Pull extra Tranco candidates to allow overlap removal and obtain disjoint split pools.
        tranco_rows, tranco_stats = sample_tranco(args.tranco, args.per_class * 2 + len(excluded), excluded, args.seed)
        if len(tranco_rows) < args.per_class * 2:
            raise RuntimeError("Tranco provided too few unique non-overlapping candidates: {}".format(len(tranco_rows)))
        train_neg = tranco_rows[:args.per_class]
        holdout_neg = tranco_rows[args.per_class:args.per_class * 2]
        for row in train_neg:
            row["split"] = "train"
        for row in holdout_neg:
            row["split"] = "holdout"

        train_rows = train_pos + train_neg
        holdout_rows = holdout_pos + holdout_neg
        train_domains = {r["domain_ascii"] for r in train_rows}
        holdout_domains = {r["domain_ascii"] for r in holdout_rows}
        if train_domains & holdout_domains:
            raise RuntimeError("Domain leakage detected between train and holdout sets")

        write_csv(staging / "train_raw.csv", train_rows, RAW_FIELDS)
        write_csv(staging / "holdout_raw.csv", holdout_rows, RAW_FIELDS)
        write_csv(staging / "train_lstm.csv", [{"domain_name": r["domain_ascii"], "label": r["label"]} for r in train_rows], ["domain_name", "label"])
        write_csv(staging / "holdout_lstm.csv", [{"domain_name": r["domain_ascii"], "label": r["label"]} for r in holdout_rows], ["domain_name", "label"])

        feature_rows, feature_failures = attach_features(train_rows + holdout_rows, REPO_ROOT)
        valid_domains = {r["domain_name"] for r in feature_rows}
        train_features = [r for r in feature_rows if r["domain_name"] in train_domains]
        holdout_features = [r for r in feature_rows if r["domain_name"] in holdout_domains]
        feature_fields = ["domain_name", "label"] + FEATURE_NAMES
        write_csv(staging / "train_features_27d.csv", train_features, feature_fields)
        write_csv(staging / "holdout_features_27d.csv", holdout_features, feature_fields)
        write_csv(staging / "feature_failures.csv", feature_failures, ["domain_ascii", "split", "label", "error"])

        summary = {
            "schema_version": 1,
            "evaluation_status": "weak_label_pilot",
            "warning": "label=0 is a Tranco domain treated as a benign/white sample by the project data definition. label=1 is a Maltrail malicious_intel_tag threat candidate and does not specifically prove DGA generation. Pilot metrics alone do not establish production performance.",
            "label_semantics": {"1": "malicious_intel_candidate", "0": "benign_tranco"},
            "train": {"rows": len(train_rows), "label_counts": dict(Counter(str(r["label"]) for r in train_rows)), "source_year_positive": 2025, "date_range": [args.start_2025, args.end_2025], "positive_rows": len(train_pos), "negative_rows": len(train_neg)},
            "holdout": {"rows": len(holdout_rows), "label_counts": dict(Counter(str(r["label"]) for r in holdout_rows)), "source_year_positive": 2026, "date_range": [args.start_2026, args.end_2026], "positive_rows": len(holdout_pos), "negative_rows": len(holdout_neg)},
            "domain_overlap_between_splits": len(train_domains & holdout_domains),
            "cross_year_positive_overlap_excluded": len(cross_year_overlap),
            "feature_rows": {"train": len(train_features), "holdout": len(holdout_features), "failures": len(feature_failures), "feature_count": 27},
            "sampling": {"seed": args.seed, "per_class_limit_per_split": args.per_class, "tranco_file": str(Path(args.tranco).resolve()), "maltrail_2025_file": str(Path(args.maltrail_2025).resolve()), "maltrail_2026_file": str(Path(args.maltrail_2026).resolve())},
            "source_scan_stats": {"2025": stats25, "2026": stats26, "tranco": tranco_stats},
            "notes": ["Unknown, suspicious and unclassified Maltrail rows were excluded.", "Maltrail tags do not prove DGA generation.", "Tranco membership does not prove benign behavior; snapshot date is not recorded in top-1m.csv.", "Rows with feature failures remain in raw and LSTM files but are omitted from 27D feature files.", "No scaler is fit here; downstream training must fit preprocessing on training rows only and reuse it for holdout."],
        }
        (staging / "manifest.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
        readme = """# CPDGA small pilot data\n\n`label=1` means a Maltrail `malicious_intel_tag` threat-intelligence sample; it does not by itself prove DGA generation. `label=0` means a Tranco-list domain, treated as a benign/white sample by the project data definition. The 2025 positive rows are the training split; 2026 rows are the pilot holdout. Unknown/suspicious tags are excluded. Pilot metrics alone do not establish production performance.\n\n- `train_raw.csv` / `holdout_raw.csv`: labels plus evidence/source metadata.\n- `train_features_27d.csv` / `holdout_features_27d.csv`: 27 numeric features plus `domain_name` and `label`; fit any scaler on training only.\n- `train_lstm.csv` / `holdout_lstm.csv`: domain string and label for the character-sequence model.\n- `feature_failures.csv`: rows the legacy feature extractor could not process.\n- `manifest.json`: seed, ranges, counts and label definitions.\n"""
        (staging / "README.md").write_text(readme, encoding="utf-8")
        staging.rename(output)
    except Exception:
        print("Pilot preparation failed; sources remain untouched. Staging retained for diagnosis: {}".format(staging), file=sys.stderr)
        raise

    print("Pilot data created: {}".format(output))
    print("Train rows: {}; holdout rows: {}; 27D feature failures: {}".format(len(train_rows), len(holdout_rows), len(feature_failures)))
    print("Tranco rows use the project benign/white label; Maltrail positives are threat candidates, not confirmed DGA labels.")


if __name__ == "__main__":
    main()
