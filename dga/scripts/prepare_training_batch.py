#!/usr/bin/env python3
"""Prepare a reproducible, domain-disjoint 2025/2026 + Kaspersky training batch.

This builds a weak-label *malicious-intelligence candidate* classifier dataset,
not verified DGA ground truth. All sampling is deterministic and all selected
training/holdout samples are canonicalized to the project's SLD+TLD contract.
"""
import argparse
import csv
import hashlib
import heapq
import json
import math
import os
import sys
import uuid
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

from prepare_training_pilot import sample_year, write_csv, FEATURE_NAMES


def score(seed, *parts):
    data = "\0".join([str(seed)] + [str(x) for x in parts]).encode("utf-8")
    return int.from_bytes(hashlib.sha256(data).digest()[:8], "big")


def canonical(host, get_name):
    try:
        host = (host or "").strip().lower().rstrip(".").encode("idna").decode("ascii")
        if not host or len(host) > 253:
            return None
        tld, sld = get_name(host)
        if not sld or not tld or sld == "N/A" or tld == "N/A":
            return None
        result = (str(sld) + "." + str(tld)).lower().rstrip(".")
        if "." not in result or len(result) > 253:
            return None
        return result
    except Exception:
        return None


def normalize_maltrail(rows, get_name, split_name):
    selected = {}
    collapsed = 0
    for row in rows:
        domain = canonical(row["domain_ascii"], get_name)
        if not domain:
            continue
        if domain in selected:
            collapsed += 1
            continue
        selected[domain] = {
            "domain_ascii": domain, "label": 1, "label_basis": "maltrail_malicious_intel_candidate",
            "split": split_name, "observed_date": row["observed_date"], "source_year": row["source_year"],
            "tag_raw": row["tag_raw"], "source_raw": row["source_raw"], "dga_family": "",
            "evaluation_status": "weak_label_candidate",
        }
    return list(selected.values()), collapsed


def load_kaspersky(path, get_name, seed, train_cap, holdout_cap):
    by_domain = {}
    bad = Counter()
    with Path(path).open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        if reader.fieldnames != ["feed", "snapshot", "host"]:
            raise ValueError("Unexpected Kaspersky host export fields: {}".format(reader.fieldnames))
        for row in reader:
            domain = canonical(row["host"], get_name)
            if not domain:
                bad["invalid_or_unregistrable_host"] += 1
                continue
            item = by_domain.setdefault(domain, {"domain_ascii": domain, "feeds": set(), "snapshots": set()})
            item["feeds"].add(row["feed"])
            item["snapshots"].add(row["snapshot"])
    rows = sorted(by_domain.values(), key=lambda r: (score(seed, "kaspersky", r["domain_ascii"]), r["domain_ascii"]))
    holdout = rows[:holdout_cap]
    train = rows[holdout_cap:holdout_cap + train_cap]
    def convert(items, split_name):
        result = []
        for item in items:
            result.append({
                "domain_ascii": item["domain_ascii"], "label": 1,
                "label_basis": "kaspersky_url_intel_candidate", "split": split_name,
                "observed_date": ";".join(sorted(item["snapshots"])), "source_year": 2026,
                "tag_raw": "", "source_raw": ";".join(sorted(item["feeds"])),
                "dga_family": "", "evaluation_status": "weak_label_candidate",
            })
        return result
    return convert(train, "train_kaspersky"), convert(holdout, "holdout_kaspersky"), {
        "unique_registrable_domains": len(by_domain), "export_rows": sum(1 for _ in Path(path).open("r", encoding="utf-8")) - 1,
        "invalid_rows": dict(bad), "selected_train": len(train), "selected_holdout": len(holdout),
    }


def ranked_rows(path, source, majestic, get_name):
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        if majestic:
            reader = csv.DictReader(handle)
            for row in reader:
                domain = canonical(row.get("Domain"), get_name)
                rank = (row.get("GlobalRank") or "").strip()
                if domain and rank.isdigit():
                    yield domain, source, int(rank)
        else:
            reader = csv.reader(handle)
            for row in reader:
                if len(row) < 2 or not row[0].strip().isdigit():
                    continue
                domain = canonical(row[1], get_name)
                if domain:
                    yield domain, source, int(row[0].strip())


def sample_ranked_white(sources, exclude, count, seed, get_name):
    heap = []
    chosen = {}
    stats = Counter()
    for source, path, majestic in sources:
        for domain, source_name, rank in ranked_rows(path, source, majestic, get_name):
            stats[source_name + "_rows"] += 1
            if domain in exclude:
                stats["overlap_excluded"] += 1
                continue
            priority = score(seed, "ranked-white", domain)
            key = (-priority, domain)
            if domain in chosen:
                if rank < chosen[domain]["rank"]:
                    chosen[domain]["rank"] = rank
                    chosen[domain]["source"] = source_name
                continue
            if len(heap) < count:
                heapq.heappush(heap, (key[0], domain, priority, source_name, rank))
                chosen[domain] = {"priority": priority, "source": source_name, "rank": rank}
            elif (priority, domain) < (-heap[0][0], heap[0][1]):
                removed = heapq.heapreplace(heap, (-priority, domain, priority, source_name, rank))
                chosen.pop(removed[1], None)
                chosen[domain] = {"priority": priority, "source": source_name, "rank": rank}
    rows = [
        {"domain_ascii": domain, "label": 0, "label_basis": "ranked_white_candidate", "split": "",
         "observed_date": "", "source_year": "", "tag_raw": "",
         "source_raw": "{} rank {}".format(item["source"], item["rank"]),
         "dga_family": "", "evaluation_status": "weak_label_candidate"}
        for domain, item in chosen.items()
    ]
    rows.sort(key=lambda r: (score(seed, "ranked-split", r["domain_ascii"]), r["domain_ascii"]))
    stats["unique_sampled"] = len(rows)
    return rows, dict(stats)


def add_features(rows, repo_root):
    os.chdir(str(repo_root))
    sys.path.insert(0, str(repo_root))
    import feature_extraction
    valid, failures = [], []
    for index, row in enumerate(rows, 1):
        try:
            vals = [float(x) for x in feature_extraction.get_feature(row["domain_ascii"])]
            if len(vals) != 27 or not all(math.isfinite(x) for x in vals):
                raise ValueError("feature vector invalid")
            valid.append({"domain_name": row["domain_ascii"], "label": int(row["label"]), **dict(zip(FEATURE_NAMES, vals))})
        except Exception as exc:
            failures.append({"domain_ascii": row["domain_ascii"], "split": row["split"], "label": row["label"], "source_raw": row["source_raw"], "error": "{}: {}".format(type(exc).__name__, str(exc)[:250])})
        if index % 250 == 0:
            print("Feature extraction {}/{}".format(index, len(rows)), flush=True)
    return valid, failures


def main():
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--maltrail-2025", default=r"H:\dga\processed\2025-domain-candidates\domain_candidates_2025.csv.gz")
    parser.add_argument("--maltrail-2026", default=r"H:\dga\processed\2026-domain-candidates\domain_candidates_2026.csv.gz")
    parser.add_argument("--kaspersky-hosts", required=True)
    parser.add_argument("--tranco", default=r"H:\dga\top-1m.csv")
    parser.add_argument("--cisco", default=r"H:\dga\white_sources\cisco_umbrella_top1m.csv")
    parser.add_argument("--majestic", default=r"H:\dga\white_sources\majestic_million.csv")
    parser.add_argument("--frozen-comparison-raw", default=r"H:\dga\processed\2026-existing-model-baseline-20261202\data\holdout_raw.csv")
    parser.add_argument("--maltrail-per-year", type=int, default=10000)
    parser.add_argument("--kaspersky-train", type=int, default=5000)
    parser.add_argument("--kaspersky-holdout", type=int, default=1250)
    parser.add_argument("--seed", type=int, default=27)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    output = Path(args.output).resolve()
    if output.exists():
        raise SystemExit("Refusing to overwrite existing output: {}".format(output))
    for src in (args.maltrail_2025, args.maltrail_2026, args.kaspersky_hosts, args.tranco, args.cisco, args.majestic, args.frozen_comparison_raw):
        if not Path(src).is_file():
            raise SystemExit("Missing input: {}".format(src))
    sys.path.insert(0, str(repo))
    import feature_extraction
    get_name = feature_extraction.get_name
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = output.parent / ("." + output.name + ".staging-" + uuid.uuid4().hex[:8])
    staging.mkdir()
    try:
        print("Sampling full-year Maltrail 2025/2026; no active staging inputs are used.", flush=True)
        start25, end25 = date(2025, 1, 1), date(2025, 12, 31)
        start26, end26 = date(2026, 1, 1), date(2026, 12, 2)
        raw25, stat25 = sample_year(args.maltrail_2025, 2025, start25, end25, args.maltrail_per_year * 3, 1000, args.seed)
        raw26, stat26 = sample_year(args.maltrail_2026, 2026, start26, end26, args.maltrail_per_year * 3, 1000, args.seed + 1)
        mal25, collapse25 = normalize_maltrail(raw25, get_name, "train_2025")
        mal26, collapse26 = normalize_maltrail(raw26, get_name, "holdout_2026")
        mal25.sort(key=lambda r: (score(args.seed, "mal25", r["domain_ascii"]), r["domain_ascii"]))
        mal26.sort(key=lambda r: (score(args.seed, "mal26", r["domain_ascii"]), r["domain_ascii"]))
        mal25 = mal25[:args.maltrail_per_year]
        train25_domains = {r["domain_ascii"] for r in mal25}
        cross_year = [r for r in mal26 if r["domain_ascii"] in train25_domains]
        mal26 = [r for r in mal26 if r["domain_ascii"] not in train25_domains][:args.maltrail_per_year]
        if min(len(mal25), len(mal26)) < args.maltrail_per_year:
            raise RuntimeError("Insufficient canonical Maltrail sample after dedup: 2025={}, 2026={}".format(len(mal25), len(mal26)))

        kasp_train, kasp_test, kasp_stats = load_kaspersky(args.kaspersky_hosts, get_name, args.seed, args.kaspersky_train, args.kaspersky_holdout)
        with Path(args.frozen_comparison_raw).open("r", encoding="utf-8-sig", newline="") as handle:
            comparison_domains = {canonical(row["domain_ascii"], get_name) for row in csv.DictReader(handle) if row.get("domain_ascii")}
        comparison_domains.discard(None)
        mal25 = [r for r in mal25 if r["domain_ascii"] not in comparison_domains]
        kasp_train = [r for r in kasp_train if r["domain_ascii"] not in comparison_domains]
        kasp_test = [r for r in kasp_test if r["domain_ascii"] not in {x["domain_ascii"] for x in mal25}]
        test_pos_domains = {r["domain_ascii"] for r in mal26 + kasp_test}
        train_pos = mal25 + [r for r in kasp_train if r["domain_ascii"] not in test_pos_domains]
        kasp_train_removed = len(kasp_train) - (len(train_pos) - len(mal25))
        test_pos = mal26 + kasp_test
        # Fold duplicate positive evidence within a split while preserving the first source record.
        def dedup(rows):
            result = {}
            for row in rows:
                result.setdefault(row["domain_ascii"], row)
            return list(result.values())
        train_pos = dedup(train_pos)
        test_pos = dedup(test_pos)
        positive_all = {r["domain_ascii"] for r in train_pos + test_pos}
        white_count = max(len(train_pos), len(test_pos))
        white_pool, white_stats = sample_ranked_white(
            [("Tranco", args.tranco, False), ("Cisco Umbrella", args.cisco, False), ("Majestic", args.majestic, True)],
            positive_all | comparison_domains, white_count * 3 + len(comparison_domains), args.seed, get_name,
        )
        if len(white_pool) < 2:
            raise RuntimeError("Insufficient unique ranked white candidates")
        white_train = white_pool[:len(train_pos)]
        white_test = white_pool[len(train_pos):len(train_pos) + len(test_pos)]
        for row in white_train: row["split"] = "train_white"
        for row in white_test: row["split"] = "holdout_white"
        train_rows = train_pos + white_train
        holdout_rows = test_pos + white_test
        train_domains = {r["domain_ascii"] for r in train_rows}
        test_domains = {r["domain_ascii"] for r in holdout_rows}
        overlap = train_domains & test_domains
        if overlap:
            raise RuntimeError("Train/test registrable-domain leakage detected: {} domains".format(len(overlap)))
        if len({r["domain_ascii"] for r in train_rows}) != len(train_rows) or len({r["domain_ascii"] for r in holdout_rows}) != len(holdout_rows):
            raise RuntimeError("Duplicate canonical domains remain within a split")

        raw_fields = ["domain_ascii", "label", "label_basis", "split", "observed_date", "source_year", "tag_raw", "source_raw", "dga_family", "evaluation_status"]
        write_csv(staging / "train_raw.csv", train_rows, raw_fields)
        write_csv(staging / "holdout_raw.csv", holdout_rows, raw_fields)
        write_csv(staging / "train_lstm.csv", [{"domain_name": r["domain_ascii"], "label": r["label"]} for r in train_rows], ["domain_name", "label"])
        write_csv(staging / "holdout_lstm.csv", [{"domain_name": r["domain_ascii"], "label": r["label"]} for r in holdout_rows], ["domain_name", "label"])
        group_rows = [{"domain_name": r["domain_ascii"], "group": "kaspersky_latest" if r["label_basis"] == "kaspersky_url_intel_candidate" else ("maltrail_2026" if r["label_basis"].startswith("maltrail") else "ranked_white")} for r in holdout_rows]
        write_csv(staging / "holdout_groups.csv", group_rows, ["domain_name", "group"])
        feature_rows, failures = add_features(train_rows + holdout_rows, repo)
        train_set, test_set = train_domains, test_domains
        train_features = [r for r in feature_rows if r["domain_name"] in train_set]
        holdout_features = [r for r in feature_rows if r["domain_name"] in test_set]
        feature_fields = ["domain_name", "label"] + FEATURE_NAMES
        write_csv(staging / "train_features_27d.csv", train_features, feature_fields)
        write_csv(staging / "holdout_features_27d.csv", holdout_features, feature_fields)
        write_csv(staging / "feature_failures.csv", failures, ["domain_ascii", "split", "label", "source_raw", "error"])
        good_train = {r["domain_name"] for r in train_features}
        good_test = {r["domain_name"] for r in holdout_features}
        train_label_by_domain = {x["domain_ascii"]: x["label"] for x in train_rows}
        test_label_by_domain = {x["domain_ascii"]: x["label"] for x in holdout_rows}
        test_group_by_domain = {x["domain_name"]: x["group"] for x in group_rows}
        write_csv(staging / "train_lstm.csv", [{"domain_name": r, "label": train_label_by_domain[r]} for r in sorted(good_train)], ["domain_name", "label"])
        write_csv(staging / "holdout_lstm.csv", [{"domain_name": r, "label": test_label_by_domain[r]} for r in sorted(good_test)], ["domain_name", "label"])
        write_csv(staging / "holdout_groups.csv", [{"domain_name": r, "group": test_group_by_domain[r]} for r in sorted(good_test)], ["domain_name", "group"])
        manifest = {
            "evaluation_status": "weak_label_candidate_batch",
            "label_semantics": {"1": "Maltrail malicious_intel_tag or Kaspersky URL feed candidate; not DGA verified", "0": "Tranco/Cisco Umbrella/Majestic ranked-domain candidate; not guaranteed benign"},
            "split": "Maltrail 2025 train vs Maltrail 2026 holdout; latest Kaspersky unique domains split into a disjoint train and holdout sample; ranked white domains independently sampled and disjoint",
            "seed": args.seed,
            "requested": {"maltrail_per_year": args.maltrail_per_year, "kaspersky_train": args.kaspersky_train, "kaspersky_holdout": args.kaspersky_holdout},
            "train_rows": len(train_rows), "holdout_rows": len(holdout_rows),
            "train_labels": dict(Counter(str(r["label"]) for r in train_rows)),
            "holdout_labels": dict(Counter(str(r["label"]) for r in holdout_rows)),
            "feature_rows": {"train": len(train_features), "holdout": len(holdout_features), "failures": len(failures), "dimensions": 27},
            "registrable_domain_overlap_train_test": 0,
            "cross_year_maltrail_overlap_excluded_from_test": len(cross_year),
            "maltrail_canonicalization_collapses": {"2025": collapse25, "2026": collapse26},
            "kaspersky_train_rows_removed_due_to_test_overlap": kasp_train_removed,
            "source_counts": {"maltrail_2025_scan": stat25, "maltrail_2026_scan": stat26, "kaspersky_latest": kasp_stats, "ranked_white_scan": white_stats},
            "frozen_comparison_domains_excluded_from_training": len(comparison_domains),
            "inputs": {"maltrail_2025": args.maltrail_2025, "maltrail_2026": args.maltrail_2026, "kaspersky_hosts": args.kaspersky_hosts, "tranco": args.tranco, "cisco": args.cisco, "majestic": args.majestic, "frozen_comparison_raw": args.frozen_comparison_raw},
            "warning": "Metrics describe threat-intel candidates vs ranked-domain candidates, not verified DGA/benign ground truth. Do not call these production URL accuracy or CPDGA accuracy.",
        }
        (staging / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
        staging.rename(output)
        print(json.dumps({"output": str(output), "train_rows": len(train_features), "holdout_rows": len(holdout_features), "feature_failures": len(failures), "train_test_overlap": 0}, ensure_ascii=False), flush=True)
    except Exception:
        print("Preparation failed; sources untouched. Staging retained: {}".format(staging), file=sys.stderr)
        raise


if __name__ == "__main__":
    main()
