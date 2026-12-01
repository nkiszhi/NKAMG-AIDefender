"""Statistics and leakage/shortcut analysis for the retraining sample manifests.

The manifests are CSV exports (one per collection month) that describe samples
which live in the sample store; this tool never touches the sample files
themselves, it only aggregates the manifest metadata.

It answers the four questions that gate a 2026 retrain:
  1. How much data do we actually have, and what is its composition?
  2. Where are the near-duplicate / temporal leakage paths (ssdeep, date, sha256)?
  3. How separable are the classes from metadata alone (shortcut floor)?
  4. What stratified sampling design does that imply?

Usage:
    python -B -X utf8 train/analyze_retrain_manifests.py --manifest-dir ../../retrain \
        --out-dir docs/test-records
"""
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys

csv.field_size_limit(10 * 1024 * 1024)

CATS = ["exe32", "exe64", "dll32", "dll64", "pe"]
SIZE_BUCKETS = [(0, 64), (64, 256), (256, 1024), (1024, 4096), (4096, 16384),
                (16384, 65536), (65536, None)]  # KiB, None = unbounded
FAMILY_TOKENS = {
    "amadey", "cobalt-strike", "cobalt_strike", "darkgate", "njrat", "emotet",
    "qakbot", "quasar", "redline", "raccoon", "vidar", "lumma", "agenttesla",
    "asyncrat", "remcos", "snake", "blackcat", "bianlian", "lockbit", "royal",
    "wannacry", "notpetya", "mimikatz", "plugx", "shadow", "gandcrab", "trickbot",
    "formbook", "azorult", "ursnif", "gozi", "dridex", "zeus", "conficker",
    "havoc", "netwalker", "meterpreter", "revil", "conti", "lockbit3", "apt",
}


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    k = (len(ordered) - 1) * q
    low = int(k)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (k - low)


def read_rows(path):
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            yield {(k.lstrip("\ufeff") if k else k): v for k, v in row.items()}


def size_bucket(size_kb):
    for low, high in SIZE_BUCKETS:
        if size_kb >= low and (high is None or size_kb < high):
            return f"{low}-{high if high is not None else 'inf'}KB"
    return "unknown"


def family_from_name(name):
    """The `family` column is 99.7% empty, but the `name` column embeds tokens."""
    if not name:
        return None
    parts = [p for p in re.split(r"[_\-\s]+", name.strip().lower()) if p]
    hits = [p for p in parts if p in FAMILY_TOKENS]
    return hits[0] if hits else None


def summarize_malicious(manifest_dir):
    months = {}
    total_rows = 0
    sha_counter = Counter()
    ssdeep_months = defaultdict(set)
    ssdeep_rows = Counter()
    name_family = Counter()
    date_family = defaultdict(Counter)
    imphash_present = 0
    name_date_mismatch = 0
    md5_counter = Counter()

    for path in sorted(manifest_dir.glob("malicious_pe_*.csv")):
        rows = 0
        filetype = Counter()
        packer = Counter()
        platform = Counter()
        source = Counter()
        family_col = Counter()
        category_col = Counter()
        has_vt = Counter()
        size_over = Counter()
        days = Counter()
        lengths = []
        month_sha = Counter()

        for row in read_rows(path):
            rows += 1
            sha = (row.get("sha256") or "").strip().lower()
            if sha:
                sha_counter[sha] += 1
                month_sha[sha] += 1
            ft = (row.get("filetype") or "?").strip().lower()
            filetype[ft] += 1
            packer[(row.get("packer") or "").strip() or "<none>"] += 1
            platform[(row.get("platform") or "").strip().lower() or "<none>"] += 1
            source[(row.get("source") or "").strip() or "<none>"] += 1
            family_col[(row.get("family") or "").strip() or "<none>"] += 1
            category_col[(row.get("category") or "").strip() or "<none>"] += 1
            has_vt[(row.get("has_vt") or "").strip() or "<none>"] += 1
            date = (row.get("date") or "").strip()
            days[date] += 1
            try:
                size = int(row.get("length") or 0)
            except ValueError:
                size = 0
            lengths.append(size)
            for limit in (8, 16, 32, 64, 128, 256):
                if size > limit * 1024 * 1024:
                    size_over[f"+{limit}MB"] += 1
            fp = (row.get("ssdeep") or "").strip()
            if fp:
                ssdeep_months[fp].add(date[:7])
                ssdeep_rows[fp] += 1
            if (row.get("imphash") or "").strip():
                imphash_present += 1
            md5 = (row.get("md5") or "").strip().lower()
            if md5:
                md5_counter[md5] += 1
            # `date` 是否与 `name` 内嵌日期一致（决定 date 能否当真实时间轴）
            name = (row.get("name") or "").strip()
            if name[:4].isdigit() and len(name) >= 10 and name[4] == "-":
                if name[:10] != date:
                    name_date_mismatch += 1
            fam = family_from_name(row.get("name"))
            if fam:
                name_family[fam] += 1
                date_family[date[:7]][fam] += 1

        cross_month = {k: v for k, v in ssdeep_months.items() if len(v) > 1}
        months[path.stem] = {
            "rows": rows,
            "unique_sha256": len(month_sha),
            "duplicate_sha256_rows": sum(v - 1 for v in month_sha.values() if v > 1),
            "filetype": dict(filetype.most_common()),
            "filetype_pct": {k: round(100.0 * v / max(1, rows), 2) for k, v in filetype.most_common()},
            "packer_top": dict(packer.most_common(6)),
            "platform": dict(platform.most_common(4)),
            "source": dict(source.most_common(6)),
            "family_column_filled_pct": round(
                100.0 * (rows - family_col["<none>"]) / max(1, rows), 3),
            "category_column_filled_pct": round(
                100.0 * (rows - category_col["<none>"]) / max(1, rows), 3),
            "has_vt": dict(has_vt.most_common()),
            "name_family_rows": sum(name_family.values()),
            "length": {"min": min(lengths) if lengths else None,
                       "median": percentile(lengths, .5),
                       "p90": percentile(lengths, .9),
                       "p99": percentile(lengths, .99),
                       "max": max(lengths) if lengths else None,
                       "total_bytes": sum(lengths),
                       "total_gb": round(sum(lengths) / 1024 ** 3, 2)},
            "size_over": dict(size_over),
            "date_min": min(days) if days else None,
            "date_max": max(days) if days else None,
            "distinct_dates": len(days),
            "daily_median": percentile(list(days.values()), .5),
            "top_days": [{"date": d, "rows": c} for d, c in days.most_common(5)],
            "ssdeep_groups": len({f for f, m in ssdeep_months.items()
                                  if m and path.stem.replace("malicious_pe_", "") in m}),
        }
        total_rows += rows

    cross_month_groups = {k: v for k, v in ssdeep_months.items() if len(v) > 1}
    dup_groups = {k: v for k, v in ssdeep_rows.items() if v > 1}
    summary = {
        "months": months,
        "total_rows": total_rows,
        "total_bytes": sum(v["length"]["total_bytes"] for v in months.values()),
        "unique_sha256": len(sha_counter),
        "duplicate_sha256_rows": sum(v - 1 for v in sha_counter.values() if v > 1),
        "ssdeep_present_rows": sum(ssdeep_rows.values()),
        "ssdeep_groups": len(ssdeep_months),
        "ssdeep_duplicate_groups": len(dup_groups),
        "ssdeep_extra_rows_in_duplicate_groups": sum(v - 1 for v in dup_groups.values()),
        "ssdeep_groups_spanning_months": len(cross_month_groups),
        "rows_in_cross_month_groups": sum(ssdeep_rows[k] for k in cross_month_groups),
        "name_family_top": dict(name_family.most_common(30)),
        "name_family_rows": sum(name_family.values()),
        "per_month_name_family": {k: dict(v.most_common(5)) for k, v in date_family.items()},
        "imphash_present": imphash_present,
        "imphash_present_pct": round(100.0 * imphash_present / max(1, total_rows), 4),
        "md5_unique": len(md5_counter),
        "md5_duplicate_rows": sum(v - 1 for v in md5_counter.values() if v > 1),
        "name_date_mismatch": name_date_mismatch,
    }
    summary["date_column_trustworthy"] = (name_date_mismatch == 0)
    summary["cross_month_row_pct"] = round(
        100.0 * summary["rows_in_cross_month_groups"] / max(1, total_rows), 3)
    summary["duplicate_row_pct"] = round(
        100.0 * summary["ssdeep_extra_rows_in_duplicate_groups"] / max(1, total_rows), 3)
    summary["name_family_coverage_pct"] = round(
        100.0 * summary["name_family_rows"] / max(1, total_rows), 2)
    return summary


def summarize_benign(manifest_dir):
    path = manifest_dir / "benign.csv"
    rows = 0
    sha_counter = Counter()
    filetype = Counter()
    platform = Counter()
    software_type = Counter()
    days = Counter()
    lengths = []
    fingerprints = Counter()
    sample_kind = Counter()
    packer = Counter()
    too_big = 0
    for row in read_rows(path):
        rows += 1
        sha = (row.get("sha256") or "").strip().lower()
        if sha:
            sha_counter[sha] += 1
        filetype[(row.get("filetype") or "?").strip().lower()] += 1
        platform[(row.get("platform") or "").strip().lower() or "<none>"] += 1
        software_type[(row.get("software_type") or "").strip() or "<none>"] += 1
        sample_kind[(row.get("sample_kind") or "").strip() or "<none>"] += 1
        pk = (row.get("packer") or "").strip()
        packer[pk or "<none>"] += 1
        days[(row.get("created_at") or "").strip()[:10]] += 1
        try:
            size = int(row.get("length") or 0)
        except ValueError:
            size = 0
        lengths.append(size)
        if size > 128 * 1024 * 1024:
            too_big += 1
        fp = (row.get("ssdeep") or "").strip()
        if fp:
            fingerprints[fp] += 1
    dup = [k for k, v in fingerprints.items() if v > 1]
    return {
        "rows": rows,
        "unique_sha256": len(sha_counter),
        "duplicate_sha256_rows": sum(v - 1 for v in sha_counter.values() if v > 1),
        "filetype": dict(filetype.most_common()),
        "filetype_pct": {k: round(100.0 * v / max(1, rows), 2) for k, v in filetype.most_common()},
        "platform": dict(platform.most_common(5)),
        "software_type_top": dict(software_type.most_common(8)),
        "sample_kind": dict(sample_kind.most_common()),
        "packer_top": dict(packer.most_common(8)),
        "packer_present": sum(v for k, v in packer.items() if k != "<none>"),
        "over_128mib": too_big,
        "created_at_dates": dict(days.most_common(8)),
        "distinct_created_at_dates": len(days),
        "ssdeep_groups": len(fingerprints),
        "ssdeep_duplicate_groups": len(dup),
        "length": {"min": min(lengths) if lengths else None,
                   "median": percentile(lengths, .5),
                   "p90": percentile(lengths, .9),
                   "p99": percentile(lengths, .99),
                   "max": max(lengths) if lengths else None,
                   "total_bytes": sum(lengths),
                   "total_gb": round(sum(lengths) / 1024 ** 3, 2)},
    }


def cross_class_conflicts(manifest_dir):
    """sha256 values that appear on both sides of the ledger."""
    mal = Counter()
    for path in sorted(manifest_dir.glob("malicious_pe_*.csv")):
        for row in read_rows(path):
            sha = (row.get("sha256") or "").strip().lower()
            if sha:
                mal[sha] += 1
    ben = set()
    for row in read_rows(manifest_dir / "benign.csv"):
        sha = (row.get("sha256") or "").strip().lower()
        if sha:
            ben.add(sha)
    both = sorted(set(mal) & ben)
    mal_ss = set()
    for path in sorted(manifest_dir.glob("malicious_pe_*.csv")):
        for row in read_rows(path):
            fp = (row.get("ssdeep") or "").strip()
            if fp:
                mal_ss.add(fp)
    ben_ss = set()
    for row in read_rows(manifest_dir / "benign.csv"):
        fp = (row.get("ssdeep") or "").strip()
        if fp:
            ben_ss.add(fp)
    shared = sorted(mal_ss & ben_ss)
    return {"malicious_unique_sha256": len(mal), "benign_unique_sha256": len(ben),
            "conflicting_sha256": len(both), "conflicting_examples": both[:20],
            "shared_ssdeep_groups": len(shared), "shared_ssdeep_examples": shared[:10]}


def joint_distribution(manifest_dir):
    """filetype x size bucket, per class - the stratification key for sampling."""
    mal = Counter()
    ben = Counter()
    for path in sorted(manifest_dir.glob("malicious_pe_*.csv")):
        for row in read_rows(path):
            ft = (row.get("filetype") or "?").strip().lower()
            try:
                size = int(row.get("length") or 0)
            except ValueError:
                size = 0
            mal[(ft, size_bucket(size // 1024))] += 1
    for row in read_rows(manifest_dir / "benign.csv"):
        ft = (row.get("filetype") or "?").strip().lower()
        try:
            size = int(row.get("length") or 0)
        except ValueError:
            size = 0
        ben[(ft, size_bucket(size // 1024))] += 1
    keys = sorted(set(mal) | set(ben))
    table = [{"filetype": k[0], "size": k[1], "malicious": mal.get(k, 0), "benign": ben.get(k, 0)}
             for k in keys]
    return {"cells": table,
            "malicious_total": sum(mal.values()),
            "benign_total": sum(ben.values())}


def shortcut_baselines(manifest_dir, seed=42):
    """How separable are the classes from metadata alone (no code features)?"""
    import numpy as np
    try:
        from sklearn.linear_model import LogisticRegression
        from sklearn.metrics import roc_auc_score
    except ImportError:
        return {"skipped": "scikit-learn not installed"}

    mal_ft, mal_len = [], []
    for path in sorted(manifest_dir.glob("malicious_pe_*.csv")):
        for row in read_rows(path):
            mal_ft.append((row.get("filetype") or "?").strip().lower())
            try:
                mal_len.append(int(row.get("length") or 0))
            except ValueError:
                mal_len.append(0)
    ben_ft, ben_len = [], []
    for row in read_rows(manifest_dir / "benign.csv"):
        ben_ft.append((row.get("filetype") or "?").strip().lower())
        try:
            ben_len.append(int(row.get("length") or 0))
        except ValueError:
            ben_len.append(0)

    rng = np.random.default_rng(seed)
    n = len(ben_len)
    mal_index = rng.choice(len(mal_len), size=2 * n, replace=False)
    ben_index = rng.permutation(len(ben_len))

    def design(types, sizes):
        matrix = np.zeros((len(types), len(CATS)))
        for i, value in enumerate(types):
            if value in CATS:
                matrix[i, CATS.index(value)] = 1.0
        return matrix, np.log1p(np.asarray(sizes, dtype=float)).reshape(-1, 1)

    def build(mal_sel, ben_sel):
        fm, sm = design([mal_ft[i] for i in mal_sel], [mal_len[i] for i in mal_sel])
        fb, sb = design([ben_ft[i] for i in ben_sel], [ben_len[i] for i in ben_sel])
        return (np.vstack([np.hstack([fm, sm]), np.hstack([fb, sb])]),
                np.r_[np.ones(len(mal_sel)), np.zeros(len(ben_sel))])

    X_train, y_train = build(mal_index[:n], ben_index[:n // 2])
    X_test, y_test = build(mal_index[n:], ben_index[n // 2:])
    ft_columns = list(range(len(CATS)))
    size_column = [len(CATS)]

    def auc(columns):
        model = LogisticRegression(max_iter=2000).fit(X_train[:, columns], y_train)
        return float(roc_auc_score(y_test, model.predict_proba(X_test[:, columns])[:, 1]))

    full = LogisticRegression(max_iter=2000).fit(X_train[:, ft_columns + size_column], y_train)
    return {
        "balanced_n": int(n),
        "filetype_only_auc": auc(ft_columns),
        "size_only_auc": auc(size_column),
        "filetype_plus_size_auc": auc(ft_columns + size_column),
        "filetype_plus_size_coefficients": {
            "intercept": float(full.intercept_[0]),
            **{c: float(v) for c, v in zip(CATS + ["log_size"], full.coef_[0])},
        },
        "note": ("metadata only; any retrained model must beat these floors to prove it "
                 "learned code semantics rather than filetype/size shortcuts"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-dir", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args()
    args.out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).isoformat()

    malicious = summarize_malicious(args.manifest_dir)
    benign = summarize_benign(args.manifest_dir)
    report = {"timestamp": stamp, "manifest_dir": str(args.manifest_dir.resolve()),
              "malicious": malicious, "benign": benign}

    out = args.out_dir / "retrain_manifest_stats.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("malicious rows:", malicious["total_rows"], "benign rows:", benign["rows"])
    print("cross-month ssdeep rows:", malicious["rows_in_cross_month_groups"],
          "(%.2f%%)" % malicious["cross_month_row_pct"])

    report["cross_class_conflicts"] = cross_class_conflicts(args.manifest_dir)
    report["joint_filetype_size"] = joint_distribution(args.manifest_dir)
    report["shortcut_baselines"] = shortcut_baselines(args.manifest_dir)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("conflicting sha256 (malware & benign):",
          report["cross_class_conflicts"]["conflicting_sha256"])
    print("shortcut baselines:", json.dumps(report["shortcut_baselines"], ensure_ascii=False))
    print("Evidence:", out.resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
