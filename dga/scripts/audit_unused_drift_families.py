#!/usr/bin/env python3
"""Audit unused DRIFT 2025 DGA row groups for families absent from prior work."""
import argparse
import json
from collections import Counter
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--prior-test-manifest", required=True)
    ap.add_argument("--parquet", required=True)
    ap.add_argument("--used-row-groups", default="28,181")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    seen = set()
    f = pd.read_csv(args.features, usecols=["label", "family"])
    seen.update(f.loc[f.label.eq(1), "family"].dropna().astype(str).str.strip().str.lower())
    t = pd.read_csv(args.prior_test_manifest, usecols=["label", "family"])
    seen.update(t.loc[t.label.eq(1), "family"].dropna().astype(str).str.strip().str.lower())
    seen.discard("")

    used = {int(x) for x in args.used_row_groups.split(",") if x.strip()}
    pf = pq.ParquetFile(args.parquet)
    counts = Counter()
    groups_by_family = {}
    rows_scanned = 0
    rg_rows = {}
    for rg in range(pf.metadata.num_row_groups):
        if rg in used:
            continue
        table = pf.read_row_group(rg, columns=["family"])
        values = [str(x).strip().lower() for x in table.column("family").to_pylist()]
        rg_rows[str(rg)] = len(values)
        rows_scanned += len(values)
        local = Counter(x for x in values if x)
        counts.update(local)
        for family in local:
            groups_by_family.setdefault(family, []).append(rg)

    new = {fam: n for fam, n in counts.items() if fam not in seen}
    result = {
        "source": str(Path(args.parquet).resolve()),
        "source_size_bytes": Path(args.parquet).stat().st_size,
        "parquet_row_groups": pf.metadata.num_row_groups,
        "excluded_previously_sampled_row_groups": sorted(used),
        "scanned_unused_row_groups": pf.metadata.num_row_groups - len(used),
        "rows_scanned_family_column": rows_scanned,
        "previously_seen_family_count": len(seen),
        "families_in_unused_groups": len(counts),
        "unseen_family_count": len(new),
        "unseen_family_rows": int(sum(new.values())),
        "unseen_families": [
            {"family": fam, "rows": int(n), "row_groups": groups_by_family[fam]}
            for fam, n in sorted(new.items(), key=lambda kv: (-kv[1], kv[0]))
        ],
        "row_group_rows": rg_rows,
        "limitations": [
            "Family-only audit; no domain features or predictions were generated.",
            "Unseen here means absent from the previous DRIFT feature sample and expanded test manifest, not proof of future-time representativeness.",
            "A subsequent test build must still deduplicate normalized registrable domains against every prior split and between labels.",
        ],
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in ["rows_scanned_family_column", "previously_seen_family_count", "families_in_unused_groups", "unseen_family_count", "unseen_family_rows"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
