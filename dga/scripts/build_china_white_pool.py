#!/usr/bin/env python3
"""Build a source-aware China ccTLD white-domain subset from ranking lists.

This does not crawl websites or query DNS. It preserves each source rank and
uses the project-defined white label. It captures China ccTLD/IDN suffixes;
Chinese-owned sites on .com/.net are outside this suffix-based subset.
"""
import csv
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path


SUFFIXES = (
    ".com.cn", ".net.cn", ".org.cn", ".gov.cn", ".edu.cn", ".ac.cn", ".mil.cn",
    ".cn", ".xn--fiqs8s", ".xn--55qx5d", ".xn--io0a7i",
)


def china_suffix(domain):
    domain = (domain or "").strip().lower().rstrip(".")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return any(domain.endswith(suffix) for suffix in SUFFIXES)


def rows_for(path, source, format_name):
    with Path(path).open("r", encoding="utf-8-sig", newline="") as handle:
        if format_name == "majestic":
            reader = csv.DictReader(handle)
            for row in reader:
                domain = (row.get("Domain") or "").strip().lower().rstrip(".")
                rank = (row.get("GlobalRank") or "").strip()
                if domain and rank and china_suffix(domain):
                    yield domain, rank
        else:
            reader = csv.reader(handle)
            for row in reader:
                if len(row) < 2:
                    continue
                rank, domain = row[0].strip(), row[1].strip().lower().rstrip(".")
                if rank.isdigit() and domain and china_suffix(domain):
                    yield domain, rank


def main():
    root = Path(r"H:\dga\white_sources")
    output = root / "china_ranked_white_candidates.csv"
    summary_path = root / "china_ranked_white_summary.json"
    if output.exists() or summary_path.exists():
        raise SystemExit("Refusing to overwrite existing output in {}".format(root))
    sources = (
        ("Tranco", Path(r"H:\dga\top-1m.csv"), "ranked"),
        ("Cisco Umbrella", root / "cisco_umbrella_top1m.csv", "ranked"),
        ("Majestic Million", root / "majestic_million.csv", "majestic"),
    )
    for name, path, _ in sources:
        if not path.is_file():
            raise SystemExit("Missing source {}: {}".format(name, path))

    combined = {}
    counts = Counter()
    for source, path, fmt in sources:
        for domain, rank in rows_for(path, source, fmt):
            counts[source] += 1
            entry = combined.setdefault(domain, {"domain": domain, "label": 0, "country_basis": "china_ccTLD_or_IDN_suffix", "source_ranks": {}})
            entry["source_ranks"][source] = int(rank)

    fields = ["domain", "label", "country_basis", "sources", "source_ranks"]
    with output.open("x", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for domain in sorted(combined):
            entry = combined[domain]
            writer.writerow({
                "domain": domain,
                "label": 0,
                "country_basis": entry["country_basis"],
                "sources": ";".join(sorted(entry["source_ranks"])),
                "source_ranks": json.dumps(entry["source_ranks"], ensure_ascii=False, sort_keys=True),
            })

    summary = {
        "created_at_local": datetime.now().astimezone().isoformat(),
        "output": str(output),
        "label_definition": "label=0 follows the project convention that major ranked-domain lists are benign/white samples",
        "region_definition": "suffix-based China subset; Chinese-owned domains under .com/.net that use non-China suffixes are not captured",
        "suffixes_ascii": list(SUFFIXES),
        "source_rows_by_source": dict(counts),
        "unique_domains": len(combined),
        "sources": [{"name": name, "path": str(path)} for name, path, _ in sources],
        "warning": "This is a ranked-domain China subset, not an exhaustive list of Chinese domains. Review overlap with threat feeds before final training splits.",
    }
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
