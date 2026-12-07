#!/usr/bin/env python3
"""Extract conservative domain indicators from dated Maltrail CSV snapshots.

Raw snapshots are never modified. Output rows retain date, raw indicator, tag and source.
Tags are not converted into DGA ground-truth labels.
"""
import argparse
import csv
import gzip
import ipaddress
import json
import os
import re
import sys
import uuid
from collections import Counter
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import urlsplit

DATE_FILE = re.compile(r"(?P<date>\d{4}-\d{2}-\d{2})\.csv$", re.I)
SCHEME = re.compile(r"^(hxxps?|https?)://", re.I)
DEFANG = re.compile(r"\[(?:\.|dot)\]|\(dot\)|\{dot\}", re.I)
RESERVED_HOSTS = {"localhost", "localhost.localdomain"}
OUTPUT_FIELDS = ["observed_date", "domain_ascii", "indicator_raw", "indicator_kind", "tag_raw", "source_raw", "tag_class"]


def parse_domain_indicator(raw):
    """Return (ascii_hostname, kind, reason); extraction is conservative and never resolves DNS."""
    value = (raw or "").strip()
    if not value:
        return None, None, "empty"
    if any(ord(ch) < 32 for ch in value) or "\\" in value or "@" in value:
        return None, None, "control_or_credential"

    lowered = value.lower()
    try:
        ipaddress.ip_network(value, strict=False)
        return None, None, "ip_or_network"
    except ValueError:
        pass

    kind = "fqdn"
    candidate = value
    if SCHEME.match(candidate):
        candidate = SCHEME.sub(lambda m: "https://" if m.group(1).lower().endswith("s") else "http://", candidate, count=1)
        kind = "url"
    elif candidate.startswith("//"):
        kind = "url"
    elif any(ch in candidate for ch in "/?#"):
        kind = "bare_url"

    if "hxxp" in lowered and not SCHEME.match(value):
        return None, None, "unsupported_defanged_url"
    if DEFANG.search(candidate):
        candidate = DEFANG.sub(".", candidate)
        if kind == "fqdn":
            kind = "defanged_fqdn"
        elif kind in ("url", "bare_url"):
            kind = "defanged_url"

    wildcard = candidate.startswith("*.")
    if wildcard:
        candidate = candidate[2:]
        kind = "wildcard_" + kind

    if kind in ("url", "defanged_url") and candidate.startswith("//"):
        authority_input = candidate
    elif kind in ("url", "defanged_url"):
        authority_input = candidate.split("://", 1)[1]
        authority_input = "//" + authority_input
    elif kind in ("bare_url",):
        authority_input = "//" + candidate
    else:
        authority_input = "//" + candidate

    try:
        host = urlsplit(authority_input).hostname
    except ValueError:
        return None, None, "invalid_authority"
    if not host:
        return None, None, "missing_hostname"
    host = host.rstrip(".").lower()
    if host in RESERVED_HOSTS:
        return None, None, "non_public_hostname"
    try:
        ipaddress.ip_address(host)
        return None, None, "ip_address"
    except ValueError:
        pass

    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None, None, "idna_error"
    if len(ascii_host) > 253:
        return None, None, "hostname_too_long"
    labels = ascii_host.split(".")
    if len(labels) < 2:
        return None, None, "single_label"
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") or not re.fullmatch(r"[a-z0-9-]+", label) for label in labels):
        return None, None, "invalid_label"
    tld = labels[-1]
    if len(tld) < 2 or not re.search(r"[a-z]", tld):
        return None, None, "invalid_tld"
    return ascii_host, kind, None


def classify_tag(tag):
    value = (tag or "").strip().lower()
    if "suspicious" in value:
        return "suspicious_intel"
    if "malware" in value or "malicious" in value:
        return "malicious_intel_tag"
    if "attacker" in value:
        return "attacker_tag"
    return "unclassified_tag"


def dated_files(input_dir, year):
    selected = []
    for path in Path(input_dir).iterdir():
        if not path.is_file() or path.suffix.lower() != ".csv":
            continue
        match = DATE_FILE.fullmatch(path.name)
        if not match:
            continue
        try:
            parsed = date.fromisoformat(match.group("date"))
        except ValueError:
            continue
        if parsed.year == year:
            selected.append((parsed, path))
    return sorted(selected)


def main():
    parser = argparse.ArgumentParser(description="Extract 2025 domain candidates from raw daily threat-intelligence CSVs; never alters input files.")
    parser.add_argument("--input", default=r"H:\\dga\\2025", help="Folder containing dated raw CSV snapshots")
    parser.add_argument("--output", default=r"H:\\dga\\processed\\2025-domain-candidates", help="New output directory; existing output is refused")
    parser.add_argument("--year", type=int, default=2025)
    parser.add_argument("--limit-files", type=int, default=0, help="Process only the first N dated files for a smoke test")
    args = parser.parse_args()

    input_dir = Path(args.input)
    output_dir = Path(args.output)
    if not input_dir.is_dir():
        raise SystemExit("Input directory does not exist: {}".format(input_dir))
    if output_dir.exists():
        raise SystemExit("Refusing to overwrite output directory: {}".format(output_dir))
    all_files = dated_files(input_dir, args.year)
    files = list(all_files)
    if args.limit_files > 0:
        files = files[:args.limit_files]
    if not files:
        raise SystemExit("No files named YYYY-MM-DD.csv for year {} in {}".format(args.year, input_dir))

    total_days = (date(args.year + 1, 1, 1) - date(args.year, 1, 1)).days
    present = {day.isoformat() for day, _ in all_files}
    missing_days = []
    for offset in range(total_days):
        day = date(args.year, 1, 1) + timedelta(days=offset)
        if day.isoformat() not in present:
            missing_days.append(day.isoformat())

    output_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = output_dir.parent / ("." + output_dir.name + ".staging-" + uuid.uuid4().hex[:8])
    staging.mkdir()
    candidate_path = staging / "domain_candidates_{}.csv.gz".format(args.year)
    audit_path = staging / "daily_audit.csv"
    tag_path = staging / "candidate_tag_counts.csv"
    global_tag_counts = Counter()
    reason_counts = Counter()
    totals = Counter()
    input_manifest = []

    try:
        with gzip.open(str(candidate_path), "wt", encoding="utf-8", newline="", compresslevel=1) as gz:
            writer = csv.DictWriter(gz, fieldnames=OUTPUT_FIELDS)
            writer.writeheader()
            for file_index, (observed, path) in enumerate(files, 1):
                before = path.stat()
                file_id = (before.st_size, before.st_mtime_ns)
                seen = set()
                file_counts = Counter()
                file_tags = Counter()
                line_num = 0
                try:
                    source_file = path.open("r", encoding="utf-8-sig", errors="replace", newline="")
                    with source_file:
                        reader = csv.reader(source_file, strict=True)
                        for row in reader:
                            line_num += 1
                            file_counts["rows"] += 1
                            if len(row) != 3:
                                file_counts["malformed_columns"] += 1
                                continue
                            raw_indicator, tag, source = row
                            hostname, kind, reason = parse_domain_indicator(raw_indicator)
                            if reason:
                                reason_counts[reason] += 1
                                file_counts["excluded_" + reason] += 1
                                continue
                            key = (hostname, tag.strip(), source.strip(), kind)
                            if key in seen:
                                file_counts["duplicate_same_day"] += 1
                                continue
                            seen.add(key)
                            tag_class = classify_tag(tag)
                            writer.writerow({
                                "observed_date": observed.isoformat(),
                                "domain_ascii": hostname,
                                "indicator_raw": raw_indicator.strip(),
                                "indicator_kind": kind,
                                "tag_raw": tag.strip(),
                                "source_raw": source.strip(),
                                "tag_class": tag_class,
                            })
                            file_counts["domain_candidates"] += 1
                            file_tags[tag_class] += 1
                            global_tag_counts[tag_class] += 1
                except csv.Error:
                    file_counts["csv_parse_error"] += 1
                    file_counts["parse_error_line"] = line_num
                after = path.stat()
                if (after.st_size, after.st_mtime_ns) != file_id:
                    raise RuntimeError("Input changed while processing; refusing to finalize: {}".format(path))
                file_counts["input_bytes"] = before.st_size
                totals.update(file_counts)
                input_manifest.append({"file": path.name, "bytes": before.st_size, "mtime_ns": before.st_mtime_ns})
                if file_index == 1 or file_index % 10 == 0 or file_index == len(files):
                    print("Processed {}/{} {} rows={} domain_candidates={}".format(file_index, len(files), path.name, file_counts["rows"], file_counts["domain_candidates"]), flush=True)
                file_counts["observed_date"] = observed.isoformat()
                file_counts["file"] = path.name
                file_counts["within_file_tag_classes"] = json.dumps(dict(file_tags), ensure_ascii=False, sort_keys=True)
                if file_index == 1:
                    audit_handle = audit_path.open("w", encoding="utf-8", newline="")
                    audit_writer = csv.DictWriter(audit_handle, fieldnames=["observed_date", "file", "input_bytes", "rows", "domain_candidates", "duplicate_same_day", "malformed_columns", "csv_parse_error", "parse_error_line", "within_file_tag_classes"])
                    audit_writer.writeheader()
                audit_writer.writerow({key: file_counts.get(key, 0) if key not in ("observed_date", "file", "within_file_tag_classes") else file_counts[key] for key in audit_writer.fieldnames})
            if files:
                audit_handle.close()

        with tag_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["tag_class", "candidate_rows"])
            for key, value in sorted(global_tag_counts.items()):
                writer.writerow([key, value])

        summary = {
            "year": args.year,
            "input_directory": str(input_dir),
            "output_directory": str(output_dir),
            "files_processed": len(files),
            "scan_limited": len(files) != len(all_files),
            "dated_files_found_for_year": len(all_files),
            "date_start": files[0][0].isoformat(),
            "date_end": files[-1][0].isoformat(),
            "missing_days": missing_days,
            "input_bytes": sum(item["bytes"] for item in input_manifest),
            "totals": dict(totals),
            "excluded_reasons": dict(reason_counts),
            "tag_class_counts": dict(global_tag_counts),
            "label_warning": "tag_class is a raw intelligence tag grouping, not verified DGA ground truth; no benign examples are created",
            "input_files": input_manifest,
        }
        with (staging / "summary.json").open("w", encoding="utf-8") as handle:
            json.dump(summary, handle, ensure_ascii=False, indent=2)
        readme = """# 2025 域名情报候选池\n\n此结果由原始 Maltrail 日快照筛选而来，保留 observed_date、原始指标、tag 和 source。仅保留可规范化为公共格式域名的指标；IP、CIDR、哈希、路径及无法确认的主机名排除并计入 summary.json。相同日期内完全相同的域名/tag/source/kind 去重；跨日期重复保留以支持时间审计。\n\n`tag_class`只是情报标签分组，不能当作DGA真值或训练标签。此候选池没有良性样本，也没有家族字段，不足以独立训练或评估DGA分类器。原始文件未修改。\n\n文件：`domain_candidates_{}.csv.gz`、`daily_audit.csv`、`candidate_tag_counts.csv`、`summary.json`。\n""".format(args.year)
        (staging / "README.md").write_text(readme, encoding="utf-8")
        staging.rename(output_dir)
    except Exception:
        print("Processing failed; original inputs remain untouched. Partial staging data kept at {}".format(staging), file=sys.stderr)
        raise

    print("Completed. Output: {}".format(output_dir))
    print(json.dumps({"files_processed": len(files), "missing_days": missing_days, "totals": dict(totals), "tag_class_counts": dict(global_tag_counts)}, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
