"""Build a leakage-controlled, shortcut-neutral retrain split plan from manifests.

The manifests in ``retrain/`` are CSV ledgers describing the sample store.  This
tool never touches the sample binaries; it only decides **which sha256 goes into
which split**, and writes that decision out as a portable manifest.

Design (see train/RETRAIN_2026_PLAN.md for the full rationale):

* **Real time axis.**  Malicious rows carry a collection ``date``; splits are
  calendar months (train / val / test), *not* the synthetic round-robin months
  the old builder produced.
* **Group leakage control.**  A near-duplicate group (``ssdeep``) may not span
  two splits.  Groups observed in more than one month are collapsed into the
  earliest month, so a variant of a training sample cannot reappear in the test
  split.
* **Shortcut neutrality.**  ``filetype`` and file size separate the two classes
  almost perfectly (metadata-only AUC 0.966 on the raw manifests), and size is
  literally a model input.  The sampler therefore matches the two classes
  cell-by-cell on ``filetype x size bucket`` and re-measures the metadata-only
  AUC of the *selected* subset to prove the shortcut is gone.
* **Class balance.**  Malicious:benign = 1:1 inside every split and inside
  every cell; the scarce side (malicious DLL) is the binding constraint.

Usage:
    python -B -X utf8 train/plan_retrain_split.py --manifest-dir ../../retrain \
        --out-dir ../../retrain_plan --tier t1
"""
import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import random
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
    "havoc", "netwalker", "meterpreter", "revil", "conti", "apt",
}
# Engine upload ceiling (CODEFENDER_MAX_UPLOAD_BYTES): anything above it can
# never be scored online, so it must not be in the training set either.
DEFAULT_MAX_BYTES = 128 * 1024 * 1024
SPLITS = ("train", "val", "test")
# split 的时间先后（用于"早 split 见过的组不得进入晚 split"）
SPLIT_ORDER = {"train": 0, "val": 1, "model_val": 1, "calibration": 2, "test": 3}


def size_bucket(size_kb):
    for low, high in SIZE_BUCKETS:
        if size_kb >= low and (high is None or size_kb < high):
            return "%d-%sKB" % (low, high if high is not None else "inf")
    return "unknown"


def family_from_name(name):
    if not name:
        return ""
    for part in name.strip().lower().replace("-", "_").split("_"):
        if part in FAMILY_TOKENS:
            return part
    return ""


def read_rows(path):
    with open(path, "r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        for row in csv.DictReader(handle):
            yield {(k.lstrip("\ufeff") if k else k): v for k, v in row.items()}


def load_available(listing_dir):
    """Load the per-month sample listings of the store we can actually read.

    The manifests list sha256 + length but no usable path, and the sample store
    on the training host may not hold every ledger row (an interrupted
    extraction leaves a contiguous sha256 range missing).  Restricting the
    selection to rows that are present keeps the dataset buildable.

    The missing rows form a clean sha256 cutoff, i.e. the available subset is a
    **uniform random subsample** of that month - sampling from it is therefore
    not a content-level bias.  The availability rate is reported per month so
    this stays visible instead of silent.
    """
    available = {}
    if not listing_dir:
        return available
    if not os.path.isdir(listing_dir):
        raise SystemExit("[X] 可用性清单目录不存在: %s" % listing_dir)
    for name in sorted(os.listdir(listing_dir)):
        if not name.endswith(".txt"):
            continue
        path = os.path.join(listing_dir, name)
        stem = name[:-4]
        if stem == "benign_samples":
            scope = "benign"
        elif stem.startswith("malware_"):
            scope = stem[len("malware_"):].replace("_", "-")
        else:
            scope = stem.replace("_", "-")
        names = set()
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                value = line.strip().lower()
                if value:
                    names.add(value)
        available[scope] = names
    return available


def sha_split(sha, ratios):
    """Deterministic split assignment from the sha256 itself.

    The benign side has no collection-time axis at all (two import days), so a
    reproducible pseudo-random split is the only honest option.
    """
    digest = hashlib.sha256(("split:" + sha).encode("utf-8")).digest()
    u = int.from_bytes(digest[:8], "big") / float(1 << 64)
    acc = 0.0
    for name, ratio in ratios:
        acc += ratio
        if u < acc:
            return name
    return ratios[-1][0]


def drop_cross_class_contamination(rows, manifest_dir):
    """Remove benign rows whose sha256 also appears in a malicious ledger.

    The 2026 BE ledger was collected from a shared feed and a handful of its
    hashes are also classified as malware.  Keeping them would put the same
    bytes on both sides of the training set.
    """
    benign_shas = {r["sha256"] for r in rows}
    if not benign_shas:
        return rows, []
    contaminated = set()
    for path in sorted(manifest_dir.glob("malicious_pe_*.csv")):
        for row in read_rows(path):
            sha = (row.get("sha256") or "").strip().lower()
            if sha and sha in benign_shas:
                contaminated.add(sha)
    if not contaminated:
        return rows, []
    kept = [r for r in rows if r["sha256"] not in contaminated]
    return kept, sorted(contaminated)


def _benign_flavour(header):
    """Detect which benign ledger schema a CSV uses."""
    lowered = {h.strip().lower() for h in header}
    if "sha256" in lowered and "filetype" in lowered:
        return "legacy"
    if "sha256" in lowered and ("file extension" in lowered or "arch" in lowered):
        return "be"
    return "unknown"


def _be_filetype(ext, arch):
    ext = (ext or "").strip().upper()
    arch = (arch or "").strip().lower()
    bit = "64" if arch in ("amd64", "x64", "x86_64") else "32"
    if ext == "EXE":
        return "exe" + bit
    if ext == "DLL":
        return "dll" + bit
    return ext.lower() or "?"


def load_benign(manifest_dir, ratios, max_bytes, drop_groups=frozenset(),
                 available=None, extra_sources=(), split_mode="hash",
                 train_max_year=None, val_year=None, exclude_arch=()):
    """Build the benign pool from every configured source.

    Sources
    -------
    legacy  ``benign.csv``  - sha256 / length / filetype / ssdeep / packer
    be      the 2026 BE ledger - SHA256 / Size in bytes / File extension / Arch /
             Packed / Year.  It carries a real production year, which is what
             makes a time-based benign split possible, but no ssdeep, so the
             near-duplicate grouping only covers the legacy rows.

    The pool is deduplicated across sources (a sha256 in two ledgers keeps one
    row and merges the metadata), then filtered: over the engine upload limit,
    known cross-class near-duplicate groups, rows that also appear in the
    malicious ledgers, and architectures the malicious side does not have.
    """
    rows = []
    groups = defaultdict(list)
    seen = {}

    def add(rec):
        if rec["sha256"] in seen:
            # 同一 sha256 在多个源出现：合并元数据，保留信息更全的一份
            old = seen[rec["sha256"]]
            for key in ("ssdeep", "imphash", "year", "packed", "path", "month"):
                if not old.get(key) and rec.get(key):
                    old[key] = rec[key]
            return
        seen[rec["sha256"]] = rec
        rows.append(rec)

    sources = [(manifest_dir / "benign.csv", "legacy")]
    for item in extra_sources:
        path, _, directory = item.partition(",")
        sources.append((Path(path), directory or None))

    for path, directory in sources:
        if not path.exists():
            print("  [警告] 良性源不存在，跳过: %s" % path)
            continue
        with open(path, "r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            flavour = _benign_flavour(reader.fieldnames or [])
            if flavour == "unknown":
                print("  [警告] 无法识别的良性清单格式，跳过: %s" % path)
                continue
            for row in reader:
                if flavour == "be":
                    sha = (row.get("SHA256") or "").strip().lower()
                    if not sha:
                        continue
                    try:
                        size = int(row.get("Size in bytes") or 0)
                    except (TypeError, ValueError):
                        size = 0
                    arch = (row.get("Arch") or "").strip()
                    if exclude_arch and arch in exclude_arch:
                        continue
                    rec = {
                        "sha256": sha, "label": 0, "filetype":
                            _be_filetype(row.get("File extension"), arch),
                        "size": size, "bucket": size_bucket(size // 1024),
                        "ssdeep": "", "imphash": "",
                        "year": (row.get("Year") or "").strip()[:4],
                        "packed": (row.get("Packed") or "").strip(),
                        "month": "", "source": "be-2026", "family": "",
                        "path": directory or "", "arch": arch,
                    }
                else:
                    sha = (row.get("sha256") or "").strip().lower()
                    if not sha:
                        continue
                    try:
                        size = int(row.get("length") or 0)
                    except (TypeError, ValueError):
                        size = 0
                    rec = {
                        "sha256": sha, "label": 0,
                        "filetype": (row.get("filetype") or "?").strip().lower(),
                        "size": size, "bucket": size_bucket(size // 1024),
                        "ssdeep": (row.get("ssdeep") or "").strip(),
                        "imphash": (row.get("imphash") or "").strip(),
                        "year": "", "packed": (row.get("packer") or "").strip(),
                        "month": (row.get("created_at") or "").strip()[:7],
                        "source": "benign_pe", "family": "",
                        "path": row.get("sample_path") or row.get("source_path") or "",
                        "arch": "",
                    }
                if size > max_bytes:
                    continue
                if rec["ssdeep"] and rec["ssdeep"] in drop_groups:
                    continue
                if available is not None and flavour == "legacy":
                    pool = available.get("benign")
                    if pool is not None and sha not in pool:
                        continue
                add(rec)

    # ── split assignment ────────────────────────────────────────────────
    if split_mode == "year" and train_max_year is not None and val_year is not None:
        def split_of(rec):
            year = rec.get("year") or ""
            if not year:
                return "train"            # 没有年份的旧样本永远不进 val/test
            if int(year) <= int(train_max_year):
                return "train"
            if int(year) == int(val_year):
                return "val"
            return "test"
    else:
        def split_of(rec):
            return sha_split(rec["sha256"], ratios)

    for rec in rows:
        rec["split"] = split_of(rec)

    # a near-duplicate group must not span two splits
    for rec in rows:
        groups[rec["ssdeep"] or ("sha:" + rec["sha256"])].append(rec)
    for items in groups.values():
        if len({it["split"] for it in items}) > 1:
            keep = sorted({it["split"] for it in items})[0]
            for it in items:
                it["split"] = keep
    return rows, groups

def scan_pass1(manifest_dir, month_to_split, max_bytes, ood_sources,
               benign_ssdeep=frozenset(), available=None):
    """Pass 1 over the malicious manifests.

    Returns
    -------
    group_splits : ssdeep -> 该近重复组出现过的 split 集合（按**自身采集月份**判定）
                 注意：不能把组整体折叠到最早月份——那会把未来月份的行搬进
                 训练集，虽然 split 之间不共享组，却泄漏了未来内容。
                 正确做法是"晚 split 排除早 split 已见组"（见 --group-policy）。
    supply      : (split, filetype, size_bucket) -> number of eligible malicious rows
    """
    group_splits = defaultdict(set)
    supply = Counter()
    shared_groups = set()
    unavailable = 0
    for path in sorted(manifest_dir.glob("malicious_pe_*.csv")):
        month = path.stem.replace("malicious_pe_", "").replace("_", "-")
        for row in read_rows(path):
            sha = (row.get("sha256") or "").strip().lower()
            if not sha:
                continue
            try:
                size = int(row.get("length") or 0)
            except ValueError:
                size = 0
            if size > max_bytes:
                continue
            src = (row.get("source") or "").strip()
            if src in ood_sources:
                continue
            # 样本库里没有这一条（解压中断留下的 sha256 区间缺口）
            if available is not None:
                pool = available.get(month)
                if pool is not None and sha not in pool:
                    unavailable += 1
                    continue
            ft = (row.get("filetype") or "?").strip().lower()
            split = month_to_split.get(month)
            if split is None:
                continue
            supply[(split, ft, size_bucket(size // 1024))] += 1
            fp = (row.get("ssdeep") or "").strip()
            if fp:
                group_splits[fp].add(split)
                if fp in benign_ssdeep:
                    shared_groups.add(fp)
    return group_splits, supply, shared_groups, unavailable


def sample_malicious(manifest_dir, max_bytes, ood_sources, group_splits, month_to_split,
                     caps, rng, max_per_group, group_policy="exclude_seen",
                     shared_groups=frozenset(), available=None):
    """Pass 2: reservoir-sample per (split, filetype, size bucket).

    group_policy
    -----------
    "exclude_seen" : 严格时间外推——某近重复组若在更早的 split 已出现，
                    则该组在当前 split 的行全部剔除（不回迁、不跨 split）。
    "keep_repeat"  : 业务时间回放——保留重复行，但标记 repeat 组，
                    评测时须分别报告 seen-group / new-group 指标。
    """
    reservoirs = defaultdict(list)
    excluded = Counter()
    ood_rows = []
    for path in sorted(manifest_dir.glob("malicious_pe_*.csv")):
        month = path.stem.replace("malicious_pe_", "").replace("_", "-")
        for row in read_rows(path):
            sha = (row.get("sha256") or "").strip().lower()
            if not sha:
                continue
            try:
                size = int(row.get("length") or 0)
            except ValueError:
                size = 0
            if size > max_bytes:
                excluded["too_big"] += 1
                continue
            src = (row.get("source") or "").strip()
            ft = (row.get("filetype") or "?").strip().lower()
            if available is not None:
                pool = available.get(month)
                if pool is not None and sha not in pool:
                    excluded["not_in_store"] += 1
                    continue
            if src in ood_sources:
                ood_rows.append({"sha256": sha, "month": month, "filetype": ft,
                                 "size": size, "source": src})
                excluded["ood_source"] += 1
                continue
            fp = (row.get("ssdeep") or "").strip()
            split = month_to_split.get(month)
            if split is None:
                excluded["out_of_window"] += 1
                continue
            # 跨类共享组：同一近重复组同时出现在良恶两侧 → 整组隔离
            if fp and fp in shared_groups:
                excluded["cross_class_group"] += 1
                continue
            # 近重复组：晚 split 不得使用早 split 已见组（未来不回迁训练集）
            seen_earlier = False
            if fp:
                here = SPLIT_ORDER.get(split, 99)
                for other in group_splits.get(fp, ()):  
                    if SPLIT_ORDER.get(other, 99) < here:
                        seen_earlier = True
                        break
            if seen_earlier and group_policy == "exclude_seen":
                excluded["group_seen_earlier"] += 1
                continue
            bucket = size_bucket(size // 1024)
            key = (split, ft, bucket)
            cap = caps.get(key, 0)
            if cap <= 0:
                continue
            bucket_list = reservoirs[key]
            if len(bucket_list) < cap:
                bucket_list.append({
                    "sha256": sha, "label": 1, "split": split, "filetype": ft,
                    "size": size, "bucket": bucket, "ssdeep": fp, "month": month,
                    "source": src, "family": family_from_name(row.get("name")),
                    "repeat_group": seen_earlier,
                })
            else:
                j = rng.randrange(len(bucket_list) + 1)
                if j < cap:
                    bucket_list[j] = {
                        "sha256": sha, "label": 1, "split": split, "filetype": ft,
                        "size": size, "bucket": bucket, "ssdeep": fp, "month": month,
                        "source": src, "family": family_from_name(row.get("name")),
                        "repeat_group": seen_earlier,
                    }
    # cap near-duplicate inflation: at most N samples per ssdeep group
    if max_per_group > 0:
        for key, items in reservoirs.items():
            seen = Counter()
            kept = []
            for it in sorted(items, key=lambda r: r["sha256"]):
                g = it["ssdeep"] or ("sha:" + it["sha256"])
                if seen[g] >= max_per_group:
                    excluded["group_dedup"] += 1
                    continue
                seen[g] += 1
                kept.append(it)
            reservoirs[key] = kept
    return reservoirs, excluded, ood_rows


def metadata_only_auc(mal_rows, ben_rows):
    """Shortcut floor of the *selected* subset (filetype + log size)."""
    import numpy as np
    try:
        from sklearn.linear_model import LogisticRegression
        from sklearn.metrics import roc_auc_score
    except ImportError:
        return None

    def design(rows):
        m = np.zeros((len(rows), len(CATS)))
        sizes = np.zeros((len(rows), 1))
        for i, r in enumerate(rows):
            if r["filetype"] in CATS:
                m[i, CATS.index(r["filetype"])] = 1.0
            sizes[i, 0] = np.log1p(r["size"])
        return np.hstack([m, sizes])

    X = np.vstack([design(mal_rows), design(ben_rows)])
    y = np.r_[np.ones(len(mal_rows)), np.zeros(len(ben_rows))]
    if len(set(y.tolist())) < 2:
        return None
    model = LogisticRegression(max_iter=2000).fit(X, y)
    return float(roc_auc_score(y, model.predict_proba(X)[:, 1]))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest-dir", required=True, type=Path)
    ap.add_argument("--out-dir", required=True, type=Path)
    ap.add_argument("--train-end", default="2026-03", help="last training month (inclusive)")
    ap.add_argument("--val-month", default="2026-04",
                    help="validation month(s), comma separated")
    ap.add_argument("--test-month", default="2026-05",
                    help="test month(s), comma separated")
    ap.add_argument("--available-dir", default=None,
                    help="directory with per-month sample listings of the readable "
                         "store (malware_2026_XX.txt / benign_samples.txt); rows "
                         "not present there are excluded from the selection")
    ap.add_argument("--ood-source", default="Sophos-ReversingLabs",
                    help="sources held out as OOD, excluded from train/val/test")
    ap.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES)
    ap.add_argument("--pairs-per-split", type=int, default=0,
                    help="target 1:1 pairs per split (0 = tier mode)")
    ap.add_argument("--tier", default="t1", choices=["t0", "t1", "t2", "max"])
    ap.add_argument("--mode", default="matched", choices=["matched", "natural"],
                    help="matched = 1:1 inside every filetype x size-bucket cell "
                         "(shortcut-neutral); natural = 1:1 per split only")
    ap.add_argument("--benign-ssdeep", default=None,
                    help="TSV of sha256<TAB>ssdeep for benign rows whose ledger "
                         "has no ssdeep (the 2026 BE ledger). Overlaid so the "
                         "near-duplicate grouping covers them too.")
    ap.add_argument("--benign-source", action="append", default=[],
                    metavar="CSV[,DIR]",
                    help="additional benign ledger(s); the schema is auto-detected "
                         "(legacy sha256/filetype/ssdeep or the 2026 BE "
                         "SHA256/File extension/Arch/Packed/Year). DIR is where "
                         "those samples live, recorded in the output manifest.")
    ap.add_argument("--benign-split", default="hash", choices=["hash", "year"],
                    help="hash = deterministic sha256 split (legacy); "
                         "year = time split on the benign production year")
    ap.add_argument("--benign-train-max-year", default=None,
                    help="with --benign-split year: years <= this go to train")
    ap.add_argument("--benign-val-year", default=None,
                    help="with --benign-split year: this year goes to val, "
                         "later years to test")
    ap.add_argument("--exclude-arch", default="ARMNT,ARM64",
                    help="architectures to exclude from the benign pool (the "
                         "malicious side has none of them)")
    ap.add_argument("--group-policy", default="exclude_seen",
                    choices=["exclude_seen", "keep_repeat"],
                    help="exclude_seen = 晚 split 剔除早 split 已见的近重复组"
                         "（严格时间外推，默认）；keep_repeat = 保留但标记 repeat 组")
    ap.add_argument("--max-per-group", type=int, default=2,
                    help="max samples per ssdeep near-duplicate group (0 = unlimited)")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    stamp = datetime.now(timezone.utc).isoformat()

    months_all = sorted(p.stem.replace("malicious_pe_", "").replace("_", "-")
                         for p in args.manifest_dir.glob("malicious_pe_*.csv"))
    val_months = [m.strip() for m in args.val_month.split(",") if m.strip()]
    test_months = [m.strip() for m in args.test_month.split(",") if m.strip()]
    month_to_split = {}
    for m in months_all:
        if m <= args.train_end:
            month_to_split[m] = "train"
        elif m in val_months:
            month_to_split[m] = "val"
        elif m in test_months:
            month_to_split[m] = "test"
    if set(month_to_split.values()) != set(SPLITS):
        print("[X] train/val/test months do not cover the manifest range:", month_to_split)
        return 1
    print("月份划分: train<=%s  val=%s  test=%s  (共 %d 个月)"
          % (args.train_end, val_months, test_months, len(months_all)))
    ratios = [("train", 0.63), ("val", 0.162), ("test", 0.207)]

    available = load_available(args.available_dir)
    if available:
        print("[0/6] 可用性清单: %d 个 scope" % len(available))

    print("[1/6] 读取良性清单 ...")
    exclude_arch = tuple(x.strip() for x in (args.exclude_arch or "").split(",") if x.strip())
    benign_rows, benign_groups = load_benign(
        args.manifest_dir, ratios, args.max_bytes, available=available,
        extra_sources=args.benign_source, split_mode=args.benign_split,
        train_max_year=args.benign_train_max_year, val_year=args.benign_val_year,
        exclude_arch=exclude_arch)
    benign_sha = {r["sha256"] for r in benign_rows}
    benign_ssdeep = {r["ssdeep"] for r in benign_rows if r["ssdeep"]}
    print("      良性池 %d 行（来源 %s），ssdeep 组 %d"
          % (len(benign_rows),
             dict(Counter(r["source"] for r in benign_rows)), len(benign_groups)))
    if args.benign_split == "year":
        print("      良性按年份切分: train<=%s val=%s test>%s（无年份的样本只进 train）"
              % (args.benign_train_max_year, args.benign_val_year, args.benign_val_year))
    print("      其中带年份 %d 条、带 ssdeep %d 条（近重复分组只覆盖带 ssdeep 的部分）"
          % (sum(1 for r in benign_rows if r.get("year")),
             sum(1 for r in benign_rows if r.get("ssdeep"))))

    if args.benign_ssdeep:
        overlay = {}
        with open(args.benign_ssdeep, "r", encoding="utf-8") as handle:
            for line in handle:
                parts = line.rstrip("\n").split("\t")
                if len(parts) >= 2 and parts[1]:
                    overlay[parts[0].strip().lower()] = parts[1].strip()
        patched = 0
        for rec in benign_rows:
            if not rec.get("ssdeep"):
                value = overlay.get(rec["sha256"])
                if value:
                    rec["ssdeep"] = value
                    patched += 1
        print("      从 %s 叠加 ssdeep %d 条（补齐近重复分组的覆盖）"
              % (os.path.basename(args.benign_ssdeep), patched))

    benign_rows, contaminated = drop_cross_class_contamination(benign_rows, args.manifest_dir)
    if contaminated:
        print("      剔除与恶意清单同 sha256 的良性行 %d 条（跨类标签污染）" % len(contaminated))
        for sha in contaminated[:5]:
            print("        %s" % sha)

    print("[2/6] 扫描恶意清单（第一遍：近重复组分布 + 各格供给量）...")
    group_splits, supply, shared_groups, unavailable = scan_pass1(
        args.manifest_dir, month_to_split, args.max_bytes, {args.ood_source},
        benign_ssdeep, available)
    multi_groups = sum(1 for v in group_splits.values() if len(v) > 1)
    print("      近重复(ssdeep)组 %d，其中跨 split 组 %d" % (len(group_splits), multi_groups))
    print("      跨类共享近重复组 %d（整组隔离，不进任何 split）" % len(shared_groups))

    # 良性侧同步剔除跨类共享组（否则同一近重复组会分别落在 train 与 test）
    if shared_groups:
        before = len(benign_rows)
        benign_rows = [r for r in benign_rows
                       if not (r["ssdeep"] and r["ssdeep"] in shared_groups)]
        print("      良性侧因跨类共享组剔除 %d 行" % (before - len(benign_rows)))
    ben_cells = {s: Counter() for s in SPLITS}
    for r in benign_rows:
        ben_cells[r["split"]][(r["filetype"], r["bucket"])] += 1
    print("      恶意供给 %d 条（已剔除 OOD source 与 >%dMB）"
          % (sum(supply.values()), args.max_bytes // (1024 * 1024)))

    print("[3/6] 计算分层配额 ...")
    tier_pairs = {"t0": 800, "t1": 2000, "t2": 5000, "max": 0}
    target_pairs = tier_pairs[args.tier] if args.pairs_per_split == 0 else args.pairs_per_split
    caps = {}
    for s in SPLITS:
        cells = ben_cells[s]
        total = sum(cells.values()) or 1
        mal_supply = sum(v for (sp, ft, bk), v in supply.items() if sp == s)
        if args.mode == "matched":
            # 格内配平：每格的恶意抽样上限 = 该格良性数（× 规模缩放）
            for cell, n in cells.items():
                caps[(s, cell[0], cell[1])] = (max(1, int(round(target_pairs * n / total)))
                                               if target_pairs else n)
        else:
            # natural：只在 split 级做 1:1，格内保持恶意侧的自然分布。
            # 因此每格的上限要足以覆盖该格全部供给，再在 split 级截断。
            for (sp, ft, bk), v in supply.items():
                if sp == s:
                    caps[(s, ft, bk)] = v
    if args.mode == "natural":
        # natural 的 split 目标 = min(恶意供给, 良性供给)
        for s in SPLITS:
            mal_supply = sum(v for (sp, ft, bk), v in supply.items() if sp == s)
            n_ben = sum(ben_cells[s].values())
            scale = min(1.0, (min(mal_supply, n_ben) / float(mal_supply or 1)))
            if scale < 1.0:
                for (sp, ft, bk), v in list(caps.items()):
                    if sp == s:
                        caps[(sp, ft, bk)] = max(1, int(round(v * scale)))

    print("[4/6] 扫描恶意清单（第二遍：分层蓄水池抽样）...")
    reservoirs, excluded, ood_rows = sample_malicious(
        args.manifest_dir, args.max_bytes, {args.ood_source}, group_splits,
        month_to_split, caps, rng, args.max_per_group, args.group_policy,
        shared_groups, available)
    print("      排除统计:", dict(excluded))

    # ── 5. assemble: 1:1 per cell ───────────────────────────────────────────
    final = []
    summary = {"splits": {}, "cell_report": []}
    for s in SPLITS:
        mal_all, ben_all = [], []
        for (sp, ft, bk), items in reservoirs.items():
            if sp == s:
                mal_all.extend(items)
        ben_all = [r for r in benign_rows if r["split"] == s]
        mal_cells, ben_cell_map = Counter(), defaultdict(list)
        for r in mal_all:
            mal_cells[(r["filetype"], r["bucket"])] += 1
        for r in ben_all:
            ben_cell_map[(r["filetype"], r["bucket"])].append(r)

        sel_mal, sel_ben = [], []
        n_ben_split = sum(len(v) for v in ben_cell_map.values())
        if args.mode == "matched":
            # 每格内 1:1 —— 消除 filetype/size 捷径
            for cell in sorted(set(mal_cells) | set(ben_cell_map)):
                m_items = sorted([r for r in mal_all
                                  if (r["filetype"], r["bucket"]) == cell],
                                 key=lambda r: r["sha256"])
                b_items = sorted(ben_cell_map.get(cell, []), key=lambda r: r["sha256"])
                true_supply = supply.get((s, cell[0], cell[1]), 0)
                k = min(len(m_items), len(b_items))
                sel_mal.extend(m_items[:k])
                sel_ben.extend(b_items[:k])
                summary["cell_report"].append({
                    "split": s, "filetype": cell[0], "size_bucket": cell[1],
                    "malicious_supply": true_supply,
                    "malicious_reservoir": len(m_items),
                    "benign_supply": len(b_items),
                    "selected_pairs": k,
                    "binding_side": ("malicious" if true_supply < len(b_items) else "benign"),
                })
        else:
            # natural: 只在 split 级别做 1:1，格内比例保持恶意侧的自然分布
            # （对照组用；作为训练集会把 filetype/size 先验重新引入）
            m_items = sorted(mal_all, key=lambda r: r["sha256"])
            b_items = sorted([r for r in ben_all], key=lambda r: r["sha256"])
            k = min(len(m_items), len(b_items))
            sel_mal.extend(m_items[:k])
            sel_ben.extend(b_items[:k])
            for cell in sorted(set(mal_cells) | set(ben_cell_map)):
                summary["cell_report"].append({
                    "split": s, "filetype": cell[0], "size_bucket": cell[1],
                    "malicious_supply": supply.get((s, cell[0], cell[1]), 0),
                    "malicious_reservoir": mal_cells.get(cell, 0),
                    "benign_supply": len(ben_cell_map.get(cell, [])),
                    "selected_pairs": 0,
                    "binding_side": "natural",
                })
        final.extend(sel_mal)
        final.extend(sel_ben)
        auc = metadata_only_auc(sel_mal, sel_ben)
        summary["splits"][s] = {
            "malicious": len(sel_mal), "benign": len(sel_ben),
            "malicious_repeat_group": sum(1 for r in sel_mal if r.get("repeat_group")),
            "malicious_new_group": sum(1 for r in sel_mal if not r.get("repeat_group")),
            "malicious_supply": sum(v for (sp, ft, bk), v in supply.items() if sp == s),
            "benign_supply": sum(ben_cells[s].values()),
            "filetype": dict(Counter(r["filetype"] for r in sel_mal + sel_ben).most_common()),
            "bytes_gb": round(sum(r["size"] for r in sel_mal + sel_ben) / 1024 ** 3, 2),
            "metadata_only_auc": auc,
        }

    conflicts = sorted({r["sha256"] for r in final if r["label"] == 1} & benign_sha)
    for r in final:
        if r["sha256"] in conflicts:
            r["label"] = 2  # flagged cross-class conflict
    overall_auc = metadata_only_auc(
        [r for r in final if r["label"] == 1], [r for r in final if r["label"] == 0])
    summary["overall"] = {
        "rows": len(final),
        "malicious": sum(1 for r in final if r["label"] == 1),
        "benign": sum(1 for r in final if r["label"] == 0),
        "metadata_only_auc": overall_auc,
        "months_used": sorted(month_to_split),
        "group_policy": args.group_policy,
        "near_duplicate_groups": len(group_splits),
        "groups_spanning_splits": multi_groups,
        "groups_seen_earlier_excluded": excluded.get("group_seen_earlier", 0),
        "cross_class_groups_isolated": len(shared_groups),
        "availability_filter": bool(available),
        "rows_excluded_not_in_store": unavailable,
        "ood_holdout": {"source": args.ood_source, "rows": len(ood_rows)},
        "excluded": dict(excluded),
        "total_bytes_gb": round(sum(r["size"] for r in final) / 1024 ** 3, 2),
        "cross_class_conflicts_in_selection": len(conflicts),
    }

    # ── 6. write ───────────────────────────────────────────────────────────
    sel_path = args.out_dir / "selection_manifest.csv"
    with open(sel_path, "w", encoding="utf-8", newline="") as h:
        w = csv.writer(h)
        w.writerow(["sha256", "label", "split", "filetype", "size", "size_bucket",
                    "month", "source", "family", "ssdeep", "path"])
        for r in sorted(final, key=lambda x: (x["split"], x["label"], x["sha256"])):
            w.writerow([r["sha256"], r["label"], r["split"], r["filetype"], r["size"],
                        r["bucket"], r["month"], r["source"], r["family"],
                        r["ssdeep"], r.get("path", "")])
    ood_path = args.out_dir / "ood_holdout.csv"
    with open(ood_path, "w", encoding="utf-8", newline="") as h:
        w = csv.writer(h)
        w.writerow(["sha256", "month", "filetype", "size", "source"])
        for r in ood_rows:
            w.writerow([r["sha256"], r["month"], r["filetype"], r["size"], r["source"]])
    report = {"timestamp": stamp, "tier": args.tier, "mode": args.mode,
              "target_pairs_per_split": target_pairs,
              "max_bytes": args.max_bytes, "seed": args.seed,
              "max_per_group": args.max_per_group,
              "group_policy": args.group_policy,
              "month_to_split": month_to_split, "summary": summary}
    rp = args.out_dir / "split_plan.json"
    rp.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("[5/6] 结果:")
    for s in SPLITS:
        d = summary["splits"][s]
        print("      %-6s 恶意 %5d / 良性 %5d  metadata-only AUC=%.4f  %.1f GB"
              % (s, d["malicious"], d["benign"], d["metadata_only_auc"] or -1,
                 d["bytes_gb"]))
    print("      整体 metadata-only AUC = %.4f" % (overall_auc or -1))
    print("[6/6] 写出:", sel_path, rp, ood_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
