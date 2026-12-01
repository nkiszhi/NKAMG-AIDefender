"""Extract the frozen feature contract for the four-role retrain dataset.

``train_all.py --split-aware`` deliberately **does not extract anything**:
``retrain_run.run_training`` calls ``loader.get_split(...)``, which refuses to
start extraction, so the feature cache must be filled before training starts.
The only implementation of that step was ``run_retrain_smoke.py``, which is
bounded to one model and one view.  This CLI is the full-scale entry point.

It does four things and nothing else:

1. freeze the feature contract (the cache namespace and the mask switch);
2. pre-flight the contract against the features the worker can actually
   produce, so a contract that promises graph or hash families fails before
   127k samples are burned;
3. extract each role into the versioned cache, reporting progress;
4. report coverage per role and refuse to continue when a role that the
   trainer will read is not fully covered.

The test role is allowed to be incomplete, but its failures stay visible in
the per-role status files instead of being padded with zeros.

Usage:
    python -B -X utf8 train/extract_split_features.py
        --dataset /home/zeh/retrain_data/v9
        --cache-dir /home/zeh/retrain_cache/v9
        --splits train,model_val,calibration,test
        --package-path /home/zeh/retrain_runtime
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import threading
import time

try:
    from .retrain_cache import atomic_json
    from .retrain_feature_builder import PURE_FEATURES, SMDA_FEATURES, EMBER_FEATURES, SubprocessFeatureBuilder
    from .retrain_loader import RetrainSplitLoader
except ImportError:
    from retrain_cache import atomic_json
    from retrain_feature_builder import PURE_FEATURES, SMDA_FEATURES, EMBER_FEATURES, SubprocessFeatureBuilder
    from retrain_loader import RetrainSplitLoader

ROLES = ("train", "model_val", "calibration", "test")
MUST_BE_COMPLETE = ("train", "model_val", "calibration")


def producible_features(profile):
    """The feature ids the audited worker can emit for a given profile."""
    # The deployed ensemble has no V11_ensemble model (its available_views stop
    # at V10_metadata), so the EMBER vector has no consumer and is not
    # extracted: it would cost a lief parse per sample for nothing.
    base = set(PURE_FEATURES) - set(EMBER_FEATURES)
    if profile == "pure":
        # A/B/C/F/G/H - everything the production extractor computes headless
        # in pure Python over the bytes and pefile.
        return base
    if profile == "full":
        # Plus the SMDA families, which need the native disassembler.
        return base | set(SMDA_FEATURES)
    raise ValueError("unknown feature profile: " + profile)


def extend_sys_path(package_paths):
    """Make the vendored packages importable in this process too.

    The contract is measured here, so the process that measures it needs the
    same packages the worker will use.
    """
    for path in package_paths or ():
        resolved = str(Path(path).resolve())
        if resolved not in sys.path:
            sys.path.insert(0, resolved)


def discover_feature_specs(sample_path, wanted, analysis_timeout, backend="intel"):
    """Measure the real shape and dtype of every feature the worker will emit.

    The extractors declare their dtypes implicitly (B01 is uint8 raw bytes,
    D01 is an int64 opcode sequence, the histograms are float32), and the
    contract has to state exactly that or the worker refuses every sample.
    A hardcoded table would rot the moment an extractor changes, so the
    contract is measured from one real extraction instead.
    """
    import numpy as np
    from feature_extraction.extract_feature import BinjaExtractor

    values = {}
    raw = Path(sample_path).read_bytes()
    extractor = BinjaExtractor.__new__(BinjaExtractor)
    extractor.bn, extractor._headless = None, True
    pe_obj = None
    try:
        import pefile
        pe_obj = pefile.PE(data=raw, fast_load=True)
        pe_obj.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
            pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
        ])
    except Exception:
        pe_obj = None
    try:
        for stage in (lambda: extractor._extract_pe_structure_fast(raw, pe_obj),
                      lambda: extractor._extract_byte_stats(raw),
                      lambda: extractor._extract_strings_fast(raw),
                      lambda: extractor._extract_visualization(raw),
                      lambda: extractor._extract_hashes_fast(raw, pe_obj),
                      lambda: extractor._extract_metadata_fast(raw)):
            values.update(stage())
    finally:
        if pe_obj is not None:
            try:
                pe_obj.close()
            except Exception:
                pass
    if wanted & EMBER_FEATURES:
        # The real EMBER vector, the same way the serving engine computes it
        # (ember package or _tools/ember).  Both images ship it now.
        try:
            from ember.features import PEFeatureExtractor
        except ImportError as error:
            raise SystemExit("[X] EMBER_FULL 需要 ember 包（镜像与提取环境都要装）: " + str(error))
        values["EMBER_FULL"] = np.asarray(
            PEFeatureExtractor(feature_version=2, print_feature_warning=False)
            .feature_vector(raw), dtype=np.float32).reshape(-1)
    if wanted & SMDA_FEATURES:
        from feature_extraction.smda_extract import SmdaExtractor
        smda = SmdaExtractor(timeout=analysis_timeout, backend=backend)
        report = smda._analyze(str(sample_path))
        if getattr(report, "status", None) != "ok":
            raise SystemExit("[X] 样本无法完成 SMDA 分析，无法推导特征口径")
        values.update(smda.extract_de(str(sample_path)))
    specs = {}
    for fid in sorted(wanted):
        value = values.get(fid)
        if value is None:
            raise SystemExit("[X] 抽取器没有产出特征: " + fid)
        array = np.asarray(value)
        specs[fid] = {"shape": list(array.shape), "dtype": array.dtype.name}
    return specs


def build_views(features, masked_views):
    """View specs from the production view table, without touching the dtypes.

    ``feature_extraction.cache_contract`` rewrites the *feature* dtypes for the
    integer views, which is right for the runtime projection but wrong for the
    retrain contract: there a feature states the dtype the extractor produced
    and the view states the dtype it is assembled into.
    """
    import config
    from feature_extraction.cache_contract import (HASH_DEPENDENT_FEATURES, INT_VIEWS,
                                                   RAW_BYTE_LENGTH)
    masked = set(masked_views or ())
    views = {}
    for name, spec in getattr(config, "VIEW_GROUPS", {}).items():
        present = [fid for fid in list(spec.get("binja_features", [])) if fid in features]
        if not present and "EMBER_FULL" in features:
            # A view whose input is the EMBER vector (V11_ensemble, whose
            # ember_ranges are "__ALL__").  The production engine assembles it
            # from the same vector, so the dimensions agree.
            ranges = list(spec.get("ember_ranges") or [])
            if ranges == ["__ALL__"]:
                views[name] = {"features": ["EMBER_FULL"], "dtype": "float32",
                               "length": None, "masked_features": []}
            continue
        if not present:
            continue
        views[name] = {
            "features": present,
            "dtype": "int32" if name in INT_VIEWS else "float32",
            "length": RAW_BYTE_LENGTH if name == "V1_byte" else None,
            "masked_features": [fid for fid in present
                                if fid in HASH_DEPENDENT_FEATURES and name in masked],
        }
    return views


def first_sample_path(dataset):
    """Path of one materialized sample, used to measure the feature contract."""
    metadata = Path(dataset) / "metadata.jsonl"
    if not metadata.exists():
        return None
    with metadata.open("r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            relative = record.get("path") or ""
            if not relative:
                continue
            candidate = Path(dataset) / relative
            if candidate.exists():
                return str(candidate)
            return None
    return None


def pinned_contract(profile, hard_timeout, analysis_timeout, masked_views, sample_path=None):
    """Build the frozen contract the audited worker will accept.

    ``validate_runtime`` demands a *pinned* document: the backend name and
    version, the exact runtime package set, the extractor source revision and
    an explicit timeout configuration.  The production runtime contract
    (``feature_extraction.cache_contract``) is a different shape on purpose,
    so the shapes and dtypes are taken from the production extractor while the
    identity block is pinned the way the retrain worker expects.

    It has to be built **inside** the environment that runs the extraction:
    the package block contains the Python version, so a contract frozen on the
    host would not match the container.
    """
    try:
        from .retrain_feature_builder import FAST_VERSION, runtime_packages, source_revision
    except ImportError:
        from retrain_feature_builder import FAST_VERSION, runtime_packages, source_revision
    name = "fast" if profile == "fast" else "smda"
    packages = runtime_packages(name)
    config = {"hard_timeout_seconds": int(hard_timeout)}
    if name == "smda":
        config["analysis_timeout_seconds"] = int(analysis_timeout)
        config["disassembler"] = "intel"
        config["api_name_style"] = "raw"
    wanted = producible_features(profile)
    if sample_path is None:
        raise SystemExit("[X] 需要一个真实样本来推导特征口径")
    features = discover_feature_specs(sample_path, wanted, analysis_timeout)
    views = build_views(features, masked_views)
    if not views:
        raise SystemExit("[X] 契约里没有任何可用视角")
    return {
        "schema_version": "retrain-features-v1",
        "backend": {"name": name,
                    "version": FAST_VERSION if name == "fast" else packages["smda"],
                    "config": config},
        "extractor": {"revision": source_revision(), "packages": packages},
        "features": features,
        "views": views,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dataset", required=True, type=Path,
                        help="four-role dataset directory (retrain-four-split-v1)")
    parser.add_argument("--cache-dir", required=True, type=Path,
                        help="versioned feature cache directory")
    parser.add_argument("--contract-out", type=Path, default=None,
                        help="where to write the frozen contract")
    parser.add_argument("--splits", default=",".join(ROLES),
                        help="comma separated roles to extract")
    parser.add_argument("--profile", default="full", choices=["pure", "full"],
                        help="which feature families the worker should emit")
    parser.add_argument("--masked-views", default="",
                        help="comma separated views whose hash features are masked")
    parser.add_argument("--package-path", action="append", default=[], type=Path,
                        help="isolated runtime dependency directory (repeatable)")
    parser.add_argument("--hard-timeout", type=int, default=600,
                        help="per-sample hard timeout in seconds")
    parser.add_argument("--analysis-timeout", type=int, default=600,
                        help="native analysis budget in seconds (smda profile)")
    parser.add_argument("--limit", type=int, default=None,
                        help="process at most N samples per role (throughput pilot)")
    parser.add_argument("--workers", type=int, default=1,
                        help="samples extracted in parallel")
    parser.add_argument("--worker-memory-mb", type=int, default=0,
                        help="per-worker address-space limit in MB (0 = unlimited); "
                             "a pathological sample then fails instead of eating the host")
    parser.add_argument("--report-out", type=Path, default=None,
                        help="where to write the coverage report")
    parser.add_argument("--allow-incomplete", action="store_true",
                        help="do not fail when a required role is not fully covered")
    args = parser.parse_args(argv)

    roles = [r.strip() for r in args.splits.split(",") if r.strip()]
    unknown = [r for r in roles if r not in ROLES]
    if unknown:
        raise SystemExit("[X] 未知角色: %s" % ", ".join(unknown))
    if args.hard_timeout <= 0:
        raise SystemExit("[X] --hard-timeout 必须为正数")
    if args.analysis_timeout < 30:
        raise SystemExit("[X] --analysis-timeout 不得小于 30 秒")
    if args.limit is not None and args.limit <= 0:
        raise SystemExit("[X] --limit 必须为正数")
    if args.workers <= 0:
        raise SystemExit("[X] --workers 必须为正数")

    extend_sys_path(args.package_path)

    project = Path(__file__).resolve().parents[1]
    if str(project) not in sys.path:
        sys.path.insert(0, str(project))
    masked = [v.strip() for v in args.masked_views.split(",") if v.strip()]
    # The contract states the dtypes the extractor really produces, so one real
    # sample has to be measured before the contract can be frozen.
    probe = first_sample_path(args.dataset)
    if probe is None:
        raise SystemExit("[X] 数据集里没有样本，无法推导特征口径")
    document = pinned_contract(args.profile, args.hard_timeout, args.analysis_timeout,
                               masked, sample_path=probe)
    declared = set(document.get("features") or {})

    contract_out = args.contract_out or (args.dataset / "feature_contract.json")
    contract_out.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(contract_out, document)
    print("[OK] 冻结特征契约: backend=%s %d 个特征 / %d 个视角 -> %s"
          % (document["backend"]["name"], len(declared),
             len(document.get("views") or {}), contract_out))

    loader = RetrainSplitLoader(args.dataset, contract=contract_out, cache_dir=args.cache_dir)
    loader.load()
    builder = SubprocessFeatureBuilder(package_paths=[str(p) for p in args.package_path],
                                       worker_rlimit_mb=args.worker_memory_mb or None)

    report = {"schema": "retrain-feature-extraction-v1",
              "timestamp": datetime.now(timezone.utc).isoformat(),
              "dataset": str(args.dataset.resolve()),
              "cache_dir": str(args.cache_dir.resolve()),
              "profile": args.profile,
              "hard_timeout": args.hard_timeout,
              "contract": str(contract_out.resolve()),
              "roles": {}}

    for role in roles:
        total = len(loader.split_ids(role))
        planned = min(total, args.limit) if args.limit else total
        started = time.monotonic()
        # The loader only calls the builder for samples that are not cached
        # yet, so the counter has to start at the number of samples that are
        # already in the cache - otherwise a resumed run reports a progress
        # of zero for hours while it is really re-verifying the cache.
        state = {"done": sum(1 for sample_id in loader.split_ids(role)
                             if loader.feature_cache_path(sample_id).exists())}
        cached_before = state["done"]
        print("[%s] %s %d/%d 已在缓存（%d 个待分析）"
              % (time.strftime("%H:%M:%S"), role, cached_before, total,
                 total - cached_before), flush=True)
        lock = threading.Lock()

        def tracked(sample, contract, role=role, state=state, total=total):
            result = builder(sample, contract)
            with lock:
                state["done"] += 1
                done = state["done"]
            if done % 100 == 0 or done == total:
                print("[%s] %s %d/%d" % (time.strftime("%H:%M:%S"), role,
                                          done, total), flush=True)
            return result

        print("[%s] 开始提取 %s（%d 个样本）" % (time.strftime("%H:%M:%S"), role, total), flush=True)
        result = loader.ensure_features(role, tracked, limit=args.limit, workers=args.workers)
        elapsed = time.monotonic() - started
        summary = {k: v for k, v in result.items()
                   if k not in {"samples", "statuses", "requested_ids", "included_ids"}}
        # "requested" is what the loader actually processed; the role total
        # is kept separately so a limited pilot is not read as a gap.
        report["roles"][role] = dict(summary, seconds=round(elapsed, 1),
                                     role_total=total, planned=planned)
        print("[%s] %s 完成: %s" % (time.strftime("%H:%M:%S"), role,
                                    json.dumps(summary, ensure_ascii=False)), flush=True)

    incomplete = []
    for role in MUST_BE_COMPLETE:
        entry = report["roles"].get(role)
        if not entry:
            continue
        # ensure_features reports requested/successful; "successful" counts
        # both freshly extracted and already cached samples.
        successful = entry.get("successful", 0)
        processed = entry.get("requested", 0)
        if processed and successful < processed:
            incomplete.append(role)

    report["incomplete_required_roles"] = incomplete
    if args.report_out:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(args.report_out, report)
        print("报告: %s" % args.report_out)

    if incomplete and not args.allow_incomplete and not args.limit:
        print("[X] 必须全覆盖的角色没有取满: %s" % ", ".join(incomplete))
        return 2
    print("[OK] 提取完成: %s" % ", ".join(
        "%s=%s/%s" % (role, report["roles"][role].get("successful"),
                      report["roles"][role].get("planned")) for role in report["roles"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
