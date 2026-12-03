# -*- coding: utf-8 -*-
"""Bridge the retrained MalGraph into the p10 score matrix and refit the fusion.

Why this tool exists
--------------------
The MalGraph retrain is partitioned from the v9 *train* pool: its plan holds
63,716 rows and every one of them is a v9 ``train`` row.  The p10 fusion was
fitted on the v9 ``calibration`` role and evaluated on the v9 ``test`` role, so
the MalGraph run carries no score for a single p10 row.

The two role sets are disjoint by construction: the v9 split uses
``group_policy=exclude_seen`` over ten monthly windows, and the measured group
overlap between the p10 roles and the MalGraph train/model_val pool is zero.
That is what makes the bridge sound -- the MalGraph model never saw a p10 row
during training, so its scores on the p10 roles are genuine held-out scores.

The bridge keeps the p10 protocol intact:

* the fusion is re-fitted on the p10 calibration role only;
* the p10 test role is scored once, for reporting;
* the 32-model baseline is re-evaluated on exactly the same rows as the
  33-model variant, so abstentions cannot bias the comparison.

Subcommands
-----------
plan     build the role rows (sha256 / path / stamp / label / type) to score
extract  build the SMDA graph cache under the training runtime contract
score    run the frozen MalGraph checkpoint over the cached rows
merge    append the MalGraph column to a p10 score matrix
"""
import argparse
import collections
import concurrent.futures
import json
import os
import pathlib
import random
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
PROJECT = HERE.parent
for _path in (str(PROJECT), str(HERE)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import numpy as np

from retrain_malgraph_contract import (atomic_json, check_runtime_contract, digest,
                                       file_sha, runtime_contract)
from retrain_malgraph_coverage import reason as failure_reason

ROLES = ("calibration", "test")


# --------------------------------------------------------------------------- #
# plan
# --------------------------------------------------------------------------- #
def load_npz(path):
    with np.load(path, allow_pickle=False) as data:
        return {
            "models": [str(value) for value in data["models"]],
            "scores": np.asarray(data["scores"], dtype=np.float64),
            "labels": np.asarray(data["labels"], dtype=np.int64),
            "sample_ids": [str(value) for value in data["sample_ids"]],
            "filetypes": [str(value) for value in data["filetypes"]],
            "dtypes": {key: data[key].dtype for key in data.keys()},
        }


def load_metadata(path):
    rows = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            rows[record["sha256"]] = record
    return rows


def pick_stratified(rows, limit, seed):
    """Deterministic (label, pe_type) proportional sample."""
    if limit <= 0 or limit >= len(rows):
        return list(rows)
    buckets = collections.defaultdict(list)
    for row in rows:
        buckets[(row["label_value"], row["pe_type"])].append(row)
    for key in buckets:
        buckets[key].sort(key=lambda row: digest([seed, row["sample_id"]]))
    total = len(rows)
    quota = {}
    remainders = []
    for key, bucket in buckets.items():
        exact = limit * len(bucket) / total
        quota[key] = int(exact)
        remainders.append((exact - int(exact), key))
    left = limit - sum(quota.values())
    remainders.sort(key=lambda item: (-item[0], item[1]))
    for _, key in remainders[:left]:
        quota[key] += 1
    picked = []
    for key in sorted(buckets):
        picked.extend(buckets[key][:quota[key]])
    picked.sort(key=lambda row: row["sample_id"])
    return picked


def command_plan(args):
    cache = load_npz(args.p10_npz)
    metadata = load_metadata(args.v9_metadata)
    wanted = cache["sample_ids"]
    rows = []
    skipped = collections.Counter()
    for index, sha in enumerate(wanted):
        record = metadata.get(sha)
        if record is None:
            skipped["missing_metadata"] += 1
            continue
        if record.get("path_status") != "verified":
            skipped["unverified_path"] += 1
            continue
        path = pathlib.Path(record.get("resolved_path") or "")
        if not path.is_file():
            skipped["missing_file"] += 1
            continue
        stat = path.stat()
        if int(record.get("size", -1)) != stat.st_size:
            skipped["size_mismatch"] += 1
            continue
        rows.append({
            "sample_id": sha,
            "sha256": sha,
            "split": args.role,
            "label": "malicious" if int(record["label"]) == 1 else "benign",
            "label_value": int(record["label"]),
            "pe_type": record.get("filetype"),
            "ssdeep": record.get("ssdeep", ""),
            "group_id": record.get("group_id"),
            "source_path": str(path),
            "size_bytes": stat.st_size,
            "mtime_ns": stat.st_mtime_ns,
        })
    if args.limit:
        rows = pick_stratified(rows, args.limit, args.seed)
    for row in rows:
        if row["pe_type"] not in ("dll32", "dll64", "exe32", "exe64"):
            raise ValueError("unexpected pe_type %r" % row["pe_type"])
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    strata = collections.Counter((row["label"], row["pe_type"]) for row in rows)
    summary = {
        "role": args.role,
        "p10_npz": str(args.p10_npz),
        "p10_rows": len(wanted),
        "planned_rows": len(rows),
        "skipped": dict(skipped),
        "strata": {"%s/%s" % key: value for key, value in sorted(strata.items())},
        "plan_sha256": file_sha(args.out),
        "seed": args.seed,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    atomic_json(args.out.with_suffix(".plan.json"), summary)
    return 0


# --------------------------------------------------------------------------- #
# extract
# --------------------------------------------------------------------------- #
def command_extract(args):
    import retrain_malgraph
    for package_path in args.package_path:
        resolved = str(pathlib.Path(package_path).resolve())
        if resolved not in sys.path:
            sys.path.insert(0, resolved)
    rows = [json.loads(line) for line in
            args.plan.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not rows:
        raise ValueError("empty plan")
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    contract = runtime_contract(args.analysis_timeout, args.hard_timeout)
    check_runtime_contract(contract)
    atomic_json(work / "graph_contract.json", contract)
    report_path = work / args.report_name
    done = {}
    if report_path.exists() and args.resume:
        previous = json.loads(report_path.read_text(encoding="utf-8"))
        if previous.get("contract") != contract:
            raise ValueError("graph contract changed; use a fresh work directory")
        done = {record["sample_id"]: record for record in previous.get("records", [])
                if record.get("status") == "ok"}
    pending = [row for row in rows if row["sample_id"] not in done]
    records = list(done.values())
    begin = time.time()
    total = len(rows)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(retrain_malgraph.extract_one, row, contract, work,
                                args.package_path, True): row for row in pending}
        for index, future in enumerate(concurrent.futures.as_completed(futures), 1):
            records.append(future.result())
            if index % 200 == 0 or index == len(pending):
                rate = index / max(time.time() - begin, 1e-6)
                print(json.dumps({
                    "stage": "graph_cache", "done": index, "requested": len(pending),
                    "total": total, "rate_per_s": round(rate, 2),
                    "eta_min": round((len(pending) - index) / max(rate, 1e-6) / 60.0, 1),
                }), flush=True)
    records.sort(key=lambda record: record["sample_id"])
    covered = sum(1 for record in records if record.get("status") == "ok")
    unknown = []
    reasons = collections.Counter()
    for record in records:
        if record.get("status") == "ok":
            continue
        why = failure_reason(record)
        if why is None:
            unknown.append({"sample_id": record["sample_id"],
                            "status": record.get("status"),
                            "error": record.get("error")})
        else:
            reasons[why] += 1
    report = {
        "contract": contract,
        "requested": len(rows),
        "covered": covered,
        "coverage": covered / len(rows) if rows else 0.0,
        "records": records,
        "failure_reasons": dict(reasons),
        "unknown_failures": unknown,
        "elapsed_seconds": round(time.time() - begin, 2),
        "role": rows[0]["split"],
    }
    atomic_json(report_path, report)
    print(json.dumps({k: v for k, v in report.items() if k != "records"},
                     ensure_ascii=False, indent=2))
    if unknown:
        print("[X] %d samples failed for an unclassified reason" % len(unknown))
        for item in unknown[:10]:
            print("   ", json.dumps(item, ensure_ascii=False))
        return 2
    return 0


# --------------------------------------------------------------------------- #
# score
# --------------------------------------------------------------------------- #
def command_score(args):
    import torch
    import retrain_malgraph
    work = args.work_dir.resolve()
    contract = json.loads((work / "graph_contract.json").read_text(encoding="utf-8"))
    check_runtime_contract(contract)
    report = json.loads((work / args.report_name).read_text(encoding="utf-8"))
    accepted = {record["sample_id"] for record in report["records"]
                if record.get("status") == "ok"}
    rows = [json.loads(line) for line in
            args.plan.read_text(encoding="utf-8").splitlines() if line.strip()]
    rows = [row for row in rows if row["sample_id"] in accepted]
    if not rows:
        raise ValueError("no scorable rows")
    device = torch.device(args.device)
    if args.device == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("requested CUDA unavailable")
    from models.MalGraph_2022.Vocabulary import Vocab
    vocab = Vocab(str(args.vocab), max_vocab_size=args.max_vocab)
    model = retrain_malgraph.model_for(vocab, device)
    checkpoint = torch.load(args.checkpoint, map_location=device, weights_only=True)
    if checkpoint.get("model_params") != retrain_malgraph.PARAMS:
        raise ValueError("checkpoint model parameters differ from the trainer")
    model.load_state_dict(checkpoint["model_state"], strict=True)
    scores = retrain_malgraph.score(model, rows, contract, work, device, args.batch_size)
    document = dict(
        schema="malgraph-bridge-scores-v1",
        role=rows[0]["split"],
        sample_ids=scores["sample_ids"],
        labels=scores["labels"],
        scores=scores["scores"],
        planned=len(rows),
        requested=report["requested"],
        coverage=report["coverage"],
        contract_fingerprint=contract["fingerprint"],
        checkpoint_sha256=file_sha(args.checkpoint),
        vocab_sha256=file_sha(args.vocab),
        checkpoint_epoch=checkpoint.get("epoch"),
        model_params=retrain_malgraph.PARAMS,
        scores_sha256=None,
    )
    atomic_json(args.out, document)
    document["scores_sha256"] = digest(document["scores"])
    atomic_json(args.out, document)
    print(json.dumps({k: v for k, v in document.items()
                      if k not in ("sample_ids", "labels", "scores")},
                     ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# merge
# --------------------------------------------------------------------------- #
def command_merge(args):
    cache = load_npz(args.p10_npz)
    document = json.loads(args.malgraph_scores.read_text(encoding="utf-8"))
    by_id = {sha: float(value) for sha, value in
             zip(document["sample_ids"], document["scores"])}
    keep = [index for index, sha in enumerate(cache["sample_ids"]) if sha in by_id]
    dropped = len(cache["sample_ids"]) - len(keep)
    if not keep:
        raise ValueError("no row of the p10 matrix carries a MalGraph score")
    index = np.asarray(keep, dtype=np.int64)
    scores = cache["scores"][index]
    labels = cache["labels"][index]
    ids = [cache["sample_ids"][i] for i in keep]
    filetypes = [cache["filetypes"][i] for i in keep]
    column = np.asarray([by_id[sha] for sha in ids], dtype=np.float64)
    if not np.isfinite(column).all() or (column < 0).any() or (column > 1).any():
        raise ValueError("MalGraph scores outside [0, 1]")
    models = list(cache["models"]) + [args.model_name]

    def save(path, matrix, names):
        path.parent.mkdir(parents=True, exist_ok=True)
        np.savez(path,
                 models=np.asarray(names),
                 scores=matrix.astype(np.float32),
                 labels=labels.astype(np.int8),
                 sample_ids=np.asarray(ids),
                 filetypes=np.asarray(filetypes))
        return path

    baseline = save(args.baseline_out, scores, cache["models"])
    merged = save(args.out, np.column_stack([scores, column]), models)
    strata = collections.Counter()
    for position, sha in enumerate(ids):
        strata["%d/%s" % (int(labels[position]), filetypes[position])] += 1
    report = {
        "p10_npz": str(args.p10_npz),
        "malgraph_scores": str(args.malgraph_scores),
        "rows_in": len(cache["sample_ids"]),
        "rows_kept": len(keep),
        "rows_dropped": dropped,
        "dropped_reason": "malgraph_abstention",
        "models_before": len(cache["models"]),
        "models_after": len(models),
        "added_model": args.model_name,
        "baseline_npz": str(baseline),
        "merged_npz": str(merged),
        "strata": dict(sorted(strata.items())),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    atomic_json(args.out.with_suffix(".merge.json"), report)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    plan = sub.add_parser("plan")
    plan.add_argument("--p10-npz", required=True, type=pathlib.Path)
    plan.add_argument("--v9-metadata", required=True, type=pathlib.Path)
    plan.add_argument("--role", required=True, choices=ROLES)
    plan.add_argument("--out", required=True, type=pathlib.Path)
    plan.add_argument("--limit", type=int, default=0)
    plan.add_argument("--seed", type=int, default=20261203)
    plan.set_defaults(func=command_plan)

    extract = sub.add_parser("extract")
    extract.add_argument("--plan", required=True, type=pathlib.Path)
    extract.add_argument("--work-dir", required=True, type=pathlib.Path)
    extract.add_argument("--package-path", action="append", default=[])
    extract.add_argument("--workers", type=int, default=16)
    extract.add_argument("--analysis-timeout", type=int, default=600)
    extract.add_argument("--hard-timeout", type=int, default=700)
    extract.add_argument("--report-name", default="bridge_cache_report.json")
    extract.add_argument("--resume", action="store_true")
    extract.set_defaults(func=command_extract)

    score = sub.add_parser("score")
    score.add_argument("--plan", required=True, type=pathlib.Path)
    score.add_argument("--work-dir", required=True, type=pathlib.Path)
    score.add_argument("--report-name", default="bridge_cache_report.json")
    score.add_argument("--checkpoint", required=True, type=pathlib.Path)
    score.add_argument("--vocab", required=True, type=pathlib.Path)
    score.add_argument("--max-vocab", type=int, default=1000)
    score.add_argument("--device", choices=["cuda", "cpu"], default="cuda")
    score.add_argument("--batch-size", type=int, default=64)
    score.add_argument("--out", required=True, type=pathlib.Path)
    score.set_defaults(func=command_score)

    merge = sub.add_parser("merge")
    merge.add_argument("--p10-npz", required=True, type=pathlib.Path)
    merge.add_argument("--malgraph-scores", required=True, type=pathlib.Path)
    merge.add_argument("--out", required=True, type=pathlib.Path)
    merge.add_argument("--baseline-out", required=True, type=pathlib.Path)
    merge.add_argument("--model-name", default="MalGraph")
    merge.set_defaults(func=command_merge)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
