# -*- coding: utf-8 -*-
"""Pick the models worth re-training with a longer early stopping patience.

The patience sweep only pays off for the models whose early stop was caused
by the patience counter and not by a converged loss.  A run that recorded the
per-epoch validation curve (``retrain_training`` stores it in
``progress.json``) allows that decision to be made from the artefacts:

* ``best_epoch`` well inside the epoch budget means the model was still
  improving when it stopped, so the patience counter was the binding
  constraint;
* ``best_epoch == 0`` means the first epoch was already the best one, i.e.
  the model overfits immediately and a longer patience only adds epochs
  without a new optimum;
* the verdict of ``analyze_training_history`` ("plateau", "truncated" or
  "drifted") refines the decision.

The tool prints the selected model names as a comma separated list so a shell
script can pass them straight to ``train_all.py --models``.

Usage:
    python -B -X utf8 train/select_patience_candidates.py \
        --run-dir /home/zeh/runs --run-id 2026-full-gpu-v2 --max-models 8
"""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from analyze_training_history import verdict as curve_verdict  # noqa: E402


def read_progress(run_dir, run_id):
    """Accept the run layout, a run directory and a plain progress file."""
    candidates = [
        Path(run_dir) / run_id / "progress.json",
        Path(run_dir) / run_id,
        Path(run_dir) / "progress.json",
        Path(run_dir) / (run_id + ".json"),
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError("no progress file for run %s under %s" % (run_id, run_dir))


def describe(models):
    """Return one record per model with the numbers the selection uses."""
    rows = []
    for name, entry in models.items():
        info = entry.get("info", {}) or {}
        history = info.get("history") or []
        best_epoch = info.get("best_epoch")
        best_val = info.get("best_val")
        epochs_run = info.get("epochs_run")
        patience = info.get("patience") or 0
        text, gap = curve_verdict(history, patience) if history else ("no history", None)
        rows.append({
            "model": name,
            "status": entry.get("status"),
            "best_epoch": best_epoch,
            "epochs_run": epochs_run,
            "best_val": best_val,
            "patience": patience,
            "verdict": text,
            "gap": gap,
            "history_len": len(history),
        })
    return rows


def select(rows, min_best_epoch=2, max_models=8, always=()):
    """Rank the models by how likely the patience counter was the limit."""
    usable = [r for r in rows if r["status"] == "ok" and r["best_epoch"] is not None]
    wanted = []
    for name in always:
        if any(r["model"] == name for r in usable) and name not in wanted:
            wanted.append(name)
    ranked = sorted(usable, key=lambda r: (-(r["best_epoch"] or 0), r["model"]))
    for row in ranked:
        if row["model"] in wanted:
            continue
        if (row["best_epoch"] or 0) >= min_best_epoch:
            wanted.append(row["model"])
    if max_models and len(wanted) > max_models:
        keep = wanted[:max_models]
        for name in always:
            if name in wanted and name not in keep:
                keep[-1] = name
        wanted = keep
    return wanted


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--min-best-epoch", type=int, default=2,
                        help="a model is a candidate when its best epoch is at least this far in")
    parser.add_argument("--max-models", type=int, default=8)
    parser.add_argument("--always", default="",
                        help="comma separated models that are always kept (the control group)")
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    progress = json.loads(read_progress(args.run_dir, args.run_id).read_text(encoding="utf-8"))
    rows = describe(progress.get("models", {}))
    always = [name.strip() for name in args.always.split(",") if name.strip()]
    chosen = select(rows, args.min_best_epoch, args.max_models, always)

    header = "%-22s %8s %8s %10s  %s" % ("model", "best", "ran", "best_val", "verdict")
    print(header, file=sys.stderr)
    for row in sorted(rows, key=lambda r: (-(r["best_epoch"] or 0), r["model"])):
        print("%-22s %8s %8s %10s  %s" % (
            row["model"], row["best_epoch"], row["epochs_run"],
            "%.4f" % row["best_val"] if row["best_val"] is not None else "-",
            row["verdict"]), file=sys.stderr)
    print("", file=sys.stderr)
    print("selected (%d): %s" % (len(chosen), ", ".join(chosen)), file=sys.stderr)
    if args.json_out:
        args.json_out.write_text(json.dumps({
            "run_id": args.run_id,
            "min_best_epoch": args.min_best_epoch,
            "max_models": args.max_models,
            "always": always,
            "selected": chosen,
            "rows": rows,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(",".join(chosen))
    return 0


if __name__ == "__main__":
    sys.exit(main())
