# -*- coding: utf-8 -*-
"""Read the per-epoch validation curves of a training run and judge the patience.

With ``patience`` epochs the runner stops after that many epochs without a
better validation loss.  The question this tool answers is whether the stop was
a plateau (the loss had already converged and a longer patience would not have
helped) or a truncation (the loss was still moving, so a longer patience would
have trained longer).

For every model it reports

* the best epoch and the best validation loss,
* the loss at the last epoch and how far it is from the best,
* whether the last three epochs still showed a downward trend,
* the verdict: plateau (patience was not the limit) or truncated (patience was).

Usage:
    python -B -X utf8 train/analyze_training_history.py --run-dir /runs/2026-full-gpu-v2
"""
import argparse
import json
from pathlib import Path
import sys


def verdict(history, patience):
    if not history:
        return "no history", None
    best = min(entry["val_loss"] for entry in history)
    last = history[-1]["val_loss"]
    tail = history[-patience:] if patience > 0 else history[-1:]
    improving = 0
    for entry in tail:
        if entry.get("improved"):
            improving += 1
    gap = (last - best) / abs(best) if best else float("inf")
    if improving >= max(1, len(tail) // 2):
        return "truncated: the loss was still improving at the stop", gap
    if gap <= 0.02:
        return "plateau: the loss was already at its best", gap
    return "drifted: the loss moved away from the best", gap


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run-dir", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--patience", type=int, default=0,
                        help="override the patience used in the run (0 = read it)")
    args = parser.parse_args(argv)

    run_dir = (args.run_dir / args.run_id).resolve()
    progress = json.loads((run_dir / "progress.json").read_text(encoding="utf-8"))
    models = progress.get("models", {})
    print("%-22s %5s %5s %10s %10s %9s  %s" % (
        "model", "best", "ran", "best_loss", "last_loss", "gap", "verdict"))
    counts = {"plateau": 0, "truncated": 0, "drifted": 0, "no history": 0}
    for name in sorted(models):
        info = models[name].get("info", {})
        history = info.get("history") or []
        patience = args.patience or info.get("patience") or 0
        if not history:
            counts["no history"] += 1
            print("%-22s %5s %5s %10s %10s %9s  %s" % (
                name, info.get("best_epoch"), info.get("epochs_run"),
                "%.4f" % info["best_val"] if info.get("best_val") is not None else "-",
                "-", "-", "no per-epoch history in this run"))
            continue
        best = min(entry["val_loss"] for entry in history)
        last = history[-1]["val_loss"]
        text, gap = verdict(history, patience)
        key = text.split(":")[0]
        counts[key] = counts.get(key, 0) + 1
        print("%-22s %5s %5s %10.4f %10.4f %8.2f%%  %s" % (
            name, info.get("best_epoch"), info.get("epochs_run"), best, last,
            100.0 * gap if gap is not None else float("nan"), text))
    print()
    print("verdict counts: %s" % counts)
    used = {(m.get("info", {}) or {}).get("patience") for m in models.values()}
    print("patience in this run: %s" % sorted(value for value in used if value is not None))
    return 0


if __name__ == "__main__":
    sys.exit(main())
