# -*- coding: utf-8 -*-
"""List the models that a longer early stopping patience actually improved.

The patience sweep trains the same models with a longer patience and then
compares the two held-out evaluations.  A model only counts as a winner when
its test AUC grew by a meaningful margin: a lower validation loss without a
better AUC means the extra epochs only made the model more overfitted.

The tool prints the winners as a comma separated list, so a shell script can
feed them straight into the next training arm.

Usage:
    python -B -X utf8 train/compare_patience_winners.py before.json after.json \
        --min-delta 0.005
"""
import argparse
import json
from pathlib import Path
import sys


def winners(before, after, min_delta):
    """Return the models whose test AUC grew by at least ``min_delta``."""
    old = before.get("per_model", {})
    new = after.get("per_model", {})
    rows = []
    for name in sorted(set(old) & set(new)):
        a = old[name].get("auc")
        b = new[name].get("auc")
        if a is None or b is None:
            continue
        rows.append({"model": name, "auc_before": a, "auc_after": b, "delta": b - a})
    return [row for row in rows if row["delta"] >= min_delta], rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--min-delta", type=float, default=0.005)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    before = json.loads(args.before.read_text(encoding="utf-8"))
    after = json.loads(args.after.read_text(encoding="utf-8"))
    best, rows = winners(before, after, args.min_delta)
    # The table goes to stderr so stdout carries only the comma separated list
    # a shell script can pass straight to ``train_all.py --models``.
    for row in sorted(rows, key=lambda r: r["delta"], reverse=True):
        print("%-22s %8.4f %8.4f %+8.4f %s" % (
            row["model"], row["auc_before"], row["auc_after"], row["delta"],
            "winner" if row in best else ""), file=sys.stderr)
    print("", file=sys.stderr)
    print("min delta: %+.4f, winners: %d" % (args.min_delta, len(best)), file=sys.stderr)
    if args.json_out:
        args.json_out.write_text(json.dumps({
            "min_delta": args.min_delta,
            "winners": [row["model"] for row in best],
            "rows": rows,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
    print(",".join(row["model"] for row in best))
    return 0


if __name__ == "__main__":
    sys.exit(main())
