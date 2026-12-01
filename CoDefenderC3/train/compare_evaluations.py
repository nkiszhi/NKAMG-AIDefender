# -*- coding: utf-8 -*-
"""Compare two held-out evaluations of the same role.

Usage:
    python -B -X utf8 train/compare_evaluations.py before.json after.json
"""
import json
import sys


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2:
        print(__doc__)
        return 2
    before, after = load(argv[0]), load(argv[1])
    print("role: %s -> %s, samples: %s -> %s" % (before.get("role"), after.get("role"),
                                                  before.get("samples"), after.get("samples")))
    print("threshold: %s -> %s" % (before.get("threshold"), after.get("threshold")))
    print()
    print("%-26s %10s %10s %10s" % ("metric", "before", "after", "delta"))
    for key in ("auc", "f1", "accuracy", "recall", "fpr",
                "tpr_at_fpr_0.001", "tpr_at_fpr_0.0001"):
        old, new = before.get("overall", {}).get(key), after.get("overall", {}).get(key)
        if old is None or new is None:
            continue
        print("%-26s %10.4f %10.4f %+10.4f" % (key, old, new, new - old))
    print()
    print("%-22s %8s %8s %8s" % ("model", "auc_old", "auc_new", "delta"))
    old_models = before.get("per_model", {})
    new_models = after.get("per_model", {})
    rows = []
    for name in sorted(set(old_models) | set(new_models)):
        a = old_models.get(name, {}).get("auc")
        b = new_models.get(name, {}).get("auc")
        rows.append((name, a, b, (b - a) if (a is not None and b is not None) else None))
    for name, a, b, delta in sorted(rows, key=lambda r: (r[3] if r[3] is not None else -9)):
        print("%-22s %8s %8s %8s" % (name, "%.4f" % a if a is not None else "-",
                                       "%.4f" % b if b is not None else "-",
                                       "%+.4f" % delta if delta is not None else "-"))
    print()
    print("%-12s %8s %8s %8s %8s" % ("filetype", "auc_old", "auc_new", "fpr_old", "fpr_new"))
    old_groups = before.get("per_filetype", {})
    new_groups = after.get("per_filetype", {})
    for name in sorted(set(old_groups) | set(new_groups)):
        a = old_groups.get(name, {})
        b = new_groups.get(name, {})
        print("%-12s %8s %8s %8s %8s" % (
            name,
            "%.4f" % a["auc"] if a.get("auc") is not None else "-",
            "%.4f" % b["auc"] if b.get("auc") is not None else "-",
            "%.4f" % a["fpr"] if a.get("fpr") is not None else "-",
            "%.4f" % b["fpr"] if b.get("fpr") is not None else "-"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
