# -*- coding: utf-8 -*-
"""Regression test for the early stopping patience sweep helpers.

The 2026 retrain stopped every neural model at ``best_epoch + 4`` with
``patience=3``.  To find out whether that counter truncated the training,
the runner now stores the per-epoch validation curve and
``select_patience_candidates.py`` picks the models worth re-training with a
longer patience.

Run (no pytest needed):
    python tests/test_patience_sweep.py
"""
import json
import io
import os
import sys
import tempfile
from contextlib import redirect_stdout, redirect_stderr

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from train.analyze_training_history import verdict
from train.compare_patience_winners import winners
from train.select_patience_candidates import describe, read_progress, select


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def curve(values, improved):
    return [{"epoch": index, "val_loss": value, "improved": flag}
            for index, (value, flag) in enumerate(zip(values, improved))]


def model(best_epoch, best_val=0.5, history=None):
    return {
        "status": "ok",
        "info": {
            "best_epoch": best_epoch,
            "best_val": best_val,
            "epochs_run": (best_epoch or 0) + 4,
            "patience": 3,
            "history": history or [],
        },
    }


def test_describe_reads_the_curve():
    rows = describe({"Alpha": model(2, history=curve([0.9, 0.5, 0.6, 0.7, 0.8],
                                                      [True, True, False, False, False]))})
    row = rows[0]
    check(row["best_epoch"] == 2, "the best epoch is read from the run")
    check(row["history_len"] == 5, "the per-epoch curve is read from the run")
    check(row["verdict"].startswith("drifted"), "a tail that walks away is a drift")


def test_verdict_detects_a_plateau():
    text, gap = verdict(curve([0.9, 0.5, 0.505, 0.51, 0.508],
                               [True, True, False, False, False]), 3)
    check(text.startswith("plateau"), "a tail that stays at the best is a plateau")
    check(gap is not None and gap <= 0.02, "the gap to the best loss is small")


def test_verdict_detects_a_truncation():
    text, gap = verdict(curve([0.9, 0.8, 0.7, 0.6, 0.5],
                               [True, True, True, True, True]), 3)
    check(text.startswith("truncated"), "a tail that keeps improving is a truncation")
    check(gap is not None and gap >= 0, "the gap to the best loss is reported")


def test_select_keeps_the_deep_and_the_always_list():
    models = {
        "Deep": model(9),
        "Mid": model(3),
        "Shallow": model(0),
        "Control": model(0),
    }
    rows = describe(models)
    chosen = select(rows, min_best_epoch=2, max_models=2, always=("Control",))
    check("Deep" in chosen, "the model with the deepest best epoch is selected")
    check("Mid" not in chosen, "the cap keeps the list short")
    check("Control" in chosen, "the control group is always kept")


def test_select_caps_the_list():
    models = {"A": model(9), "B": model(8), "C": model(7), "D": model(6)}
    chosen = select(describe(models), min_best_epoch=2, max_models=2)
    check(chosen == ["A", "B"], "the cap keeps the deepest models")


def test_read_progress_accepts_both_layouts():
    payload = {"models": {"Alpha": model(1)}}
    with tempfile.TemporaryDirectory() as folder:
        run = os.path.join(folder, "run-id")
        os.makedirs(run)
        with open(os.path.join(run, "progress.json"), "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        check(read_progress(folder, "run-id").name == "progress.json",
              "the run layout is found")
        flat = os.path.join(folder, "flat.json")
        with open(flat, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
        check(read_progress(folder, "flat").name == "flat.json",
              "a plain progress file is found")


def test_winners_only_counts_a_real_gain():
    before = {"per_model": {"A": {"auc": 0.80}, "B": {"auc": 0.70},
                             "C": {"auc": 0.60}}}
    after = {"per_model": {"A": {"auc": 0.83}, "B": {"auc": 0.699},
                            "C": {"auc": 0.50}}}
    best, rows = winners(before, after, 0.005)
    check(len(rows) == 3, "every common model is reported")
    check([row["model"] for row in best] == ["A"], "only the real gain is a winner")
    check(abs(best[0]["delta"] - 0.03) < 1e-9, "the delta is reported")


def test_winners_stdout_is_only_the_shell_list():
    from train import compare_patience_winners
    with tempfile.TemporaryDirectory() as folder:
        before = os.path.join(folder, "before.json")
        after = os.path.join(folder, "after.json")
        json.dump({"per_model": {"A": {"auc": 0.80}, "B": {"auc": 0.70}}},
                  open(before, "w", encoding="utf-8"))
        json.dump({"per_model": {"A": {"auc": 0.83}, "B": {"auc": 0.699}}},
                  open(after, "w", encoding="utf-8"))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = compare_patience_winners.main([before, after, "--min-delta", "0.005"])
        check(code == 0, "the comparison exits cleanly")
        check(out.getvalue().strip() == "A",
              "stdout carries only the comma separated model list")
        check("winner" in err.getvalue(), "the table goes to stderr")


def main():
    test_describe_reads_the_curve()
    test_verdict_detects_a_truncation()
    test_verdict_detects_a_plateau()
    test_select_keeps_the_deep_and_the_always_list()
    test_select_caps_the_list()
    test_read_progress_accepts_both_layouts()
    test_winners_only_counts_a_real_gain()
    test_winners_stdout_is_only_the_shell_list()
    print("all patience sweep tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
