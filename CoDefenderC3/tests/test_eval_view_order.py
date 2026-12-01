# -*- coding: utf-8 -*-
"""Regression test for the matrix file index used by the fast evaluation.

The published matrix numbers its view files (``v000.npy`` ...) by the frozen
contract order.  A training run that only covers a subset of the models
derives a different "first time this view appears" order, so the evaluation
used to read the wrong file for a view and fail the frozen shape check
(observed on the patience-5 subset run: ``V8_color``).

Run (no pytest needed):
    python tests/test_eval_view_order.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from train.evaluate_candidate_fast import identity_covers_views, identity_matches, view_file_index


def check(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


CONTRACT_ORDER = ["V10_metadata", "V1_byte", "V3_pe_struct", "V7_graph", "V8_color"]
MODEL_ORDER = ["V5_string", "V8_color", "V1_byte"]


def test_contract_order_wins():
    check(view_file_index("V8_color", CONTRACT_ORDER, MODEL_ORDER) == 4,
          "a view is looked up in the contract order, not the model order")
    check(view_file_index("V1_byte", CONTRACT_ORDER, MODEL_ORDER) == 1,
          "a second view resolves to its contract slot")


def test_fallback_without_an_identity():
    check(view_file_index("V8_color", None, MODEL_ORDER) == 1,
          "without an ordered_views record the local order is used")
    check(view_file_index("V8_color", [], MODEL_ORDER) == 1,
          "an empty record falls back to the local order")


def test_identity_matches_the_dataset_not_only_the_role():
    mini = {"split": "test", "members": [{"sample_id": "aa"}, {"sample_id": "bb"}]}
    full = {"split": "test", "members": [{"sample_id": sample} for sample in "abcd"]}
    expected = ["a", "b", "c", "d"]
    check(identity_matches(mini, "test", expected) is False,
          "a mini matrix of the same role is rejected")
    check(identity_matches(full, "test", expected) is True,
          "the matrix of the evaluated dataset is accepted")
    check(identity_matches(full, "train", expected) is False,
          "a matrix of another role is rejected")


def test_a_generation_must_carry_every_needed_view():
    narrow = {"split": "test", "ordered_views": ["V1_byte", "V8_color"]}
    wide = {"split": "test", "ordered_views": ["V1_byte", "V4_import", "V8_color"]}
    check(identity_covers_views(narrow, ["V1_byte"]) is True,
          "a narrow generation is enough for its own views")
    check(identity_covers_views(narrow, ["V4_import"]) is False,
          "a generation without the needed view is skipped")
    check(identity_covers_views(wide, ["V4_import", "V8_color"]) is True,
          "a generation that carries every view is accepted")


def main():
    test_contract_order_wins()
    test_fallback_without_an_identity()
    test_identity_matches_the_dataset_not_only_the_role()
    test_a_generation_must_carry_every_needed_view()
    print("all view order tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
