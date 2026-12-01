# -*- coding: utf-8 -*-
"""Split a score cache into two stratified halves (label x filetype).

The fusion rules are chosen against a held-out half so the reported number is
not the same sample that picked the winner.  The split is stratified on the
label and the file type so both halves keep the class and type mix.

Usage:
    python -B -X utf8 train/split_score_cache.py \
        --cache runs/<run>/scores_test.npz \
        --out-a runs/<run>/scores_test_a.npz \
        --out-b runs/<run>/scores_test_b.npz --seed 20261126
"""
import argparse
from collections import defaultdict
from pathlib import Path
import sys

import numpy as np


def split(cache, fraction, seed):
    rng = np.random.default_rng(seed)
    strata = defaultdict(list)
    for index, (label, filetype) in enumerate(zip(cache["labels"], cache["filetypes"])):
        strata[(int(label), str(filetype))].append(index)
    first, second = [], []
    for key in sorted(strata):
        indexes = np.asarray(strata[key], dtype=np.int64)
        rng.shuffle(indexes)
        cut = int(round(fraction * len(indexes)))
        first.extend(indexes[:cut].tolist())
        second.extend(indexes[cut:].tolist())
    return np.asarray(sorted(first), dtype=np.int64), np.asarray(sorted(second), dtype=np.int64)


def take(cache, indexes):
    return dict(cache,
                scores=cache["scores"][indexes],
                labels=cache["labels"][indexes],
                sample_ids=[cache["sample_ids"][index] for index in indexes],
                filetypes=[cache["filetypes"][index] for index in indexes])


def save(path, cache):
    np.savez_compressed(
        path,
        models=np.asarray(cache["models"], dtype=np.str_),
        scores=np.asarray(cache["scores"], dtype=np.float32),
        labels=np.asarray(cache["labels"], dtype=np.int8),
        sample_ids=np.asarray(cache["sample_ids"], dtype=np.str_),
        filetypes=np.asarray(cache["filetypes"], dtype=np.str_),
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--out-a", required=True, type=Path)
    parser.add_argument("--out-b", required=True, type=Path)
    parser.add_argument("--fraction", type=float, default=0.5)
    parser.add_argument("--seed", type=int, default=20261126)
    args = parser.parse_args(argv)

    with np.load(args.cache, allow_pickle=False) as data:
        cache = {
            "models": [str(value) for value in data["models"]],
            "scores": np.asarray(data["scores"], dtype=np.float64),
            "labels": np.asarray(data["labels"], dtype=np.int64),
            "sample_ids": [str(value) for value in data["sample_ids"]],
            "filetypes": [str(value) for value in data["filetypes"]],
        }
    first, second = split(cache, args.fraction, args.seed)
    if len(first) == 0 or len(second) == 0:
        raise SystemExit("[X] the split is empty")
    save(args.out_a, take(cache, first))
    save(args.out_b, take(cache, second))
    print("a: %d rows (%d positive), b: %d rows (%d positive)" % (
        len(first), int(cache["labels"][first].sum()),
        len(second), int(cache["labels"][second].sum())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
