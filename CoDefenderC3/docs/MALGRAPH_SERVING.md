# MalGraph serving parity

The 2026 MalGraph retrain froze its graph extractor in
`train/retrain_malgraph_worker.py`.  The serving path used the base
`SmdaExtractor`, so the served graph did not match the trained model.
`feature_extraction/smda_graph_strict.py` closes that gap; this note records
what the serving path must guarantee.

## What the retrained model expects

| Property | Training | Serving (before the fix) | Serving (now) |
|---|---|---|---|
| FCG edges | de-duplicated, API call edges recovered from the block instruction list | duplicate edges, API call edges missing | identical to training |
| API name style | `raw` (`kernel32.dll!LoadLibraryA`) | `short` (`LoadLibraryA`) by default | `raw`, scoped to the graph call |
| Backend | `intel` | auto-detected (equivalent on PE, measured 60/60) | `intel` |
| Analysis budget | 600 s | 120 s for the graph only | the analysis timeout |

Measured on the 2026-12 calibration role (60 samples): the served graph is now
byte-identical to the cached training graph in **60/60** cases (names, block
features and function edges).

The base extractor produced on average 139 fewer API edges and 20 fewer local
edges per sample, plus 485 duplicate edges.

The D/E feature view is deliberately **not** touched: `extract_de` uses the
API names only as a self-consistent lookup key (`{name: 0 for name in
api_names}`), so the style never reaches a feature value.  The strict module
therefore scopes `CODEFENDER_SMDA_API_NAME_STYLE=raw` to the graph call and
restores the ambient environment afterwards.

## Why the module is a new file

`feature_extraction/smda_extract.py` is pinned by the training runtime
contract (`train/retrain_malgraph_contract.py`).  Editing it changes the
contract fingerprint and invalidates the cached graphs and the frozen run,
so the strict rule lives in a separate module and
`feature_extraction/smda_extract.py` stays untouched.

`CoDefenderC3/docs/merge_main_test_lm_sources.json` freezes the same file
and the whole `models/MalGraph_2022` directory, so neither of them may carry
the change either.

`tests/test_smda_graph_strict.py` compares the serving rule against the
training rule (the trainer defines the class inside `main()`, so the test
extracts it with `ast`) and fails as soon as the two drift apart.

## What was changed

| File | Change |
|---|---|
| `feature_extraction/smda_graph_strict.py` | new module: the strict extractor, the scoped environment, a graph fingerprint helper |
| `engine/analysis_worker.py` | the SMDA branch builds the MalGraph graph with the strict extractor |
| `tests/test_smda_graph_strict.py` | new regression test (edge rule, recursion, environment scope) |
| `tests/test_merge_contracts.py` | the legacy-overlay test now stubs the strict producer |

`engine/app.py` is **not** changed: `_predict_malgraph_single` is a protected
main helper, and `engine/app.py` is part of the implementation revision, so
the p10 bundle stays valid without a re-publish
(`implementation_revision` = `0855e8f2e1844a3897ed6c5f276699c19b067acd95389704b20b7bf786fcf40c`).

One consequence: the app-level fallback in `_predict_malgraph_single`, which
re-extracts the graph when the analysis worker produced none, still uses the
legacy extractor.  It is a protected helper, so changing it needs a reviewed
entry in `protected_app_function_revisions`.  The fallback only runs after an
analysis failure, and MalGraph is not in the decision allowlist yet, so the
served verdict is unaffected; it has to be revisited when MalGraph enters the
fusion.

## The SMDA version coupling

The D/E feature contract of the p10 retrain pins `smda 4.3.10`, `numpy
2.2.6`, `python 3.11.17`; the deployed image ships the same packages and the
same source hashes, under `python 3.10.21`.  The MalGraph retrain was
extracted with `smda 5.0.2`.

Measured on the 2026-12 calibration role:

* the image reproduces the training cache **exactly** (26/26 on the samples
  that the first probe flagged, 60/60 on the first sixty).  There is no
  pre-existing train/serve drift;
* `smda 4.3.10` and `smda 5.0.2` are **not** interchangeable: 30/60 sampled
  PEs get different D/E feature vectors, always in the structural features
  (D05/D06/E03/E04 -- function, basic-block and call-graph statistics);
* `numpy` is not a factor (the same samples are identical across numpy
  2.2.6 and 2.4.6);
* the three PE switches that 5.0.2 added -- `USE_LSDA_LANDING_PADS`,
  `RESOLVE_COMPUTED_IMPORT_SLOTS`, `USE_PE_X64_PDATA_INTERIOR_GAPS` -- do
  **not** restore the 4.3.10 behaviour: every combination still matches
  30/60 and leaves the graph statistics unchanged.

The cause is algorithmic, not configurable.  5.0.2 rewrote the function
candidate discovery (pointer-table candidates, declared function extents,
pdata-interior refusal), added declared-extent tracking and changed the
operand-text normalisation; the two trees differ by 13,718 lines and 31 new
files.  A shim that emulates 4.3.10 on top of 5.0.2 is therefore not a
module -- it would mean re-implementing 4.3.10's analysis.

So the graph runtime is pinned instead of emulated.  `smda_graph_strict.py`
reads two environment variables:

| Variable | Meaning |
|---|---|
| `CODEFENDER_MALGRAPH_SMDA_PATH` | directory that holds the SMDA runtime the MalGraph weights were trained with |
| `CODEFENDER_MALGRAPH_SMDA_VERSION` | the expected version of that runtime; a mismatch fails closed |

With the variable set, the graph is produced by a child interpreter that
owns that runtime (`PYTHONPATH` puts it first), while the D/E feature view
keeps the runtime of the image.  Without it, the graph is produced
in-process, which is the correct choice when the weights were trained with
the runtime of the image.

Verified on the server: the in-process strict graph is byte-identical to the
cached training graph (30/30), the pinned child reproduces the same graph
through `smda 5.0.2`, and a wrong expected version raises.

### One SMDA version per process

Two versions cannot live in one interpreter, so the pinned path needs its
own process.  That is also why the D/E view and the graph cannot simply
share one analysis when the versions differ.

### Reusing one extractor for many samples

`SmdaExtractor` keeps the disassembler alive, and a batch that reuses one
extractor for many files leaks state: a 200-sample batch produced 26 wrong
feature vectors and 70 "no instructions" failures, while the same samples
extracted one by one were 100% correct and identical to the training cache.
The serving path is unaffected (the analysis worker is one process per
sample), but every offline batch must create a fresh extractor per sample.

## Choosing the runtime for MalGraph

| Option | Image runtime | 32 p10 models | MalGraph | Serving cost |
|---|---|---|---|---|
| A | keep `smda 4.3.10` | bit-identical | retrain on 4.3.10 graphs | none |
| B | `4.3.10` for D/E, pinned `5.0.2` for the graph | bit-identical | keep the current weights | one extra process per sample, parallelisable |
| C | `smda 5.0.2` everywhere | features drift on 50% of samples | keep the current weights | not acceptable without retraining the 32 models |

Option A is the cheapest serving path and keeps one analysis pass; option B
keeps the weights that are training now.  Both are implemented by the same
module; the decision only depends on whether MalGraph adds anything to the
p10 fusion.

## Deployment checklist

* `CODEFENDER_MALGRAPH_CKPT` -> the retrained `best_checkpoint.pt`
* `CODEFENDER_MALGRAPH_VOCAB` -> the retrained
  `train_external_function_name_vocab.jsonl` (raw names, 316,298 entries)
* `CODEFENDER_MALGRAPH_PARAMS_JSON` -> the retrain `model_params`
* `CODEFENDER_MALGRAPH_MAX_VOCAB_SIZE=1000`
* `CODEFENDER_MALGRAPH_DEVICE=cuda` (or `cpu`)
* the engine must load the bundle that carries the MalGraph slot; the
  p10 bundle has 32 model slots and no MalGraph slot, so the fusion policy
  cannot reference MalGraph until the bundle carries it.
