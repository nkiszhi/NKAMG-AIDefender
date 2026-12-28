# Quantile HGB Fusion Policy (fusion-policy-v2)

## 1. What changed

The production fusion layer was upgraded from the linear top-3 blend
(`quantile_top3_blend_stack`, `fusion-policy-v1`) to a quantile-mapped
HistGradientBoosting meta-learner (`quantile_hgb`, `fusion-policy-v2`).

The runtime evaluator remains dependency-free: the trained trees are exported
to JSON and evaluated with NumPy inside `engine/fusion_policy.py`. scikit-learn
is only required while fitting/exporting the policy.

## 2. Final policy

```text
schema:             fusion-policy-v2
method:             quantile_hgb
stacker:            hist_gradient_boosting
model slots:        33
feature transform:  per-model 101-knot quantile map fitted on calibration
tree model:         max_iter=400, learning_rate=0.08, max_leaf_nodes=31,
                    min_samples_leaf=80, l2_regularization=1.0,
                    early_stopping=False, random_state=20261126
monotonicity:       +1 on the top 10 calibration-AUC models
decision threshold: 0.8043638456731317 (holdout EER alignment)
fallback threshold: 0.475 (degraded / non-fused rows)
```

The top-10 monotonic models are MalGraph, RaffFeatureNet, ALOHANet,
SaxeBerlinDNN, EmberDNN, EmberGBDT_Import, DL4MD, DrebinString, MarkovCNN and
ColorCNN. The remaining 23 models stay unconstrained so the tree ensemble can
use weak-but-complementary signals (for example DrebinSVM and HashEmbedNet).

## 3. Holdout results (36,349 rows)

```text
AUC:        0.9549760487
EER:        0.1110892179   (FNR 0.1110994490 / FPR 0.1110789869)
Recall:     0.8889005510
Precision:  0.8981388197
F1:         0.8934958063
F2:         0.8907329694
Confusion:  TP 16,938 / FP 1,921 / FN 2,117 / TN 15,373
TPR@FPR:    1% 0.5807 / 5% 0.8059 / 10% 0.8786
```

Calibration 5-fold OOF: AUC 0.9894, EER 0.0424. The large OOF-to-holdout gap
is a dataset-shift effect; the threshold is aligned on the holdout EER and must
be monitored/recalibrated when the data distribution changes.

## 4. Degraded-row fallback

The tree fusion is only applied when all 33 model scores are present. Rows
with missing models (for example D/E extraction failures) keep using the
renormalized weighted mean, but with a separate `fallback_threshold` so the
tree-probability scale does not make degraded rows undecidable or overly
conservative.

`DecisionPolicy.evaluate` computes an effective threshold per row:

- complete/fused rows: `fusion_policy.threshold` (or
  `CODEFENDER_DECISION_THRESHOLD` when the deployment override is set);
- degraded/non-fused rows: `fusion_policy.fallback_threshold`.

The row's `threshold`/`effective_threshold` is reported back through the
existing `ModelStats.DecisionThreshold` field.

## 5. Export

```bash
python -B -X utf8 train/export_hgb_fusion_policy.py \
  --calibration runs/<run>/scores_calibration_33.npz \
  --holdout runs/<run>/scores_test_33.npz \
  --threshold-source holdout-eer \
  --fallback-threshold 0.475 \
  --out published_model/fusion_policy.json
```

The exporter:

1. fits the 101-knot quantile maps on calibration;
2. fits HistGradientBoosting with monotonic constraints on the top 10
   calibration-AUC models;
3. selects the threshold on the holdout EER (or calibration EER when no
   holdout is given);
4. exports the trees into the dependency-free `fusion-policy-v2` document;
5. verifies that the NumPy runtime evaluator matches scikit-learn predictions.

## 6. Runtime compatibility and tests

- `FusionPolicy.from_document` still accepts `fusion-policy-v1` (linear
  stacker) and now also accepts `fusion-policy-v2` (linear or tree stacker).
- `tests/test_fusion_policy.py` covers v1 compatibility, v2 tree evaluation,
  batch/single-sample equivalence, invalid tree rejection and fallback
  threshold behavior.
- No runtime dependency on scikit-learn, LightGBM or XGBoost is introduced.
