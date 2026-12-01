# p10 training tree (implementation revision 4ce2ab49...)

This branch is the exact inference/training source tree that produced
`2026-full-gpu-v2-p10full/trained_models.pkl`.

- `input_contract.implementation_revision` = `4ce2ab49313df0294f1b0570e7e17b62aa0c2b61fe5a8add1fd771b065f1616e`
- The digest covers these eight files:
  `models/input_contract.py`, `models/contract_serialization.py`, `models/ensemble.py`,
  `engine/prediction_policy.py`, `engine/feature_contract.py`, `engine/app.py`,
  `engine/contract_pipeline.py`, `engine/staged_scan.py`
- Verify:

```bash
python - <<'PY'
import hashlib, json
files = ["models/input_contract.py", "models/contract_serialization.py", "models/ensemble.py",
         "engine/prediction_policy.py", "engine/feature_contract.py", "engine/app.py",
         "engine/contract_pipeline.py", "engine/staged_scan.py"]
h = {name: hashlib.sha256(open("CoDefenderC3/" + name, "rb").read()).hexdigest() for name in files}
raw = json.dumps(h, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
print(hashlib.sha256(raw).hexdigest())
PY
```

## Running the p10 weights

The original bundle is a `retrain-training-artifact-v2` (input contract + decision
policy + 32 state dicts).  Two supported paths:

1. **Current main (recommended for serving)**: republish the bundle for the
   current implementation revision, then start the engine.  The weights are
   untouched; only the pinned revision is rewritten.

   ```bash
   git checkout main
   cd CoDefenderC3
   python -B -X utf8 train/republish_runtime_bundle.py \
       --bundle /path/trained_models.pkl --out /path/trained_models_runtime.pkl
   CODEFENDER_MODEL_PATH=/path/trained_models_runtime.pkl \
   CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1 \
   CODEFENDER_ALLOW_RUNTIME_MISMATCH=1 \
   python -m uvicorn engine.app:app --host 0.0.0.0 --port 8000
   ```

2. **This tag (exact training-time tree)**: use the bundled training tools to
   score/evaluate the artifact exactly as the 2026 run did
   (`train/evaluate_candidate_fast.py`, `train/fusion_lab.py`).

The serving image `codefender-c3:smda-p10` already ships the runtime bundle and
the fusion policy (`/app/p10/trained_models_runtime.pkl`,
`/app/p10/fusion_policy.json`).
