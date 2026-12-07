# p10 权重与代码版本对照

| 权重文件 | `implementation_revision` | 配套代码 |
|---|---|---|
| `2026-full-gpu-v2-p10full/trained_models.pkl`（原始训练产物） | `4ce2ab49313df0294f1b0570e7e17b62aa0c2b61fe5a8add1fd771b065f1616e` | **tag `p10-training-tree-4ce2ab49`**（训练时的完整推理树） |
| `published_model/trained_models_runtime.pkl`（33 模型：32 视图 + MalGraph，为当前代码重发布） | `dfaa9c60bb0d3c0a2828c362407839adc0cb336aa30ea1311205a63233d82523` | **main `46095c1`**（含双重标准化修复、MalGraph 权重加载与取图修复、fast 通道特征校验修复、DecisionThreshold 上报修复、P0 阈值覆盖） |

`implementation_revision` 是以下 8 个文件的 sha256 摘要：

```
models/input_contract.py  models/contract_serialization.py  models/ensemble.py
engine/prediction_policy.py  engine/feature_contract.py  engine/app.py
engine/contract_pipeline.py  engine/staged_scan.py
```

## 直接运行原始 p10 权重

1. **推荐：用当前 main 重发布**（权重不变，只把 revision 改成当前代码的）：

   ```bash
   python -B -X utf8 CoDefenderC3/train/republish_runtime_bundle.py \
       --bundle /path/trained_models.pkl --out /path/trained_models_runtime.pkl
   CODEFENDER_MODEL_PATH=/path/trained_models_runtime.pkl \
   CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1 \
   CODEFENDER_ALLOW_RUNTIME_MISMATCH=1 \
   python -m uvicorn engine.app:app --host 0.0.0.0 --port 8000
   ```

2. **复现训练时的推理**：`git checkout p10-training-tree-4ce2ab49`，
   使用该树内的 `train/evaluate_candidate_fast.py` / `train/fusion_lab.py`。

## 镜像

`codefender-c3:smda-p10-main5`（当前交付）已内置 `/app/published_model/trained_models_runtime.pkl`（33 模型）、
`/app/published_model/fusion_policy.json`、`/app/published_model/malgraph/` 与 `fusion_tiers/`，
默认加载 p10 + MalGraph + top-3 融合。旧的 `codefender-c3:smda-p10` 是 32 模型版。

## 当前发布版本（published_model/）

`published_model/trained_models_runtime.pkl` 是为**当前工作区源码**重发布的版本，
`implementation_revision = dfaa9c60bb0d3c0a2828c362407839adc0cb336aa30ea1311205a63233d82523`（main `46095c1`）。
只要上表 8 个源码文件任一变化，就必须用构建镜像的同一份源码重新发布，
否则 `/reload-model` 会报 revision mismatch。配套 `fusion_policy.json` 指纹
`d71a34000713f991d63fb75b898c0eb5c5cb5a7ca3fcf958b253a4dba8f474ae`（33 模型），
两文件必须同目录、成对替换。每次发布的元信息见 `published_model/manifest.json`。
