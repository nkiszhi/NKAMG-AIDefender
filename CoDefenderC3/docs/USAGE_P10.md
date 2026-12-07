# p10 模型 + top-3 融合：使用说明

当前最新部署是 **p10full 重训产物（33 模型：32 视图 + MalGraph）+ top-3 分位数融合**，不是旧的 33 模型 `ensemble.pkl`。
权重与代码版本的对应关系见 [P10_WEIGHTS.md](P10_WEIGHTS.md)。

## 1. 组成

| 文件 | 作用 |
|---|---|
| `trained_models_runtime.pkl` | 33 个模型的 state dict（32 视图 + MalGraph special 槽位）+ input contract（含 5 个视角的标准化器）+ decision policy |
| `fusion_policy.json` | `fusion-policy-v1`：33×101 分位节点、top-3 = EmberDNN / SaxeBerlinDNN / MarkovCNN、堆叠器系数、阈值 0.901152（**生产判决不用它**，见第 4 节） |
| `fusion_tiers/` | 按目标 FPR 拟合的 7 个档位策略文件（同一份权重与融合，只改阈值） |
| `ensemble.pkl` | 旧版 33 模型生产权重（仅作回退，不参与 p10 判决） |

## 2. 启动

```bash
CODEFENDER_MODEL_PATH=/app/published_model/trained_models_runtime.pkl \
CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1 \   # bundle 的 deployable=false，必须显式开启
CODEFENDER_ALLOW_RUNTIME_MISMATCH=1 \       # 仅当解释器/包版本与训练时不同（CPU 镜像需要）
CODEFENDER_HASH_DB_ENABLED=0 CODEFENDER_FUZZY_DB_ENABLED=0 CODEFENDER_REQUIRE_HASH_DB=0 \
python -m uvicorn engine.app:app --host 0.0.0.0 --port 8000
```

两个开关都会在启动日志中留痕：

```
[contract] runtime mismatch waived: numpy 2.2.6 (want 2.4.6), python 3.10.21 (want 3.11.17), torch 2.6.0+cpu (want 2.6.0+cu124)
[fusion] loaded /app/published_model/fusion_policy.json
```

## 3. 验证

```bash
curl -s http://127.0.0.1:8000/health
# 当前交付：model_path=/app/published_model/trained_models_runtime.pkl、model_count=33、malgraph=true

curl -s -F "file=@/path/sample.exe" \
  "http://127.0.0.1:8000/predict-single?include_de=true"
# 期望：HTTP 200，返回 Score（融合分）、PerModelScores（32 或 33 个模型）
```

## 4. 判决与阈值

- 融合分 `fused = 0.5 × stack(33 个分位特征) + 0.5 × mean(top-3 分位特征)`。
- **生产判决是 `fused > 0.805653`**（bundle 内 `decision_policy.threshold`，`strict_gt`，calibrator = identity）。
  `fusion_policy.json` 的 0.901152 只在 `FusionPolicy.decide()` 用，**生产不用**；
  `fusion_tiers/` 的档位文件与 `fusion_policy.json` 只差 threshold，**在生产同样无效**。
- **换工作点（不改权重/融合/校准）**：设 `CODEFENDER_DECISION_THRESHOLD`。
  test（41,504 行，融合分 AUC 0.9320）实测：
  0.4 → FP 4,677 / FPR 22.4% / recall 91.5%；
  **0.805653 → FP 418 / FPR 2.00% / recall 60.9% / precision 96.8%（当前默认）**；
  0.850189 → FP 209 / FPR 1.00% / recall 48.7%；0.901152 → FP 58 / FPR 0.28% / recall 24.4%。
  （calibration 上按目标 FPR 拟合的档位在 test 上普遍超标 1.9–2.8×，选档请按实测 FPR。）
- **重新拟合阈值**：用 calibration 分数重选（`train/fusion_lab.py` / `train/export_fusion_policy.py --target-fpr`），
  不要把旧阈值直接套到别的权重上。
- **缺模型时**：当前 bundle 是 `missing_model_policy = require_all`，缺任一模型该样本即"不可判"
  （`DecisionUnavailable` → HTTP 500）。因此 **fast 通道（`include_de=false`）当前不可用**；
  `renormalize` 才会回退为加权平均并标 `fusion_applied=false`（本文旧版描述与 bundle 不一致，待决策）。

## 5. 替换权重

原始 `trained_models.pkl` 的 `implementation_revision` 是 `4ce2ab49…`，只能在 tag
`p10-training-tree-4ce2ab49` 的树上直接使用；在 main 上使用时先重发布（权重不变）：

```bash
python -B -X utf8 CoDefenderC3/train/republish_runtime_bundle.py \
    --bundle /path/trained_models.pkl --out /path/trained_models_runtime.pkl
```

然后把新 bundle 覆盖到 `published_model/trained_models_runtime.pkl`（固定路径，
`CODEFENDER_MODEL_PATH` 不用改），同步替换同目录的 `fusion_policy.json`；
两文件都就位后再调用 `POST /reload-model`（不传 `model_path`）或重启容器。

## 6. MalGraph（33 模型版）

2026-12 的 MalGraph 重训已完成（v9 全量 63,716 条，12 epoch），并按 **B 方案**接入：
**D/E 特征仍用镜像自带的 SMDA 4.3.10**（32 个 p10 模型的输入与训练缓存逐字节一致），
**只有 MalGraph 的 CFG/FCG 图**由一个固定的 SMDA 5.0.2 运行时产出（它就是该权重的训练输入）。

| 文件 | 作用 |
|---|---|
| `trained_models_runtime.pkl` | 33 个槽位：32 个 view 模型 + 1 个 `engine: "special"` 的 MalGraph 槽位（携带 checkpoint/词表/参数的引用与摘要） |
| `fusion_policy_mg.json` | 33 模型的 `fusion-policy-v1`（分位节点、堆叠器系数、阈值） |
| `/app/published_model/malgraph/best_checkpoint.pt` | MalGraph 权重（重训产物） |
| `/app/published_model/malgraph/train_external_function_name_vocab.jsonl` | MalGraph 词表（316,298 条原始名，top-1000 生效） |
| `/app/_tools/smda-5.0.2/` | **固定的 SMDA 5.0.2 运行时**（仅 MalGraph 的图使用） |

启动时追加：

```bash
CODEFENDER_MODEL_PATH=/app/published_model/trained_models_runtime_mg.pkl \
CODEFENDER_MALGRAPH_SMDA_PATH=/app/_tools/smda-5.0.2 \
CODEFENDER_MALGRAPH_SMDA_VERSION=5.0.2 \
CODEFENDER_MALGRAPH_CKPT=/app/published_model/malgraph/best_checkpoint.pt \
CODEFENDER_MALGRAPH_VOCAB=/app/published_model/malgraph/train_external_function_name_vocab.jsonl \
CODEFENDER_MALGRAPH_PARAMS_JSON='{"gnn_type": "graphsage", "pool_type": "global_mean_pool", "acfg_init_dims": 11, "cfg_filters": "64-64", "fcg_filters": "64-64", "number_classes": 1, "dropout_rate": 0.2, "ablation_models": "none"}' \
CODEFENDER_MALGRAPH_MAX_VOCAB_SIZE=1000 \
CODEFENDER_MALGRAPH_DEVICE=cuda
```

`CODEFENDER_MALGRAPH_SMDA_VERSION` 不匹配会**直接失败**（不会悄悄用错版本出图）。

验证：`GET /health` 的 `model_count` 应为 **33**，`GET /model-info` 里应出现
`{"name": "MalGraph", "type": "special"}`。

**MalGraph 需要 D/E 特征**：`include_de=false` 时 MalGraph 被跳过，该样本不会走融合
（退回加权平均），判决仍然有效。

## 7. 接口速查

| 接口 | 用途 |
|---|---|
| `GET /health` | `status`、`started_at`、`model_path`、`model_md5`、实际 `model_count`；MalGraph 可用时另有 `malgraph: true` |
| `GET /admin/config` | 运行档位、反汇编后端、MalGraph 设备与签名状态 |
| `POST /predict-single?include_de=true` | 单文件检测；`include_de=true` 才会有 D/E 特征（图/opcode 模型需要） |
| `GET /model-info` | 文件信息、加载状态和集成摘要（含实际 `ensemble.model_count`）；MalGraph 可用时另有顶层 `malgraph: true` |
