# p10 模型 + top-3 融合：使用说明

当前最新部署是 **p10full 重训产物（32 模型）+ top-3 分位数融合**，不是旧的 33 模型 `ensemble.pkl`。
权重与代码版本的对应关系见 [P10_WEIGHTS.md](P10_WEIGHTS.md)。

## 1. 组成

| 文件 | 作用 |
|---|---|
| `trained_models_runtime.pkl` | 32 个模型的 state dict + input contract（含 5 个视角的标准化器）+ decision policy |
| `fusion_policy.json` | `fusion-policy-v1`：32×101 分位节点、top-3 = EmberDNN / SaxeBerlinDNN / MarkovCNN、堆叠器系数、阈值 0.908063 |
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
# 期望：model_path=/app/published_model/trained_models_runtime.pkl、model_count=32、view_count=15

curl -s -F "file=@/path/sample.exe" \
  "http://127.0.0.1:8000/predict-single?include_de=true"
# 期望：HTTP 200，返回 Score（融合分）、PerModelScores（32 个模型）
```

## 4. 判决与阈值

- 融合分 `fused = 0.5 × stack(32 个分位特征) + 0.5 × mean(top-3 分位特征)`；
  `fused > 0.908063` 判恶意。
- 该阈值是在 p10 的 calibration 上按 **目标 FPR=1e-3** 选的；test 实测 FPR 0.0022、recall 0.209。
- **换阈值**：用 calibration 分数重新选（`train/fusion_lab.py` / `train/export_fusion_policy.py --target-fpr`），
  不要把 0.908063 直接套到别的权重上。
- 缺任一模型时，`DecisionPolicy` 回退为加权平均并标 `fusion_applied=false`，不会用残缺输入做融合。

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

## 6. MalGraph 状态

p10 是 **32 模型**，MalGraph 不在其中（独立 special 管线）。把它加入生产需要：
special-model schema + `run_contract_staged` 的 MalGraph 接线 + 在 calibration 上标定 override/融合。
当前 MalGraph 正在用 v9 全量 63,716 条重训，完成后按 `P10_WEIGHTS.md` 之外的计划接入。

## 7. 接口速查

| 接口 | 用途 |
|---|---|
| `GET /health` | `status`、`started_at`、`model_path`、`model_md5`、实际 `model_count`；MalGraph 可用时另有 `malgraph: true` |
| `GET /admin/config` | 运行档位、反汇编后端、MalGraph 设备与签名状态 |
| `POST /predict-single?include_de=true` | 单文件检测；`include_de=true` 才会有 D/E 特征（图/opcode 模型需要） |
| `GET /model-info` | 文件信息、加载状态和集成摘要（含实际 `ensemble.model_count`）；MalGraph 可用时另有顶层 `malgraph: true` |
