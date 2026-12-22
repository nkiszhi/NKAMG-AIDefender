# CoDefenderC3：bundle 重新发布与热切换操作手册

> **读者**：负责部署、更新模型或维护推理服务的同事。本文自包含，按顺序执行即可，不需要了解历史讨论。
> **适用范围**：项目改用 `published_model/` 统一发布 `retrain-training-artifact-v2` bundle + `fusion_policy.json` 之后。
> **整理日期**：2026-12-03。文中标注「当前」的数值仅为示例，实际一律以 `published_model/manifest.json` 为准。
> **相关文档**：[USAGE_P10.md](USAGE_P10.md)（启动与验证）、[DOCKER_P10.md](DOCKER_P10.md)（镜像构建）、[P10_WEIGHTS.md](P10_WEIGHTS.md)（版本对照）。

---

## 1. 先理解三件事

### 1.1 为什么"改代码"要动模型文件

bundle 里冻结了一个 `implementation_revision` —— 它是下列 **8 个源码文件**的 SHA256 摘要：

```
models/input_contract.py          models/contract_serialization.py
models/ensemble.py                engine/prediction_policy.py
engine/feature_contract.py        engine/app.py
engine/contract_pipeline.py       engine/staged_scan.py
```

其中 `engine/app.py` 自 2026-12-07 起按 **AST 剔除 HTTP 层后的源码**计算（`app_source_hash()`）：带 `@app.get/post/...`、`@app.on_event`、`@app.middleware`、`@app.exception_handler` 的模块级函数（连同前导空行）不计入；其余 7 个文件仍按字节哈希。

服务加载 bundle 时会拿这个值和运行时代码算出来的值比对，不一致就拒绝启动（报 `model-input implementation revision mismatch`）。所以**只要上述范围内有改动，已发布的 bundle 就失效，必须重新发布**。

- 改 HTTP 路由 / 投影 / 断开保护 / 新增接口：**不再需要重签**（app.py 的路由函数被 AST 剔除；`engine/contract_app.py` 从来不在清单内）。
- 改特征提取 / 逐模型打分 / 模型装载 / MalGraph 推理：**仍必须重签**，这是防止旧权重跑在新口径上的硬门禁。

两个运行时开关（`CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1`、`CODEFENDER_ALLOW_RUNTIME_MISMATCH=1`）分别跳过"未认证产物"和"包版本不一致"检查，**都不能豁免这道 revision 门禁**。

> `config.py`、`engine/fusion_policy.py`、`engine/decision_policy.py`、`tools/`、`docs/` 等不在清单内，改它们不会影响 revision。

### 1.2 发布目录

Docker 构建上下文是 `CoDefenderC3/`，所有路径都相对它：

| 文件 | 大小（示例） | 作用 |
|---|---|---|
| `published_model/trained_models_runtime.pkl` | ~917 MB | bundle：33 个模型的权重（32 视图 + MalGraph）+ 冻结的输入契约 + 决策策略，`deployable=false` |
| `published_model/fusion_policy.json` | ~145 KB | `fusion-policy-v1`：32×101 分位节点、top-3 名单、堆叠器系数、阈值 |
| `published_model/manifest.json` | ~2 KB | 本次发布的 revision、sha256、fusion 指纹、发布约定 |

容器内固定路径为 `/app/published_model/`，由 `CODEFENDER_MODEL_PATH=/app/published_model/trained_models_runtime.pkl` 指定。

**fusion 规则必须与 bundle 同目录**：`MultiModelEnsemble.load()` 每次都会调用 `_attach_sibling_fusion()` 自动读取同目录的 `fusion_policy.json`。因此**不要设置 `CODEFENDER_FUSION_POLICY`**（该环境变量优先级更高，残留会指向旧目录，造成静默错配）。

### 1.3 两个必需的 opt-in

| 变量 | 原因 |
|---|---|
| `CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1` | bundle 的 `deployable=false`，训练门禁未认证其可部署 |
| `CODEFENDER_ALLOW_RUNTIME_MISMATCH=1` | 训练时 pin 的是 torch `2.6.0+cu124`，CPU 镜像/宿主机常是别的版本 |

它们已写进 `Dockerfile.smda`、`Dockerfile.smda.gpu` 的 ENV 和三个 `codefender.smda*.ini`，也在 `start_local.cmd` 里有默认值。

---

## 2. 第一步：判断这次改动要不要重发布

在 `CoDefenderC3/` 下执行：

```bash
python -c "import sys;sys.path.insert(0,'.');from models.input_contract import implementation_revision as r;print(r())"
```

把输出与 `published_model/manifest.json` 里的 `model.implementation_revision` 比对：

| 改动类型 | revision | 该做什么 |
|---|---|---|
| 没碰 8 个门禁文件（配置、日志、web、docs、tools 等） | 不变 | **什么都不用做**，现有 bundle 继续有效 |
| 门禁文件里的 CI 修复、日志、接线类改动，且**不改变特征准备与模型评分** | 变了 | **重发布**（第 3 节） |
| 改动**影响特征抽取或评分逻辑**（例如改了 `_prepare_sample` 的契约分支、视图拼装、decision policy） | 变了 | **必须重新训练**并在新 calibration 上重新拟合 fusion；只重签发虽能骗过门禁，但分数不再可信 |

> ⚠️ **最重要的约束**：重发布只是把 `implementation_revision` 和指纹改写成当前值，**权重一个字节都不动**。它只对"不影响特征准备/评分"的代码改动合法。改了行为逻辑却只重签发，等于让旧权重跑在新特征上。

---

## 3. 第二步：重新发布（一键）

```bash
cd CoDefenderC3
python -B -X utf8 tools/publish_bundle.py
```

本机若用 conda 环境，把 `python` 换成 `D:/conda/envs/ml/python.exe`；Linux 用 `.venv/bin/python`。

脚本自动完成：

1. 计算当前 `implementation_revision()`；
2. 加载 `published_model/trained_models_runtime.pkl`，改写 `input_contract` 与 `decision_candidate` 的 revision / 指纹（跳过签发时的包版本校验，权重不动）；
3. **原子替换**发布文件（先写 `.tmp` 再 `os.replace`，避免 917 MB 半写损坏当前产物）；
4. 重载发布文件，验证 revision、模型集，以及 fusion 规则的 32 个模型名与 bundle 双向一致；
5. 更新 `manifest.json`（发布时间、两个文件的 sha256、revision、fusion 指纹）。

正常输出示例：

```
current_implementation_revision: dfaa9c60...
bundle written: ...\published_model\trained_models_runtime.pkl (916.8 MB, 33 models)
fusion: quantile_top3_blend_stack fingerprint=bedb2c3f6...
manifest updated: ...\published_model\manifest.json
```

### 3.1 参数

| 参数 | 用途 |
|---|---|
| 无 | 原地重签发当前发布产物（最常见的"改了代码"场景） |
| `--bundle runs/<run>/trained_models.pkl` | 发布一份新训练产物（原始 bundle 也要重签发才能被当前代码加载） |
| `--fusion runs/<run>/fusion_policy.json` | 同步替换融合规则。**只有权重变了才需要**（见第 6 节） |

带新权重的完整示例：

```bash
python -B -X utf8 tools/publish_bundle.py \
    --bundle runs/<run>/trained_models.pkl \
    --fusion runs/<run>/fusion_policy.json
```

### 3.1b 当前交付的签发方式（2026-12-07）

`tools/publish_bundle.py` 只改写 `implementation_revision` 与指纹。本次对齐 main 时，bundle 里**每个模型源文件的 `source_sha256`** 也要刷新：它们是按旧的 CRLF 检出记录的，而仓库与镜像统一为 LF（文件内容去 CR 后逐字节相同）。因此本次用一次性脚本同时刷新 revision 与 32 个模型源身份，权重与 fusion 未动（fusion 指纹 `d71a3400…`）。

> main 现在用 `app_source_hash()` 计算 `engine/app.py` 的摘要：被 HTTP 路由装饰的函数
> 不计入 `implementation_revision`，改路由不再使 bundle 失效（改特征准备/评分/集成加载/
> MalGraph 辅助函数仍然计入）。

> ⚠️ main 的 `tools/publish_bundle.py` 已改为写 `published_model/trained_models_runtime_mg.pkl` + `MANIFEST.json`（大写）；当前部署树用的是 `trained_models_runtime.pkl` + `manifest.json`。两套布局统一之前不能直接用 main 的脚本。

### 3.2 两个备用脚本（一般不用）

- `train/republish_runtime_bundle.py`：官方重发布脚本，但**不做包版本豁免**，宿主机 torch 版本与训练 pin 不一致时会失败；适合在版本完全一致的容器内使用。
- `outputs/dev_scan_20261202/docker_hotswap/republish_on_host.py`：早期手工脚本，只重签发、不验证、不更新 manifest。优先用 `tools/publish_bundle.py`。

---

## 4. 第三步：发布后自检

```bash
# 1) bundle 内 revision 与 manifest 一致
python -c "import pickle,json;s=pickle.load(open('published_model/trained_models_runtime.pkl','rb'));m=json.load(open('published_model/manifest.json',encoding='utf-8'));print('bundle  :',s['input_contract']['implementation_revision']);print('manifest:',m['model']['implementation_revision']);print('OK' if s['input_contract']['implementation_revision']==m['model']['implementation_revision'] else 'MISMATCH')"

# 2) 与当前源码一致
python -c "import sys;sys.path.insert(0,'.');from models.input_contract import implementation_revision as r;print('source  :',r())"
```

三行输出应是同一个值。另外确认 `manifest.json` 里的 sha256 与两个文件实测一致（`sha256sum published_model/*`）。

---

## 5. 第四步：让服务生效

### 5.1 已在运行的容器（热切换）

1. 把签发好的 `trained_models_runtime.pkl` 覆盖到容器内 `/app/published_model/`；
   若本次也换了 fusion 规则，**两个文件都替换完**再进行下一步。
2. 调用接口（**不要传 `model_path`**，走固定默认路径）：

   ```bash
   curl -X POST "http://<host>:8000/reload-model"
   ```

3. 校验：

   ```bash
   curl -s "http://<host>:8000/health"
   ```

   期望 `model_path=/app/published_model/trained_models_runtime.pkl`、`model_count=32`；启动/重载日志中应出现 `[fusion] loaded /app/published_model/fusion_policy.json`。

> 热切换**不持久**：重启容器会回到镜像里那份产物。要持久化，就重建镜像或把 `published_model/` 挂成卷，并确保卷里是签发后的文件。

### 5.2 重新构建镜像

```bash
cd CoDefenderC3
docker build -f Dockerfile.smda -t codefender-c3:smda-p10 .
```

> ⚠️ **必须用与本次签发完全相同的源码构建**。镜像里 COPY 的正是工作区那 8 个门禁文件，只要与签发时差一个字节（包括 CRLF/LF 行尾），容器就会报 revision mismatch。GPU 档用 `Dockerfile.smda.gpu`，模型路径写在 Dockerfile 的 ENV 与 `codefender.smda*.ini` 两处，改路径要一起改。

---

## 6. fusion_policy.json 什么时候换

| 场景 | fusion 文件 |
|---|---|
| 只改代码、重签发（权重不变） | **不换**。分位节点、阈值仍是这版权重在 calibration 上拟合出来的 |
| 重新训练出新权重 | **必须换**，用 `train/export_fusion_policy.py` 在新 calibration 分数上重新拟合，并带 `--fusion` 一起发布 |

融合规则不是通用常量：`quantile_top3_blend_stack` 的 32×101 分位节点、top-3 名单、堆叠器系数和阈值（示例 `0.9080625336793425`，按目标 FPR 选定）全都绑定特定权重。**不要把旧阈值套到新权重上**。

规则文件缺失或模型不齐时会**静默降级**为加权均值并标 `fusion_applied=false`，接口仍返回 200 —— 所以务必检查日志里的 `[fusion] loaded`，别只看 HTTP 状态码。

---

## 7. 常见问题

| 现象 | 原因 / 处理 |
|---|---|
| `model-input implementation revision mismatch` | 源码与签发时不一致。用**当前源码**跑 `tools/publish_bundle.py`；若镜像内代码不同，改用容器内同版本代码签发 |
| 同上，但重签发后仍报 `bundle model reconstruction failed: <模型名>` | 该模型依赖 `torch_geometric`。包内权重键名固定为 `conv*.lin.weight`，只有 PyG **可正常导入**时才匹配；PyG 导入失败会让构造器静默退回非 PyG 分支（`use_pyg=False`），键名随之改变而 strict 加载失败。先确认 `python -c "import torch_geometric"` 可用，再排查版本 |
| `retrain artifact is not certified deployable` | 缺 `CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1` |
| `model package version mismatch` | 运行时与训练 pin 不一致，设 `CODEFENDER_ALLOW_RUNTIME_MISMATCH=1` |
| `contract-bound extraction bundle required` | 旧代码的 staged_scan 不支持契约 bundle，需使用含 `run_contract_staged` 的版本 |
| `/health` 仍是 33 模型 / `/app/ensemble.pkl` | supervisord ini 未改，或镜像未包含 `published_model/` 目录 |
| 融合没生效但接口 200 | 同目录缺 `fusion_policy.json` 或可用模型不齐，回退加权均值；查 `[fusion] loaded` 日志 |
| 签发时 `validate_runtime()` 报包版本错 | 用了官方 `train/republish_runtime_bundle.py`；改用 `tools/publish_bundle.py` |

---

## 8. 速查卡

```
改代码 → 算 revision 对比 manifest → 变了就 tools/publish_bundle.py
       → 覆盖 /app/published_model/ 两个文件（都就位）
       → POST /reload-model（不传参）→ 查 [fusion] loaded + /health

门禁 8 文件（碰了就要重发布）：
  models/{input_contract,contract_serialization,ensemble}.py
  engine/{prediction_policy,feature_contract,app,contract_pipeline,staged_scan}.py

两个 opt-in：ALLOW_UNCERTIFIED_ARTIFACT=1、ALLOW_RUNTIME_MISMATCH=1
不要设：CODEFENDER_FUSION_POLICY
不要改：config.py 的 MODEL_PATH 默认值（训练脚本 --in-place 会以 legacy 格式覆写它）
```

| 相关文件 | 作用 |
|---|---|
| `tools/publish_bundle.py` | 重签发 + 原子替换 + 验证 + 更新 manifest（首选） |
| `published_model/manifest.json` | 当前发布的权威元信息 |
| `Dockerfile.smda` / `Dockerfile.smda.gpu` | `COPY published_model/` 与 `CODEFENDER_MODEL_PATH` |
| `codefender.smda.ini` / `gpu-serve.ini` / `gpu-train.ini` | supervisord 的 environment（与 Dockerfile ENV 保持一致） |
| `start_local.cmd` | 本机启动入口，已默认指向发布目录并带两个 opt-in |
| `docs/DOCKER_P10.md` | 构建上下文准备、镜像导出、故障排查 |
