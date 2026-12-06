# 测试与接口验证

核对日期：2026-12-06。以下命令从 `CoDefenderC3/` 执行；启动、端口和字段定义以 [README](README.md) 为准。所有待检 PE 仅做静态分析，不执行样本。

> **最新部署口径**：使用 `published_model/`（33 模型 bundle + 同目录 `fusion_policy.json` + MalGraph 权重/词表 + SMDA 5.0.2 图运行时），legacy `ensemble.pkl` 不再使用。部署侧 D/E 反汇编用 SMDA 4.3.10，由 `constraints-smda-validated.txt` 钉死；MalGraph 图由包内 5.0.2 子进程生成。模型与策略发布/重签见 [PUBLISH_BUNDLE_WORKFLOW](PUBLISH_BUNDLE_WORKFLOW.md)，融合权重见 [P10_WEIGHTS](P10_WEIGHTS.md)，MalGraph 服务化见 [MALGRAPH_SERVING](MALGRAPH_SERVING.md)。

## 1. 测试层次

| 层次 | 验证什么 | 不能证明什么 |
|---|---|---|
| 单元/契约回归 | 投影、缓存身份、训练接线、冻结内容和错误路径 | 真实权重质量、真实数据库命中、GPU/Docker可用 |
| 合成模型真实 HTTP | 三监听器共享状态、HTTP 请求及管理操作 | 33 个真实模型推理成功 |
| 真实 PE / 真实权重 | 特征、模型前向、分数覆盖及实际返回协议 | 全样本召回率、跨时间质量或数据库接入 |
| 签名/数据库集成 | 已知命中、未命中、更新与回滚 | 未接入真实库时不能宣称通过 |

不要把历史报告的测试数量或耗时当作当前测试结果。新运行应使用新文件名，禁止覆盖 `test-records/` 内已有原始证据。

## 2. 自动回归（静态/离线）

先安装模型运行依赖，再安装回归依赖：

```bash
python -m pip install -r tests/requirements-merge.txt
python -B tests/test_ir_contract.py
python -B tests/test_stable_hash.py
python -B tests/test_smda_cpu_docker.py
python -B tests/test_multiscan_smda_docker.py
python -B -m unittest discover -s tests -p "test_merge_*.py" -v
python -B tools/run_web_regression.py
python -B tools/run_shared_listener_smoke.py
```

- `test_multiscan_smda_docker.py` 检查主 Dockerfile 的无 BN 基础镜像、SMDA 启动、CPU 依赖、内嵌产物及生产配置；离线检查，不执行镜像构建。
- `test_smda_cpu_docker.py` 是 CPU 全引擎的离线配置/签名布局回归：三族门禁、CPU/生产配置、共享启动、端口与探针语法。使用临时伪数据，不读写真实库；通过不能证明 Docker 构建、真实 SQLite、模型推理或签名命中。
- `run_web_regression.py` 在临时镜像目录运行现有 Web 测试，不修改 `web/`；部分冻结校验需要仓库历史 Git 对象，纯导出代码包可能无法执行。
- 新增 `Dockerfile.cpu.cnvt` 的构建上下文预检（COPY 源 + 专用 dockerignore）：

```bash
python docker/check_context.py --dockerfile Dockerfile.cpu.cnvt --context .
```

整套编排（显式指定新报告路径）：

```bash
python -B tools/run_merge_regression.py --working-tree-only --report docs/test-records/local-regression-new.json
```

`--working-tree-only` 只改变冻结校验范围，不跳过测试。脚本默认报告名指向历史合并记录，运行时务必覆盖 `--report` 为新的文件名。完整提交/索引校验可去掉此选项；相关来源定义见 `docs/merge_main_test_lm_sources.json`。

## 3. 本地生产 API 一键验收（test_api_local.sh）

`test_api_local.sh` 是对**已启动的生产入口**做逐项 HTTP 断言的 Bash 入口，HTTP 检查使用 Python 标准库，依赖同目录 `docker/test_production_api.py` 提供 `Client` / `ROUTES` / `SUMMARY` 等契约常量。脚本只检查本机回环地址，默认不修改配置、模型或签名库。

### 3.1 前置条件

1. 启动生产服务。本机实测口径：

```bash
# Linux / VM（start_local.sh 默认 CODEFENDER_PORT=8000）
CODEFENDER_PYEXE=/path/to/python bash start_local.sh
# Windows
start_local.cmd
```

2. 服务必须加载 `published_model/trained_models_runtime_mg.pkl` 且同目录存在 `fusion_policy.json`；`/readyz` 返回 `ready=true`、正整数 `model_count` / `view_count` 后才执行其余检查（最多等待 `--startup-timeout` 秒）。
3. 样本目录是**服务端/容器内**路径；单文件样本路径是**运行脚本的机器**上的路径，两者不要混同。Windows 主机跑脚本时须显式覆盖 `--sample` 和 `--directory`。

### 3.2 常用命令

```bash
# 默认：扫描 VM 共享目录下的恶意/良性样本，不做写操作
./test_api_local.sh

# 显式指定 Python、样本与两个扫描目录（Windows 本机示例）
CODEFENDER_PYEXE="D:/conda/envs/ml/python.exe" \
bash test_api_local.sh \
  --sample "D:/VM_Share/models/testsamples/benign/<sha256>" \
  --directory "/mnt/hgfs/VM_Share/models/testsamples/benign" \
  --directory "/mnt/hgfs/VM_Share/models/testsamples/malicious"

# 需要验证签名日更（仅在隔离测试卷执行！会修改目标签名卷）
./test_api_local.sh --update-signatures \
  --signature-zip /mnt/hgfs/VM_Share/models/vtcsv.zip
```

### 3.3 参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--url` | `BASE_URL` 或 `127.0.0.1:<CODEFENDER_PORT>`（默认 8000） | 只允许回环地址，不能带认证、路径或查询参数 |
| `--sample` | 无 | 单文件检测用的本机 PE；不传则从 `--directory` 自动挑选（≤16 MiB、有效 MZ/PE 头） |
| `--directory` | `/mnt/hgfs/VM_Share/models/testsamples/{malicious,benign}` | 服务端绝对路径，可重复；分别递归扫描 |
| `--startup-timeout` | 300 秒 | 等待 `/readyz` |
| `--timeout` | 950 秒 | 单个请求（含目录扫描）等待上限 |
| `--update-signatures` | 关闭 | 开启后上传 ZIP 并轮询任务终态；**会修改目标签名卷** |
| `--signature-zip` | `/mnt/hgfs/VM_Share/models/vtcsv.zip` | 必须与 `--update-signatures` 同用；≤128 MiB |
| `--signature-job-timeout` | 300 秒 | 等待任务进入终态 |
| `--report` | `.dev/api-test-reports/test_api_local_<时间戳>.txt` | 以 `x` 模式创建，不覆盖已有报告 |

报告逐条记录 `[RUN]` / `[PASS]` / `[FAIL]` / `[HTTP]` / `[JOB]` / `[SKIP]`，含每次 HTTP 方法与状态码；退出码非 0 表示存在 FAIL。

### 3.4 覆盖范围

| 类别 | 具体检查 |
|---|---|
| 就绪 | `GET /readyz`，`ready=true` 且 `model_count`、`view_count` 为正整数 |
| 探针 | `GET /livez`、`/health`、`/metrics`、`/model-info`、`/admin/config` |
| 契约 | `GET /openapi.json`：`info.title=CoDefender production` 且路由集合与 `ROUTES` 完全一致（11 条）；`/docs`、`/docs/oauth2-redirect`、`/redoc` 内容标记 |
| 拒绝探针 | 非法配置键 → 400；`reload-model?model_path=/` → 400 `model file not found`；无文件更新签名 → 415；无效 job_id → 404；非法 PE → 400 |
| 推理 | `POST /predict-single`：MD5/SHA256 与上传字节一致，响应 4 字段，`ScanResult` 仅 `VirusName` + `Packed` |
| 目录 | 每个 `--directory` 一次 `POST /predict-directory`：`Summary` 五项计数全存在、`ErrorCount=0`、`ScannedFiles=TotalFiles=Results` 条数、成功条目 4 字段 |
| 签名（可选） | `POST /update-signatures` 返回 202 + 合法 32 位 hex `job_id`，轮询到 `published` / `no_changes` |

当前生产路由全集（与脚本 `ROUTES` 一致）：`/livez`、`/readyz`、`/health`、`/metrics`、`/model-info`、`/admin/config`(GET/POST)、`/reload-model`、`/predict-single`、`/predict-directory`、`/update-signatures`、`/update-signatures/jobs/{job_id}`、`/update-signatures/jobs/{job_id}/cancel`。`/predict-stream` **只在 Web 兼容入口提供**，生产口没有，不能拿它做生产验收。

### 3.5 边界与已知误报

- 生产口是**精简契约**：`/health` 为 `status` / `model_count` / `env` 等少量字段，`malgraph` 是顶层**布尔标记** `true`（不是嵌套对象）；`/model-info` 保留 `file`、`ensemble.model_count` 与模型列表，不提供开发口的逐模型分数。按开发口完整结构写断言会误报 FAIL。
- 目录扫描要求 `ErrorCount=0`。若样本目录含特征键不匹配的样本（例如某些 .NET WinForms 文件），会产生扫描失败条目导致 FAIL——这是样本问题，不是接口缺陷；换用干净目录或 `--sample` 单文件复测。
- `no_changes` 是签名更新的**正确终态**（ZIP 中的签名已存在于活动库，无新增/删除），不是失败。
- 脚本默认**不**测试 `/reload-model` 成功路径，也不上传签名 ZIP；这两项需按第 6 节单独验证。
- 不覆盖配置写入、Web 流式 NDJSON、开发口 `PerModelScores` / `ModelStats`；需要诊断字段时用开发入口（18002）。

## 4. 手工接口检查

### 4.1 探针

按 [开发启动](README.md#2-开发环境启动)启动共享进程，默认推荐测试地址为 Web `8001`、生产 `18001`（本地脚本常用 `8000`）、开发 `18002`。

```bash
curl http://127.0.0.1:8001/readyz
curl http://127.0.0.1:18001/readyz
curl http://127.0.0.1:18002/readyz
curl http://127.0.0.1:18001/model-info
```

`/readyz` 要求 HTTP 200 / `ready=true`。`/health` 确认状态、启动时间、模型路径和模型 MD5；`/admin/config` 确认 `env_profile`、`pid`、`disasm_backend`、`engine_mode`、`require_hash_db` 和库状态。生产配置档位与生产响应协议不可混同。

### 4.2 单文件、目录和流式

```bash
curl -X POST "http://127.0.0.1:18002/predict-single?include_de=true" -F "file=@sample.exe"
curl -X POST "http://127.0.0.1:18001/predict-single?include_de=true" -F "file=@sample.exe"
curl -X POST -G "http://127.0.0.1:18001/predict-directory" \
  --data-urlencode "directory=/data/samples" --data-urlencode "recursive=true" \
  --data-urlencode "include_de=true"
curl -N -X POST "http://127.0.0.1:8001/predict-stream?include_de=true" -F "file=@sample.exe"
```

- `include_de` 是查询参数，不是 multipart 表单字段。`false` 会跳过 D/E 相关模型；33 模型包下 MalGraph 与之绑定，不能把 23/33 的成功数当作全部模型已执行。
- `directory` 是服务端/容器绝对路径，服务按内容选择 PE；目录默认 `recursive=true`、`include_de=false`。
- 开发响应检查 `PerModelScores` 和 `ModelStats` 的成功/跳过/错误数量及 `ExcludedModels`；不再要求 `PerModelPreds`、`PerModelDetails`、`AggregatedModels`。
- 生产检查字段白名单和目录五项计数；超时并入 `ErrorCount`。开发错误总量应合计 `ErrorCount + TimeoutCount`。
- 流式接口只在 Web 入口提供。NDJSON 可能 HTTP 200 后发送终止 `error`，必须检查最终 `result` / `error`，不能仅检查 HTTP 状态。
- 哈希命中是短路结果，不能要求它提供模型覆盖统计或据此声称模型执行完毕。

### 4.3 真实 SMDA 验证工具

```bash
python -B tools/verify_smda_runtime.py --sample-dir /data/benign-pe --pattern "*.exe" \
  --report docs/test-records/smda-runtime-new.json --full-models 1
python -B tools/verify_smda_http.py --sample /data/benign-pe/sample.exe \
  --report docs/test-records/smda-http-new.json
python -B tools/run_dataset_directory_scan.py --source /data/dataset \
  --output-dir scan-results/directory-new --per-class 10
```

这些工具具有各自的本地运行/临时服务逻辑，不是任意 `BASE_URL` 客户端。执行前查看 `--help` 并准备权重、依赖和源样本；`run_dataset_directory_scan.py` 使用分类样本源，不能用其结果替代大规模质量评测。

## 5. Web 后端验证

从仓库根目录进入 `web/FastAPI`。单元测试可执行 `python -B -m unittest discover -s tests -v`；合并回归优先使用上面的临时镜像工具。

真实请求顺序：

1. `GET /upload-policy`、`/models`、`/model-health`、`/stats`、`/detection-stats`。
2. `POST /detect` 上传有效 PE，未命中返回 202；持续轮询 `GET /detect/tasks/{task_id}` 到终态，并检查 `result`。
3. 上传非 PE，应返回 unsupported 业务结果且不执行模型；数据库命中也直接返回，不进入队列。
4. 检查任务参数非法、未知/过期任务、上传超限、队列满等错误；客户端离开接口不代表运行中分析立即停止。
5. 有真实 MySQL 时补测 SHA256/MD5 查询与命中短路；没有数据库连接时必须标注该部分未验证。

## 6. 管理接口（仅隔离测试环境）

`GET/POST /admin/config`、`POST /reload-model`、`POST /update-signatures` 在三个模型入口共享。先记录状态，只测试自己的服务，勿把样本签名写入线上恶意库。生产管理接口不含应用内鉴权，应放在内部网络/鉴权代理后。

### 6.1 模型热切换（/reload-model）

```bash
curl -X POST "http://127.0.0.1:8000/reload-model?model_path=/app/published_model/trained_models_runtime_mg.pkl"
curl http://127.0.0.1:8000/model-info
```

- **revision 门禁**：bundle 内 `input_contract.implementation_revision` 必须与当前源码一致，否则返回 `ContractError: model-input implementation revision mismatch`，模型不会切换。旧包（如 `p10mg_20261204.tar.gz` 解出的 pkl）需先用 `train/republish_runtime_bundle.py` 按当前代码重签发；torch 版本与签发环境不同时保留启动脚本的 `CODEFENDER_ALLOW_RUNTIME_MISMATCH=1`。
- **策略文件必须同目录**：`fusion_policy.json` 与 pkl 放在同一目录，否则 33 模型融合不生效并回退旧的加权平均路径。
- 每次 `MultiModelEnsemble.load()` 都会重新读取同目录 fusion 配置，reload 不需要重启进程。
- 修改 `config.py`、`models/ensemble.py` 等 `implementation_revision` 门禁文件后，所有 bundle 都要重签（门禁文件清单见 `models/input_contract.py`）。

### 6.2 签名日更（/update-signatures）

```bash
curl -f -F "file=@vtcsv.zip" http://127.0.0.1:8000/update-signatures
curl -f http://127.0.0.1:8000/update-signatures/jobs/<job_id>
```

- 上传成功返回 HTTP 202 + `job_id`；轮询终态 `published` / `no_changes` 为成功，`failed` 保留上一有效版本。包内无 CSV 也是 202，终态 `no_changes`。
- ZIP 限额 128 MiB、展开 512 MiB、单 CSV 256 MiB、最多 64 个 CSV / 100 万行；只接受 `blacklist/{add,delete}`、`allowlist/{add,delete}` 四个目录内的扁平 CSV。
- **本地长驻服务必须设置 `CODEBUDDY_SAFE_DELETE_ENABLED=0`**（`start_local.sh` 已内置）。WorkBuddy 沙箱的删除保护 hook 会在批量删除暂存分片时抛 `SystemExit(1)`，杀掉后台工作线程导致任务永久停在 `running`；`engine/signature_update.py` 已把异常捕获放宽到 `BaseException` 作为兜底，写操作失败会进入 `failed` 终态。
- 任务卡住时先查 `/update-signatures/jobs/<job_id>` 与 `signatures/jobs/<job_id>/operations.sqlite3`，不要重复上传 ZIP。
- ZIP 目录结构与回滚规则见 [接口说明：生产签名日更](README.md#生产签名日更)；签名卷初始化见 [README：初始化生产签名卷](README.md#34-初始化生产签名卷不内嵌运行卷的部署)。

### 6.3 配置调整

```bash
curl http://127.0.0.1:18002/admin/config
# 仅在独立开发环境临时调整配置，测试后恢复原值
curl -X POST http://127.0.0.1:18002/admin/config \
  -H "Content-Type: application/json" -d '{"hash_db_enabled": false}'
```

标准生产配置禁止文件读写，`persist` / `reload_file` 请求返回 409；内存修改不持久化。模型与配置修改影响同进程全部监听器。

## 7. Docker 冒烟与历史证据

新 CPU 生产镜像 `Dockerfile.cpu.cnvt`（基础镜像 `multiscan_basic_v3`，SMDA 4.3.10 + published_model 33 模型）的预检：

```bash
python docker/check_context.py --dockerfile Dockerfile.cpu.cnvt --context .
# 通过后（在 Ubuntu VM 执行）
docker build -f Dockerfile.cpu.cnvt -t codefender-c3:cpu-cnvt .
```

旧多入口冒烟脚本仍可用，但覆盖范围有限：

```bash
BASE_URL=http://127.0.0.1:18001 TIMEOUT=180 bash docker/test_api.sh --expect-prod
```

- 该脚本是有限冒烟，不是“全部接口测试”；可选推理固定 `include_de=false`，目录展示仍读取旧计数字段，不能据此验证当前目录计数契约。详细限制见 [Docker 测试脚本说明](DOCKER_TEST_SCRIPTS_USAGE.md)。
- 完整生产验收用第 3 节的 `test_api_local.sh`；镜像内全接口与导出/离线导入见 [P10 打包说明](DOCKER_P10.md)。

历史测试报告见 [文档索引](INDEX.md#3-历史记录保留证据不作为当前操作说明)。本文档核查没有重新认证 Docker、CUDA、BinaryNinja 授权或模型检测质量。
