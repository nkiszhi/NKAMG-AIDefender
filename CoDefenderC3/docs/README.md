# CoDefenderC3 启动与接口说明

> **p10 部署资料**：32 模型基线、33 模型 MalGraph 版本及 top-3 融合见 [USAGE_P10.md](USAGE_P10.md)，镜像构建见 [DOCKER_P10.md](DOCKER_P10.md)，权重版本对照见 [P10_WEIGHTS.md](P10_WEIGHTS.md)。改代码后重新发布 bundle 与热切换见 [PUBLISH_BUNDLE_WORKFLOW.md](PUBLISH_BUNDLE_WORKFLOW.md)。


**接口联调与转发**：[CoDefenderC3 API 接口文档](API_REFERENCE.md)（请求示例、返回字段、状态码与签名任务流程）。

接口说明核对日期：2026-12-06。[全部文档索引](INDEX.md)。

CoDefenderC3 是 PE 文件检测服务。当前发布产物有 p10 32 模型基线及带 MalGraph 的 33 模型版本；配置/注册表中的 V11 候选模型不计入部署数量。实际加载数量以 `/readyz`、`/health` 的 `model_count` 或 `/model-info` 的 `ensemble.model_count` 为准。单个样本实际参与推理的模型还取决于可用特征与是否命中签名。

## 1. 服务入口

推荐统一执行 `python -m engine.serve`：三个入口共享同一进程、模型实例和扫描运行时，不要分别启动多个 Uvicorn worker。

| 入口 | ASGI 应用 | 默认监听地址 | 用途 |
|---|---|---|---|
| Web 兼容 | `engine.web_compat:app` | `0.0.0.0:8000` | 原 Web 返回结构，支持流式检测 |
| 生产精简 | `engine.app:app` | `127.0.0.1:18001` | 仅返回业务必需字段 |
| 开发诊断 | `engine.dev.app:app` | `127.0.0.1:18002` | 保留分数、漂移和模型诊断，支持 NDJSON 流；默认不开启 |

**入口文件决定环境**：`engine/app.py` 是生产入口（生产精简契约 + 生产签名卷），`engine/dev/app.py` 是开发入口（诊断契约 + 纯模型），`engine/web_compat.py` 是老 Web 兼容入口。`CODEFENDER_ENV=dev/prod` 只控制运行配置文件（`runtime_config.json`）是否生效，**不再决定签名特性**。

以下命令从仓库根目录进入 `CoDefenderC3/` 执行；Web 前后端命令除外。共享启动示例将 Web 兼容入口改到本机 `8001`，以匹配现有 Web 配置。

**Linux 单独启动生产入口**：执行 `bash start_local.sh`，默认监听 `127.0.0.1:8000`（这个 `8000` 是生产 API，不是共享启动的 Web 兼容口）。脚本使用 CPU 推理、默认 SMDA，要求已准备发布模型和项目根目录下初始化完成的 `signatures/` 运行卷；可用 `CODEFENDER_PRODUCTION_SIGNATURE_DIR` 指定另一份完整运行卷。容器交付见 [3.3 CPU SMDA 完整签名库镜像](#33-cpu-smda-完整签名库镜像)。

## 2. 开发环境启动

### 2.1 安装依赖

准备 Python 环境（本机验证使用 Python 3.11），并确保 `CoDefenderC3/ensemble.pkl` 存在；其他模型路径可通过 `CODEFENDER_MODEL_PATH` 指定。

```powershell
cd CoDefenderC3
python -m venv .venv
./.venv/Scripts/Activate.ps1
python -m pip install "torch>=2.0" torchvision --index-url https://download.pytorch.org/whl/cpu
python -m pip install torch_geometric
python -m pip install -r requirements.txt
```

Linux 激活命令为 `source .venv/bin/activate`。已有可用环境时可跳过创建虚拟环境。PyTorch、torchvision、torch_geometric 需单独安装；SMDA 已在 `requirements.txt` 中，无需商业授权。使用 BinaryNinja 时需另行安装并提供有效许可证。

### 2.2 启动共享模型服务（推荐）

本例启动 **开发入口**（`engine/dev/app.py`）+ Web 兼容入口 + 生产入口。开发入口是纯模型诊断契约；生产入口（`engine/app.py`）在没有初始化生产签名卷时按 `CODEFENDER_REQUIRE_HASH_DB=0` 降级为无签名预检。本例同时禁用运行时覆盖文件，避免旧的 `runtime_config.json` 覆盖启动参数。

**Windows PowerShell：**

```powershell
$env:PYTHONIOENCODING = "utf-8"
$env:CODEFENDER_ENV = "dev"
$env:CODEFENDER_DISASM_BACKEND = "smda"
$env:CODEFENDER_HASH_DB_ENABLED = "0"
$env:CODEFENDER_FUZZY_DB_ENABLED = "0"
$env:CODEFENDER_REQUIRE_HASH_DB = "0"
$env:CODEFENDER_RUNTIME_CFG_DISABLE = "1"
$env:CODEFENDER_WEB_COMPAT_HOST = "127.0.0.1"
$env:CODEFENDER_WEB_COMPAT_PORT = "8001"
$env:CODEFENDER_PRODUCTION_HOST = "127.0.0.1"
$env:CODEFENDER_PRODUCTION_PORT = "18001"
$env:CODEFENDER_ENABLE_DEV_API = "1"
$env:CODEFENDER_DEV_PORT = "18002"
python -m engine.serve
```

**Linux / Bash：**

```bash
CODEFENDER_ENV=dev CODEFENDER_DISASM_BACKEND=smda \
CODEFENDER_HASH_DB_ENABLED=0 CODEFENDER_FUZZY_DB_ENABLED=0 \
CODEFENDER_REQUIRE_HASH_DB=0 CODEFENDER_RUNTIME_CFG_DISABLE=1 \
CODEFENDER_WEB_COMPAT_HOST=127.0.0.1 CODEFENDER_WEB_COMPAT_PORT=8001 \
CODEFENDER_PRODUCTION_HOST=127.0.0.1 CODEFENDER_PRODUCTION_PORT=18001 \
CODEFENDER_ENABLE_DEV_API=1 CODEFENDER_DEV_PORT=18002 \
python -m engine.serve
```

**只要开发诊断接口**时，直接起开发入口即可，不必启动共享进程：

```bash
uvicorn engine.dev.app:app --host 127.0.0.1 --port 18002
```

也可改用 `dev_model_only.cmd`（Windows）或 `bash dev_model_only.sh`（Linux），脚本默认监听 `18002`，只提供开发诊断入口（含 `/predict-stream`），不提供 Web 兼容入口。不要与共享服务重复占用端口。开发入口没有 `/update-signatures`，也没有任何签名预检。

另开终端检查就绪状态：

```bash
curl http://127.0.0.1:8001/readyz
curl http://127.0.0.1:18001/readyz
curl http://127.0.0.1:18002/readyz
```

以 HTTP 200 且 `ready=true` 为准；`/health` 返回 `status`、`started_at`、`model_path`、`model_md5` 和实际 `model_count`，不能代替就绪探针。MalGraph 可用时，`/health` 和 `/model-info` 的顶层会包含 `malgraph: true`；不可用时省略该字段。运行配置和签名状态见 `/admin/config`。

### 2.3 启动 Web 前后端（可选）

在独立终端从仓库根目录启动后端：

```powershell
cd web
if (-not (Test-Path config.ini)) { Copy-Item config.example.ini config.ini }
cd FastAPI
python -m pip install -r requirements.txt
python main.py
```

Linux 可用 `test -f config.ini || cp config.example.ini config.ini` 创建配置。检查 `web/config.ini`：`server.port=5006`、`codefender.api_base=http://127.0.0.1:8001`、`scan_endpoint` 留空，`include_de=true`。

另开终端启动前端（需可运行 Vite 6 的 Node.js/npm）：

```bash
cd web/Vue
npm ci
npm run dev
```

访问 `http://127.0.0.1:9528`；前端将 `/api-backend` 代理到 `127.0.0.1:5006`。未配置 MySQL 时可验证模型检测，但数据库查询、历史和统计数据不代表真实数据库结果。

**现有 Web 必须连接 Web 兼容入口**，不能直接改接生产精简入口，否则会缺少逐模型分数及流式接口。

## 3. 生产环境启动

### 3.1 标准全引擎镜像

使用项目主 [Dockerfile](../Dockerfile)，基于不含 BinaryNinja 的 `multiscan_basic_v3`，安装 CPU PyTorch、SMDA 及项目运行依赖；不再需要 `license.txt`。基础镜像须提供 Python ≥ 3.10、pip、TLS 证书和兼容系统运行库；缺少 Python 或仍可导入 BinaryNinja 时构建会提前失败。准备 `ensemble.pkl` 及当前 SHA-256 / fuzzy 签名库（本方案的种子须包含 `MD5_DISABLED`），构建脚本解析当前库并暂存到 `.docker_build/signatures/`。

```bash
cd CoDefenderC3
bash docker/build.sh codefender-c3:prod --progress=plain
# 首次部署先执行 3.4 的签名卷初始化命令。

docker run -d --name codefender-c3-prod --restart unless-stopped \
  -p 127.0.0.1:8001:8000 -p 127.0.0.1:18001:18001 \
  -e CODEFENDER_PRODUCTION_HOST=0.0.0.0 \
  -e CODEFENDER_ENABLE_DEV_API=0 \
  -v codefender-c3-prod-signatures:/var/lib/codefender/signatures \
  codefender-c3:prod
```

镜像复用 `start_codefender.smda.sh` 和 `codefender.smda.cpu-serve.ini`，Supervisor 固定生产档位、SMDA、CPU、哈希/模糊预检开启及运行时覆盖禁用；容器不能通过 `docker run -e CODEFENDER_DISASM_BACKEND=bn` 切回 BN。本地通用启动脚本的可选 BN 分支不受影响。三族签名布局在构建期检查，真实数据库和模型仍需启动验收。

代码、模型和兼容签名库打进镜像；生产入口另挂 3.4 中的持久卷。不要挂卷覆盖 `/app/signatures`。容器内 Web `8000`、生产 `18001` 默认监听 `0.0.0.0`，开发入口默认关闭；上例宿主端口仅本机可访问。CPU 默认扫描容量 1、分析/请求/硬预算 600/900/960 秒，可用 `docker run -e` 调整。基础镜像名称可用 `--build-arg BASE_IMAGE=仓库/镜像:标签` 覆盖，但必须是无 BN 的兼容基础镜像。

### 3.2 SMDA 纯模型镜像（评估/对照）

不依赖 BinaryNinja 和签名库；构建仍需 `ensemble.pkl` 及 Dockerfile COPY 所需源码（含本地 `insn_categories.py`）：

```bash
docker build -f Dockerfile.smda -t codefender-c3:smda --progress=plain .
docker run -d --name codefender-c3-smda --restart unless-stopped \
  -p 127.0.0.1:8001:8000 -p 127.0.0.1:18001:18001 \
  -e CODEFENDER_PRODUCTION_HOST=0.0.0.0 \
  -e CODEFENDER_ENABLE_DEV_API=0 \
  codefender-c3:smda
```

与标准镜像二选一，避免端口冲突。`Dockerfile.smda` 同样使用 `prod` 配置和生产响应入口，但关闭哈希预检、`engine_mode=model_only`；**不能把它当成完整签名库生产部署**。

### 3.3 CPU SMDA 完整签名库镜像

使用 [Dockerfile.smda.cpu-serve](../Dockerfile.smda.cpu-serve)，直接启动 `engine.app:app`，仅提供生产端口 `18001`。构建、签名卷初始化、全接口验收、导出与离线导入见 [P10 纯 CPU 生产交付说明](DOCKER_P10.md#2-纯-cpu-生产镜像engineappapp)。

该镜像内嵌发布模型、融合策略和**已初始化的整套签名运行卷**，启动直接读 `/app/signatures`，无需 seed。黑白名单种子及原始 CSV 仅在需要离线首建签名卷时留在构建侧。日更要跨容器保留，请按交付说明挂载新的 Docker 命名卷。CPU 纯模型 `Dockerfile.smda` 仍是另一个评估配置。两个镜像不可混用；旧 Web 客户端仍应连接单独的 Web 兼容入口。

### 3.4 初始化生产签名卷（不内嵌运行卷的部署）

生产入口（`engine/app.py`）和 Web 兼容入口（`engine/web_compat.py`）**共用这一个卷**：先做精确 SHA-256 黑名单和适用的模糊黑名单检查；均未命中且无查询错误时，合法 PE 的本地 SHA-256 命中白名单才返回 Benign，不调用特征提取或模型。文件无效、白名单缺失/损坏、黑名单检查异常都不能借白名单放行。目录中文件超过原有的 64 MiB 模糊读取上限时也不会走白名单短路。

开发入口（`engine/dev/app.py`）**不读取任何签名库**：纯模型诊断契约，也不提供 `/update-signatures`。

`CODEFENDER_HASH_DB_DIR` 现在只是**初始化种子目录**（首建卷时读一次），运行期不再读取；旧的 nkrepo 三族哈希库（SHA256/MD5/fuzzy）及其装载、预检、热切换代码已整体退役。

下列示例仅适用于未嵌入运行卷、仍暂存种子的标准镜像。CPU SMDA 生产镜像不要执行此步骤。以标准生产镜像为例，**构建之后、首次启动之前**执行（先把 HOST_SEED_DIR 设为主机上含下列两份文件的绝对目录）：

```bash
docker volume create codefender-c3-prod-signatures
docker run --rm --entrypoint python3 \
  -v codefender-c3-prod-signatures:/var/lib/codefender/signatures \
  -v "$HOST_SEED_DIR:/seed:ro" codefender-c3:prod \
  -m engine.signature_seed --volume /var/lib/codefender/signatures \
  --blacklist /app/signatures \
  --allowlist /seed/sha256_allowlist.sqlite3 \
  --ownership-csv /seed/malicious_search_20261201_145543.csv
```

- 白名单种子是种子目录中的 signature-seeds/allowlist/sha256_allowlist.sqlite3。黑名单种子是镜像构建时暂存的当前 `MD5_DISABLED` 版本；如直接在宿主机执行初始化命令，--blacklist 应指向 CURRENT 文件所指向的实际发布目录，不能传 CURRENT 文件或含 releases 的上级目录。
- --ownership-csv 必须是构建这版黑名单用的**完整原始 CSV**。现有模糊表只保存每个指纹的一条代表记录，不能凭该表推断共享所有者。初始化离线重建并校验映射，在全部校验通过后才写入启用指针。请现场预留初始化临时数据库、当前/上一版本及一套暂存版本所需磁盘空间；首版 400 万级数据初始化耗时应以部署机实测为准。
- 持久卷与 /app/signatures 隔离；启动时缺失、未初始化或布局损坏会报错（`CODEFENDER_REQUIRE_HASH_DB=1`），不会无声重置为镜像种子。把它设为 0 时降级为**无签名预检的纯模型**并打 ERROR 日志——旧库已退役，降级不再有“回退旧库”这一档。容器重启/重建时继续挂同一个卷，保留已发布的日更。初始化命令拒绝非空卷；失败后先查原因，不要清空已上线的卷。每卷只允许一个生产进程写入；多个实例请独立部署并向各自投递，勿共享同一写卷。
- 日更接口不检查应用层 Token：任何能访问上传路由的客户端都可以更改黑白名单。生产须通过网络访问控制或带鉴权的反向代理限制上传、查询及取消路径，不对公网暴露管理接口。卷保留已启用和上一组版本；需要回退时先停写者并备份整卷，按运维流程恢复一致卷快照，不单独覆盖任一 SQLite 库。不要将生产卷挂到 Web 的 /app/signatures。
- 签名删除后体积自动回收，不需要人工运维。分片以 SQLite 的 auto_vacuum=INCREMENTAL 建库，删除签名产生的空闲页会通过增量回收还给文件系统。存量卷在服务启动后由后台线程逐个转换（转换需要临时空间约为该分片大小），转换进度见 `GET /admin/config` 的 `hash_db.compaction`：`pending` 是仍待转换的分片数，`converted` 是已转换数，`failed` 是转换失败数（通常是磁盘空间不足或分片正被占用）。`pending` 归零后卷即完全可回收。新建卷的分片天然带该模式，无需转换。

### 3.5 检查与更新

```bash
curl http://127.0.0.1:18001/readyz
curl http://127.0.0.1:18001/health
curl http://127.0.0.1:18001/admin/config
docker logs --tail 100 codefender-c3-prod
docker exec codefender-c3-prod tail -n 100 /var/log/supervisor/codefender_err.log
```

标准镜像通过 `/admin/config` 检查 `env_profile=prod`、`engine_mode=hash_db+model`、`require_hash_db=true`。代码、模型或镜像内签名快照更新后需**重建镜像并重建容器**，仅 `docker restart` 不会载入新镜像内容。已有的持久签名卷不会被重建的镜像覆盖。

生产默认不开开发接口。对外部署请通过鉴权反向代理暴露所需业务路由，不要公开 `/admin/config`、`/reload-model`、`/update-signatures` 或完整诊断入口。

## 4. 接口返回数据差异

以下对照主要适用于 `/predict-single` 和 `/predict-directory`；除本文单独说明的生产签名日更路由外，管理、探针及 `/model-info` 沿用共享契约。

下表按**入口**划分：`engine/app.py` = 生产精简，`engine/dev/app.py` = 开发诊断，`engine/web_compat.py` = Web 兼容。

| 数据/能力 | 生产精简（18001） | 开发诊断（18002） | Web 兼容（本例 8001） |
|---|---|---|---|
| `SHA256`、`IsMalicious`、`Packed` | 保留 | 保留 | 保留 |
| `MD5` | 仅 /predict-single 保留；/predict-directory 的 Results 不返回 | 保留 | 保留 |
| `ScanResult.VirusName` | 统一业务命名 | 与生产一致 | 沿用原 Web 契约，不保证包含 |
| `CRC32`、`FileName`、`FileSize`、`Score`、`Status`、`StatusLabel` | 移除 | 保留 | 保留 |
| `ScanResult.PerModelScores` | 移除 | 保留成功参与集成的模型分数 | 保留 |
| `ScanResult.PerModelPreds`、`PerModelDetails` | 移除 | 移除 | 保留（按结果提供） |
| `ScanResult.ModelStats` | 移除 | 保留统计/排除原因，移除 `AggregatedModels` | 沿用原结构 |
| 漂移证据、异常分数、哈希命中信息及耗时 | 移除 | 按检测路径提供；并非每个结果都有 | 沿用原结构 |
| 目录汇总 | 仅 5 个计数，超时并入 `ErrorCount` | 保留计数、`TimeoutCount`、目录和耗时 | 沿用原结构 |
| `/predict-stream` | 不提供 | 提供 NDJSON 诊断流 | 提供 NDJSON 兼容流 |

开发接口明确删除的字段路径是 `ScanResult.PerModelPreds`、`ScanResult.PerModelDetails`、`ScanResult.ModelStats.AggregatedModels`，字段直接不存在，不是返回 `null`。

哈希命中展示规则：生产/开发使用 `ScanResult.VirusName`，Web/开发保留的 `StatusLabel` 同步采用下表；Web 的 `ScanResult` 不新增 `VirusName`。

| 实际命中类型 | 展示名称 |
|---|---|
| SHA256 | `Malicious` |
| TLSH、SSDeep | `Suspicious` |
| MD5、imphash、authentihash | `Malicious`（不变） |

只调整展示名称，不改变预检顺序、`Status=1`、`IsMalicious=true`、`Score=1.0` 或目录计数；TLSH/SSDeep 命中仍计入原有 `MaliciousCount`，不新增 Suspicious 计数。fuzzy 命中记录的关联 SHA256 不代表 SHA256 精确匹配。

模型命名保持不变：良性为 `Benign`，恶意为 `Generic.ML.Low/Medium/High`。开发状态仍可为 `Status=2`（`DriftSuspect`），不要仅按状态码是否非零判断恶意，以 `IsMalicious` 为准。

### 4.1 生产单文件返回

```json
{
  "MD5": "f9cec765e2b106c5e4e91e3e5b4d9d68",
  "SHA256": "f21b30a4d1f441b89da6fc75b575a5417a70cfbefa2413d6b4de911531e30727",
  "IsMalicious": false,
  "ScanResult": {
    "VirusName": "Benign",
    "Packed": {
      "IsPacked": false,
      "PackerName": "",
      "IsArchive": false,
      "ArchiveName": ""
    }
  }
}
```

目录返回为 `{ "Summary": {...}, "Results": [...] }`。Summary 仅有 `TotalFiles`、`ScannedFiles`、`MaliciousCount`、`BenignCount`、`ErrorCount`；成功条目为 `SHA256`、`FilePath`、`IsMalicious`、`ScanResult`（不含 `MD5`），失败条目用 `Error` 代替 `ScanResult`，不能把失败条目的 `IsMalicious=false` 当成良性。

### 4.2 开发单文件返回（节选）

除生产业务字段外，保留以下诊断结构；示例省略其他模型和字段，数值仅用于展示结构：

```json
{
  "Status": 0,
  "StatusLabel": "Benign",
  "IsMalicious": false,
  "Score": 0.4280683398246765,
  "ScanResult": {
    "VirusName": "Benign",
    "PerModelScores": { "MalConv": 0.28502440452575684 },
    "DriftEvidence": { "surface": 0, "structure": 0, "global": 0 },
    "SampleDriftType": "none",
    "AnomalyScore": 0,
    "IsDriftCandidate": false,
    "ModelStats": { "TotalModels": 33, "OkModels": 23, "SkippedModels": 10, "ErrorModels": 0 }
  }
}
```

## 5. API 速查

本节用于部署速查。完整请求格式、返回示例和错误处理见 [API 接口文档](API_REFERENCE.md)。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/livez`、`/readyz` | 存活/就绪探针 |
| GET | `/health`、`/metrics`、`/model-info` | 状态、运行指标、模型信息 |
| POST | `/predict-single` | multipart 上传 `file`；查询参数 `include_de` 默认 `true`（可通过 `CODEFENDER_INCLUDE_DE` 覆盖） |
| POST | `/predict-directory` | 查询参数 `directory` 必填，`recursive` 默认 `true`。生产、开发、Web 兼容三个入口的 `include_de` 均默认 `true`，与单文件接口使用同一个 `CODEFENDER_INCLUDE_DE` 配置 |
| POST | `/predict-stream` | 开发和 Web 兼容入口，multipart 上传，NDJSON 进度及结果；生产入口不提供 |
| GET / POST | `/admin/config` | 查询/调整共享运行配置 |
| POST | `/reload-model` | 重载模型，限内部运维 |
| POST | `/update-signatures` | 生产和 Web 兼容入口：接收 ZIP，HTTP 202 仅表示受理；开发入口不提供 |
| GET | `/update-signatures/jobs/{job_id}` | 生产与 Web 兼容，免应用层鉴权查询任务状态 |
| POST | `/update-signatures/jobs/{job_id}/cancel` | 生产与 Web 兼容，免应用层鉴权取消签名更新任务 |

### 生产签名日更

适用入口：生产和 Web 兼容都提供签名管理接口；共享启动时共用一个签名运行卷，开发入口不提供签名管理。上传、查询和取消均不要求应用层 Token，必须用网关鉴权或内网访问控制保护这些路由。以下命令的 `18001` 是共享生产口示例；`start_local.sh` 单生产默认用 `8000`，镜像按实际端口映射访问。签名测试应使用隔离的运行卷。

POST /update-signatures 仅接收一个 multipart 文件字段 file，扩展名 .zip；不再接收旧接口的 dir_path、week_id 等参数。包内不需要清单文件，操作完全由 CSV 所在目录决定。ZIP 直接包含下面四个操作目录之一或其子集：目录可省略，也可以保留为空目录；有内容的目录可包含多个自定义名称的扁平 CSV。包内不接受其他路径的文件。如果整个包没有 CSV，照常返回 `202`，任务最终为 `no_changes`，不会发布新版本或改动黑白名单。

| ZIP 目录 | 作用 |
|---|---|
| blacklist/add/ | 必填 sha256，可带 length、name、ssdeep、tlsh、imphash、authentihash、rich_header_hash；放入这个目录即视为明确加入黑名单，不要求旧威胁标注列。 |
| blacklist/delete/ | 只需 sha256；静默删除精确记录及其已有模糊签名关联，即使精确记录已不存在也会删除关联。 |
| allowlist/add/ | 只需 sha256；增加精确 SHA-256，不分桶。 |
| allowlist/delete/ | 只需 sha256；静默删除。 |

CSV 用 UTF-8（可带 BOM），有表头；SHA-256 须为 64 位十六进制。可分别用不同 ZIP 投递新增/删除，也可同包投递。同一批同一名单内删除优先，匹配的新增整行不处理；跨黑白库操作彼此独立，预测仍以黑库优先。共享模糊键直到最后一个 SHA-256 所有者被删除才移除；代表被删时按剩余 SHA-256 排序选择替代者，并同步其大小和名称。生产 HDB/MD5 导入未启用，响应 MD5 文件标识不受影响。

默认限额为 ZIP 128 MiB、展开总量 512 MiB、单个 CSV 256 MiB、最多 64 个 CSV 和 100 万行；不接受嵌套路径、重名、加密或分卷压缩包。反代请求体限额需为 multipart 预留开销（例如 129 MiB）。上传持久化后返回 HTTP 202 和 job_id；轮询状态到 published 或 no_changes 即完成，failed 则保留上一有效版本。相同 ZIP 字节已有排队或运行中任务时，重复提交会返回同一任务；正在取消的任务不会被重新使用。任务成功后再次提交同一包按数据幂等处理，通常为 no_changes。任务仅返回汇总计数和版本，不逐条报告未命中删除或黑白重合。

```bash
curl -f -F "file=@daily.zip" http://127.0.0.1:18001/update-signatures
curl -f http://127.0.0.1:18001/update-signatures/jobs/替换为job_id
curl -fsS -X POST http://127.0.0.1:18001/update-signatures/jobs/替换为job_id/cancel
```

排队任务取消后立即返回 HTTP `200` 和 `cancelled`；运行中任务返回 HTTP `202` 和 `cancelling`，在当前 SQLite 操作或文件处理结束后的安全检查点停止，请继续用 GET 查询终态。重复取消返回当前取消状态；不存在的任务返回 `404`，已发布、无变更或失败的任务返回 `409`。取消不会切换签名库版本，也不会回滚已发布的任务。

```bash
# 生产单文件检测；省略 include_de 使用服务默认值 true。Windows PowerShell 建议使用 curl.exe
curl -F "file=@sample.exe" "http://127.0.0.1:18001/predict-single"

# directory 是模型服务所在机器/容器可访问的绝对路径，不是客户端路径
curl -X POST -G "http://127.0.0.1:18001/predict-directory" \
  --data-urlencode "directory=/data/samples" --data-urlencode "recursive=true" \
  --data-urlencode "include_de=true"

# Web 兼容流式检测；开发诊断流将地址换成已启用的 18002
curl -N -X POST "http://127.0.0.1:8001/predict-stream?include_de=true" -F "file=@sample.exe"
```

- 检测按内容识别 PE，不依赖扩展名；`include_de=false` 会跳过依赖反汇编/图特征的模型，不能视为全部 33 个模型已执行。
- 同步接口非法文件返回 HTTP 错误；流式接口可能已返回 HTTP 200，再用终止 `error` 事件报告失败。客户端必须检查 NDJSON 的 `progress`、`result`、`heartbeat`、`error` 事件，不能只看 HTTP 状态。
- 三个入口共享配置及重载状态：在开发入口修改配置也会影响同进程的生产/Web 入口。
- 开发默认支持 `runtime_config.json`，优先级为运行时 API > 覆盖文件 > 环境变量 > 默认值。上面的共享启动例禁用了文件；如需落盘覆盖，去掉 `CODEFENDER_RUNTIME_CFG_DISABLE`。标准生产配置禁止文件读写，`persist`/`reload_file` 请求返回 409；内存修改不持久化。
- 各入口的 `/docs` 和 `/openapi.json` 可查看请求参数；生产裁剪及开发诊断字段以本节和对应投影代码为准。

## 6. 延伸文档

- [全部文档索引](INDEX.md)
- [完整 API 接口文档](API_REFERENCE.md)
- [开发响应字段](DEV_RESPONSE_FIELDS.md)
- [SMDA 后端](SMDA_BACKEND.md)
- [测试指南](TESTING.md) / [Docker 测试脚本](DOCKER_TEST_SCRIPTS_USAGE.md)
- [训练说明](../train/README.md) / [模型论文](PAPERS.md)
