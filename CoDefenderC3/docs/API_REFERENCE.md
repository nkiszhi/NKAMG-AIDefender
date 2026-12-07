# CoDefenderC3 模型服务 API 接口文档

核对日期：2026-12-06｜适用对象：客户端、测试、部署与运维同事

本文以生产入口 `engine.app:app` 为准，单独标注开发和 Web 兼容入口的差异。本文不包含上层 Web 网关（`web/FastAPI`）的接口。示例中的文件、哈希、模型数量、任务 ID 和版本均用于说明格式，不代表现场检测结果。

## 1. 连接方式

| 启动方式 | 暴露的入口 | 默认地址或端口 |
|---|---|---|
| Linux `bash start_local.sh` | 仅生产，CPU 推理、默认 SMDA | `http://127.0.0.1:8000` |
| CPU SMDA 镜像（`Dockerfile.smda.cpu-serve`） | 仅生产，读取容器内 `/app/signatures` 的完整签名运行卷 | 容器端口 `18001`；客户端使用部署方提供的宿主机映射或网关地址 |
| `python -m engine.serve` | Web 兼容 / 生产 / 可选开发，共享模型进程 | Web `0.0.0.0:8000`；生产 `127.0.0.1:18001`；开发启用后 `127.0.0.1:18002` |

`0.0.0.0` 是监听地址，不是远程客户端要访问的地址。共享启动时，`8000` 默认是 **Web 兼容**，不是生产；项目的共享启动示例将 Web 兼容口改为 `8001`。开发入口需设置 `CODEFENDER_ENABLE_DEV_API=1` 或单独启动 `engine.dev.app:app`。

下面用 Linux/Bash 演示；Windows PowerShell 请用 `curl.exe`，并按 PowerShell 语法设置变量和续行。本地联调先确认就绪，再发扫描请求：

```bash
BASE=http://127.0.0.1:8000  # 单独运行 start_local.sh；按实际生产地址替换
curl -fsS "$BASE/readyz"
```

返回 HTTP `200` 且 `ready: true` 后再扫描。各入口均提供 `GET /docs`（Swagger UI）、`GET /redoc` 和 `GET /openapi.json`；动态响应中未完整写入 OpenAPI 的字段见本文。

## 2. 路由总览

| 方法 | 路径 | 生产 | 开发 | Web 兼容 | 用途 |
|---|---|---|---|---|---|
| GET | `/livez` | ✓ | ✓ | ✓ | 进程存活 |
| GET | `/readyz` | ✓ | ✓ | ✓ | 模型就绪 |
| GET | `/health` | ✓ | ✓ | ✓ | 模型健康与标识 |
| GET | `/model-info` | ✓ | ✓ | ✓ | 当前模型文件与集成摘要 |
| GET | `/metrics` | ✓ | ✓ | ✓ | JSON 运行指标 |
| POST | `/predict-single` | ✓ | ✓ | ✓ | 上传并扫描单个 PE |
| POST | `/predict-directory` | ✓ | ✓ | ✓ | 扫描服务端目录 |
| POST | `/predict-stream` | — | ✓ | ✓ | 单文件 NDJSON 流式检测 |
| GET | `/admin/config` | ✓ | ✓ | ✓ | 查询运行配置 |
| POST | `/admin/config` | ✓ | ✓ | ✓ | 修改允许在线设置的配置项 |
| POST | `/reload-model` | ✓ | ✓ | ✓ | 重载集成模型 |
| POST | `/update-signatures` | ✓ | — | ✓ | 上传黑白名单更新 ZIP |
| GET | `/update-signatures/jobs/{job_id}` | ✓ | — | ✓ | 查询更新状态 |
| POST | `/update-signatures/jobs/{job_id}/cancel` | ✓ | — | ✓ | 请求取消更新 |

响应默认是 JSON，`/predict-stream` 例外。常规响应头带 `X-Request-ID`；排查请求时记录该值、接口、时间和 HTTP 状态。`400`、`413` 等错误通常在 JSON 的 `detail` 中说明原因，FastAPI 参数校验错误（`422`）的 `detail` 通常是数组。

## 3. 探针与模型信息

```bash
curl -sS "$BASE/livez"
curl -sS "$BASE/readyz"
curl -sS "$BASE/health"
curl -sS "$BASE/model-info"
curl -sS "$BASE/metrics"
```

- **`GET /livez`**：`200`，例如 `{"alive":true,"uptime_sec":87,"uptime_human":"00:01:27"}`。只检查进程，不访问模型。
- **`GET /readyz`**：已加载返回 `200`，例如 `{"ready":true,"model_count":33,"view_count":15}`；未加载返回 `503`，字段为 `ready: false`、`reason`、`model_path`。用它判断是否开始发送检测请求。
- **`GET /health`**：返回 `status`、`started_at`、`model_path`、`model_md5` 和实际加载的 `model_count`。加载异常时可能仍返回 HTTP `200`，但 `status: "error"`、`model_count: 0`；不要用它替代 `/readyz`。
- **`GET /model-info`**：返回 `file`、`status` 和 `ensemble`；未加载时为 `status: "not_loaded"`、`ensemble: null`。文件无法读取元数据时，`file` 除 `path` 外的字段可为 `null`；文件存在但计算摘要失败时 `md5` 可为 `"read_error"`。`size_mb` 按 1024² 字节换算。
- **`GET /metrics`**：返回 JSON，而不是 Prometheus 文本。包括 `total_requests`、`uptime_sec`、`models_loaded`、已加载时的 `model_count`，以及 `hash_db_enabled`、`hash_db_mode`、`signature_volume`、`allowlist_enabled`、`black_version`、`white_version` 等签名状态。

`/health` 和 `/model-info` 仅当 MalGraph 模型可用时在顶层增加 `"malgraph": true`；否则省略，不返回 `false`。`model_count` 是实际加载的集成模型数量，不是每个样本实际参与推理的模型数，也不要写死为 `33`。

下面示例里的 `model_path` 取决于部署用的 ini：当前交付镜像（`codefender-c3:smda-p10-main2`）是 `/app/published_model/trained_models_runtime.pkl`；main 分支的 ini 指向 `trained_models_runtime_mg.pkl`。

**`/health` 示例**

```json
{
  "status": "ok",
  "started_at": "2026-12-06 10:00:00",
  "model_path": "/app/published_model/trained_models_runtime_mg.pkl",
  "model_md5": "f9f0cdcf925afa195662285a09b9cde7",
  "model_count": 33,
  "malgraph": true
}
```

**`/model-info` 示例**

```json
{
  "file": {
    "path": "/app/published_model/trained_models_runtime_mg.pkl",
    "size_bytes": 916787387,
    "size_mb": 874.32,
    "last_modified": "2026-12-03T11:19:46",
    "md5": "f9f0cdcf925afa195662285a09b9cde7"
  },
  "status": "loaded",
  "ensemble": { "model_count": 33, "view_count": 15 },
  "malgraph": true
}
```

## 4. 文件检测

输入是 PE 文件（例如 EXE、DLL），按文件内容识别，不依赖扩展名。三个入口的检测参数 `include_de` 默认都是 `true`，服务可通过 `CODEFENDER_INCLUDE_DE` 修改启动默认值；若调用方必须使用完整特征，可显式传 `?include_de=true`。传 `false` 会跳过 D/E 深度特征提取（含相关反汇编和图分析），并可能减少参与模型；不等于关闭模型推理。在生产或 Web 兼容入口，启用签名库时可先由黑白名单命中直接给出结果。

### 4.1 POST /predict-single

请求体为 `multipart/form-data`，必填文件字段 `file`；`include_de` 放在 URL 查询串，不放在表单。默认单次文件上限 **128 MiB**（`CODEFENDER_MAX_UPLOAD_BYTES`）。以下省略查询参数，使用服务默认行为。

```bash
curl -sS -F 'file=@./sample.exe' "$BASE/predict-single"
```

**生产响应（HTTP 200）**

```json
{
  "MD5": "f9cec765e2b106c5e4e91e3e5b4d9d68",
  "SHA256": "f21b30a4d1f441b89da6fc75b575a5417a70cfbefa2413d6b4de911531e30727",
  "IsMalicious": false,
  "ScanResult": {
    "VirusName": "Benign",
    "Packed": { "IsPacked": false, "PackerName": "", "IsArchive": false, "ArchiveName": "" }
  }
}
```

使用 `IsMalicious` 作为检测结论，`VirusName` 用于展示。模型可返回 `Benign`、`Generic.ML.Low`、`Generic.ML.Medium` 或 `Generic.ML.High`。精确 SHA-256 黑名单命中展示为 `Malicious`；TLSH/SSDeep 命中展示为 `Suspicious`，仍然是 `IsMalicious: true`。生产响应不含模型分数、逐模型诊断或签名命中详情。

### 4.2 POST /predict-directory

该请求没有请求体。参数全部放在 URL 查询串：

| 参数 | 类型 | 必填 / 默认 | 说明 |
|---|---|---|---|
| `directory` | 字符串 | 必填 | **服务进程所在机器或容器**可读的绝对目录，不是客户端本地路径。容器部署应使用容器内路径。 |
| `recursive` | 布尔 | `true` | 是否扫描子目录；`false` 只扫描当前层。 |
| `include_de` | 布尔 | `true` | 与单文件一致，可由服务配置修改默认值。 |

```bash
curl -sS -G -X POST "$BASE/predict-directory" \
  --data-urlencode 'directory=/data/samples/benign' \
  --data-urlencode 'recursive=true'
```

一次默认最多处理 **500 个有效 PE**（`CODEFENDER_MAX_BATCH_FILES`），超限会拒绝本次请求，不是分页或截断。下例展示 HTTP `200` 内同时包含成功和失败的条目：

```json
{
  "Summary": {
    "TotalFiles": 2,
    "ScannedFiles": 1,
    "MaliciousCount": 0,
    "BenignCount": 1,
    "ErrorCount": 1
  },
  "Results": [
    {
      "SHA256": "f21b30a4d1f441b89da6fc75b575a5417a70cfbefa2413d6b4de911531e30727",
      "FilePath": "/data/samples/benign/sample.exe",
      "IsMalicious": false,
      "ScanResult": {
        "VirusName": "Benign",
        "Packed": { "IsPacked": false, "PackerName": "", "IsArchive": false, "ArchiveName": "" }
      }
    },
    {
      "SHA256": "",
      "FilePath": "/data/samples/benign/sample2.exe",
      "IsMalicious": false,
      "Error": "analysis_timeout: no valid model predictions"
    }
  ]
}
```

- `TotalFiles` 只数识别出的有效 PE；`ScannedFiles` 只数检测成功的条目，命中签名直接返回的条目也计入成功。`MaliciousCount`、`BenignCount` 均从成功条目统计；`ErrorCount` 包含条目超时。
- 生产目录条目不含 `MD5`。成功条目有 `ScanResult`；失败条目有 `Error`，`SHA256` 可能为空。**不要把失败条目的 `IsMalicious: false` 判为良性。**
- 目录不存在或有效 PE 超限返回 `400`；目录没有文件或没有有效 PE 返回 `404`；未传必填参数返回 `422`。

### 4.3 POST /predict-stream（仅开发和 Web 兼容）

上传格式及 `include_de` 参数与单文件接口相同。客户端逐行读取 `application/x-ndjson`，不要把整个响应当成一个 JSON 对象。使用反向代理时应避免缓存和缓冲，并为扫描留出足够的读取超时。

```bash
WEB_BASE=http://127.0.0.1:8001  # 项目共享启动示例的 Web 兼容地址
DEV_BASE=http://127.0.0.1:18002 # 确认开发入口已启用
curl -sS -N -F 'file=@./sample.exe' "$WEB_BASE/predict-stream"
curl -sS -N -F 'file=@./sample.exe' "$DEV_BASE/predict-stream"
```

| `event` | 含义与字段 |
|---|---|
| `progress` | `data` 携带阶段/模型状态，入口不同，阶段名及附加字段不可混用。 |
| `heartbeat` | 当前没有新事件时的保活，不代表任务完成。 |
| `result` | 终止事件，`data` 为该入口的单文件结果（开发诊断或旧 Web 结构）。可能直接收到 `result`，没有前置进度事件。 |
| `error` | 终止事件，`detail` 为失败原因；开发入口另带 `status_code`。 |

流已经开始时，扫描失败仍可能是 HTTP `200`；只有读到 `result` 才视为完成。连接结束但无终止事件，应作为未正常完成处理。断开流连接也不等于立即停止后台扫描。

### 4.4 入口兼容与常见错误

开发入口不做签名预检，提供 `Score`、`ScanResult.PerModelScores` 和按执行路径产生的漂移/模型统计；省略 `ScanResult.PerModelPreds`、`ScanResult.PerModelDetails`、`ScanResult.ModelStats.AggregatedModels`。Web 兼容入口保留旧 Web 所需字段，包括旧逐模型结构，不保证有 `ScanResult.VirusName`。旧 Web 客户端不要直接改接生产精简口。开发专用字段详见仓库 [开发响应字段](DEV_RESPONSE_FIELDS.md)。

| HTTP 状态 | 检测接口上的常见原因 |
|---|---|
| `400` | 空文件、同步接口无效 PE、目录不存在或超出批量上限。 |
| `404` | 目录中无文件或无有效 PE；也可能是该入口未提供所调用的路由。 |
| `413` | 上传文件超过大小上限。 |
| `422` | 缺少必填文件/查询参数，或参数类型不合法。 |
| `429` | 扫描容量已满；按 `Retry-After: 3` 等待后限速重试。 |
| `504` | 扫描或分析超时。目录条目级超时还可能出现在 HTTP `200` 的 `Error` 里。 |

## 5. 签名库更新（运维）

生产和 Web 兼容入口提供同一套签名管理接口；共享启动时使用同一个生产签名卷。开发入口没有这些路由。**请只在隔离的测试卷上试跑变更，并由网关鉴权或内网访问控制保护上传、查询、取消三个接口**：应用层不校验 Token。

### 5.1 POST /update-signatures

请求体为 `multipart/form-data`，只接受一个 `file` 字段，文件名后缀为 `.zip`。ZIP 根目录直接使用下表的路径，可省略某些操作目录；每个目录内可放多个 CSV，不接受嵌套目录中的文件，也不需要清单文件。

| ZIP 内路径 | CSV 字段及操作 |
|---|---|
| `blacklist/add/` | 必填 `sha256`；可选 `length`、`name`、`ssdeep`、`tlsh`、`imphash`、`authentihash`、`rich_header_hash`。 |
| `blacklist/delete/` | **只需 `sha256`，不需要 TLSH 或 SSDeep**。按 SHA-256 删除精确记录及该 SHA 的模糊归属；仍有其他所有者的共享模糊签名不会被一并删除。 |
| `allowlist/add/` | 只需 `sha256`，增加精确白名单。 |
| `allowlist/delete/` | 只需 `sha256`，删除精确白名单。 |

CSV 用 UTF-8（可带 BOM），首行是表头，`sha256` 必须是 64 位十六进制。同一批、同一名单内对同一 SHA 同时新增和删除时，删除优先；黑白名单彼此独立，扫描时黑名单优先。没有 CSV 的合法 ZIP 可受理，最终为 `no_changes`。

仅删除黑名单时，ZIP 可只含 `blacklist/delete/delete.csv`。以下为格式示例，实际投递前须替换为已确认要删除的 SHA-256：

```csv
sha256
f21b30a4d1f441b89da6fc75b575a5417a70cfbefa2413d6b4de911531e30727
```

限额：ZIP **128 MiB**、展开总量 **512 MiB**、单个 CSV **256 MiB**、最多 **64 个 CSV / 100 万行**。反代请求体限额需另外给 multipart 封装留空间。ZIP 布局非法或表单不合法返回 `400`，大小超限返回 `413`，非 multipart 返回 `415`，繁忙返回 `429`（`Retry-After: 3`），签名更新服务不可用返回 `503`。CSV 内容在后台验证，可能先收到 `202`，随后任务变为 `failed`。

```bash
curl -sS -i -F 'file=@./daily.zip' "$BASE/update-signatures"
```

**HTTP 202 仅表示受理**，保存响应中的 `job_id` 并查询终态。相同 ZIP 字节已有仍排队或运行中的任务时，重复提交会返回同一任务；不要只根据客户端等待时长认定任务失败。

```json
{ "job_id": "9b2106771af14b2096cc317f4455c8bd", "status": "queued" }
```

### 5.2 GET /update-signatures/jobs/{job_id}

```bash
JOB_ID='<替换为受理响应中的 job_id>'
curl -sS "$BASE/update-signatures/jobs/$JOB_ID"
```

有效任务返回 `200`，`status` 的取值如下。任务 ID 无效或未找到返回 `404`；签名库服务未启用时可返回 `503`。

| `status` | 终态 | 客户端处理 |
|---|---|---|
| `queued` / `running` | 否 | 已排队 / 正在处理；间隔轮询，不重复上传作为催办。 |
| `cancelling` | 否 | 已请求取消，等待安全检查点；继续轮询。 |
| `published` | 是 | 更新已发布，读取 `black_version`、`white_version` 和 `counts` 等汇总。 |
| `no_changes` | 是 | 处理成功但没有实际变更，不会发布新版本。 |
| `failed` | 是 | 更新失败，查看 `error`；之前已启用的版本仍保留。 |
| `cancelled` | 是 | 已取消，没有发布该任务的变更。 |

成功终态返回 `rows`（处理的 CSV 数据行数）、`counts`（实际变更汇总）、`black_version` 和 `white_version`。任务不逐条报告删除未命中或黑白重合。应为轮询设置间隔和调用方总时限；轮询超时不等于服务端任务失败或已取消。

**更新已发布示例**（黑名单中删除一条精确记录，无模糊归属变更）：

```json
{
  "job_id": "9b2106771af14b2096cc317f4455c8bd",
  "status": "published",
  "rows": 1,
  "counts": {
    "exact_added": 0,
    "exact_deleted": 1,
    "owners_added": 0,
    "owners_deleted": 0,
    "fuzzy_added": 0,
    "fuzzy_deleted": 0,
    "fuzzy_reassigned": 0,
    "white_added": 0,
    "white_deleted": 0
  },
  "black_version": "b-9b2106771af14b2096cc317f4455c8bd",
  "white_version": "w-seed"
}
```

### 5.3 POST /update-signatures/jobs/{job_id}/cancel

无请求体。复用上传响应中的同一个 `job_id`：

```bash
curl -sS -i -X POST "$BASE/update-signatures/jobs/$JOB_ID/cancel"
```

- `200` / `cancelled`：排队任务已立即取消，或此前已取消。
- `202` / `cancelling`：运行中任务已收到取消请求，请继续查询直到终态。正在执行的 SQLite 或文件操作可能要先运行到安全检查点；重复请求返回当前取消状态。
- `404`：ID 无效或任务不存在。`409`：任务已是 `published`、`no_changes` 或 `failed`。签名服务不可用时可能返回 `503`。

取消不会回滚已经发布的版本。

## 6. 配置与模型管理（运维）

### 6.1 GET /admin/config

读取 `env_profile`、`engine_mode`、`require_hash_db`、`hash_db`、`items`、`disasm_backend`、`malgraph_device` 等。`items` 提供可覆盖配置的值、来源和是否可热更新；`malgraph_device` 在独立 MalGraph 运行时尚未初始化时可为 `null`。

```bash
curl -sS "$BASE/admin/config"
```

### 6.2 POST /admin/config

请求体为 JSON 对象。只接收允许清单中的配置项，键名大小写不敏感。可以在顶层设置，也可用 `overrides` 包装。下例只展示格式；**不要把它当作生产联调命令执行**：

```json
{ "overrides": { "FUZZY_DB_MAX_BYTES": 262144 } }
```

- 成功返回 `status: "ok"`、`applied`、`reset` 等配置摘要。`reset` 请求字段可指定恢复到环境/默认值的配置项，例如 `{"reset":["FUZZY_DB_MAX_BYTES"]}`。
- 默认只改内存，重启后恢复；`hot_reload: false` 的项需重启才能生效。签名卷路径不通过此接口在线切换。共享进程下，任何入口的配置修改都可能影响其他入口。
- `persist: true` 申请将覆盖值落盘，`reload_file: true` 申请重读覆盖文件；覆盖文件被禁用时，两者返回 `409`。不支持的配置项或非法值返回 `400`。

### 6.3 POST /reload-model

无请求体。将新发布的模型文件放入根目录published_model路径下，然后调用接口即可。可选查询参数 `model_path` 为**服务端可读且可信**的模型文件绝对路径；省略时重载当前模型。切换前须确认产物可信且与运行版本匹配。成功返回 `{"status":"reloaded","previous":{...},"current":{...}}`，包含模型路径、数量、视图和大小等摘要。目标不存在返回 `400`，加载失败返回 `500`。重载后用 `/readyz` 与 `/model-info` 确认结果；共享进程下，改动影响所有入口。

## 7. 部署与联调注意事项

1. 通过网关或内网访问控制限制管理路由、服务端路径扫描及诊断入口。探针、模型信息、配置、指标和错误详情可透露内部路径或配置，不宜直接暴露公网。
2. 本地生产脚本默认读取项目根目录的 `signatures/`；CPU SMDA 交付镜像默认读取 `/app/signatures`。两者要求**已初始化的完整运行卷**，种子不是运行卷。单个运行卷只允许一个写进程；需要保留跨容器的签名更新时请使用持久卷。
3. 验收顺序：`/livez` → `/readyz` → `/model-info` → 单文件/目录扫描。仅在隔离签名卷中验证 ZIP 上传、轮询和取消；生产精简口不要测 `/predict-stream`。
4. 使用 Linux 本地测试脚本 `test_api_local.sh` 前先核对目标地址及样本路径。脚本默认跳过签名更新；只在隔离测试卷上使用 `--update-signatures`。

仓库内延伸阅读：[启动与部署](README.md) · [CPU SMDA 镜像交付](DOCKER_P10.md) · [测试指南](TESTING.md)
