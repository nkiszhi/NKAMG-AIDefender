# CoDefenderC3

PE 文件检测、特征提取及训练组件。当前部署 `ensemble.pkl` 为 33 模型 / 15 视图；源码还保留 `V11_ensemble` 候选组，配置目录数量不等于当前部署模型数量。`/readyz`、`/health` 和 `/model-info` 均报告实际加载的集成模型数量。

## 使用入口

- [启动与接口说明](docs/README.md)：开发、生产 Docker、Web 接入及三种返回协议。
- [文档索引](docs/INDEX.md)：现行指南、规划与历史记录分类。
- [测试指南](docs/TESTING.md)：契约回归、真实 PE 和管理接口验证。
- [训练指南](train/README.md)：数据集构建、续训、产物验证。
- [模型与论文材料](docs/PAPERS.md)：当前部署清单、候选模型和实现边界。

## p10 部署（当前最新）

- [p10 使用说明](docs/USAGE_P10.md)：32 模型 + top-3 融合的启动、健康检查、阈值与换权重。
- [p10 Docker 构建](docs/DOCKER_P10.md)：CPU / GPU 镜像构建、打包导出、故障排查。
- [权重与代码版本对照](docs/P10_WEIGHTS.md)：原始 bundle / runtime bundle 的 revision 与对应 tag / main。

## 最小启动

### Windows / Linux：只启动生产 API

准备好 [Python 依赖](docs/README.md#21-安装依赖)、配套的 `published_model/` 发布文件和已初始化的签名运行卷后，在仓库根目录运行：

Windows（PowerShell）：

```powershell
.\CoDefenderC3\start_local.cmd
```

Linux（Bash）：

```bash
bash CoDefenderC3/start_local.sh
```

Linux 脚本优先使用项目的 `.venv/bin/python`；没有项目虚拟环境时，优先使用当前环境的 `python3`。也可在任意目录用脚本的绝对路径启动。

脚本以单进程启动 `engine.app:app`，默认监听 Linux `127.0.0.1:8000` / Windows `127.0.0.1:18001`，默认使用 SMDA，普通模型和 MalGraph 都强制用 CPU。启动后通过 `/readyz` 确认 `ready=true`。`/health` 返回 `status`、`started_at`、`model_path`、`model_md5` 和 `model_count`；MalGraph 可用时，`/health` 和 `/model-info` 还会返回顶层 `malgraph: true`。通过 `/admin/config` 确认 `engine_mode=hash_db+model`、`hash_db.allowlist_enabled=true` 和 `disasm_backend=smda`，独立 MalGraph 已加载时 `malgraph_device=cpu`。按 Ctrl+C 停止服务。

Python 优先使用项目的 `.venv`，其次使用当前环境的 `python`，也可通过 `CODEFENDER_PYEXE` 显式指定。模型默认是 `published_model/trained_models_runtime.pkl`；端口和模型路径可分别用 `CODEFENDER_PORT`、`CODEFENDER_MODEL_PATH` 覆盖。

生产入口默认读取项目根目录的 `signatures/`（直接启动 `engine.app:app` 也适用），必须包含 `catalog.sqlite3`、`versions/` 和 `jobs/`。黑白名单种子另放在 `signature-seeds/`，不作为运行卷使用。若运行卷尚未就绪，请把已初始化的整卷放到 `signatures/`，或用 `CODEFENDER_PRODUCTION_SIGNATURE_DIR` 指向其他现成运行卷。首次初始化方法见 [签名卷准备](docs/DOCKER_P10.md#构建侧准备完整签名卷)。运行卷缺失、活动 SHA-256/模糊黑名单或白名单不可用都会拒绝启动，不会降级为纯模型。

仅用于本机验证可信产物：当未显式设置时，脚本默认将 `CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT` 和 `CODEFENDER_ALLOW_RUNTIME_MISMATCH` 设为 `1`，可预先设为 `0` 保留相应门禁。正式部署请使用已通过验收的模型；若提示 `model-input implementation revision mismatch`，仍需使用与当前源码匹配的模型。

### 更新签名库

生产与 Web 兼容入口的签名上传、任务查询和取消不需要 Token；开发入口不提供这些接口。按正常流程启动服务后，可在 Swagger UI 选择 ZIP，或从本机运行下列命令（示例为 Linux 本地默认端口）。上传仍要求已初始化的签名卷和符合[签名 ZIP 格式](docs/README.md#生产签名日更)的包。

```bash
curl -sS -F 'file=@daily.zip' http://127.0.0.1:8000/update-signatures
curl -sS http://127.0.0.1:8000/update-signatures/jobs/替换为job_id
```

HTTP 202 只表示任务已受理；查询返回的 `job_id`，直到 `published`（已发布）、`no_changes`（无变更）、`failed`（失败）或 `cancelled`（已取消）。用 `POST /update-signatures/jobs/{job_id}/cancel` 可取消排队或运行中的任务；若返回 `202 cancelling`，请继续查询直到 `cancelled`。取消不会回滚已发布的签名。**生产部署请在反向代理或网络层限制签名管理路由的访问。**

### Linux：逐项测试本地生产 API

在另一终端启动服务后，可立即从仓库根目录运行；脚本会先轮询 `/readyz`，确认模型加载完成再测试其他接口：

```bash
bash CoDefenderC3/test_api_local.sh
```

脚本默认连接 `http://127.0.0.1:8000`（Linux 本地启动端口）；其他端口用 `--url` 或 `BASE_URL` 指定。目录检测默认分别递归扫描 `/mnt/hgfs/VM_Share/models/testsamples/malicious` 和 `/mnt/hgfs/VM_Share/models/testsamples/benign`，并分别记录结果。可重复指定 `--directory` 来替换默认目录列表。单文件检测按目录顺序选择一个可读 PE，也可用 `--sample` 显式指定。脚本将等待记录、各接口的 HTTP 状态码、完整响应正文和 `PASS` / `FAIL` 汇总写入 UTF-8 TXT，不在终端打印测试结果。默认报告位于仓库根目录的 `.dev/api-test-reports/test_api_local_<时间>.txt`，也可用 `--report PATH` 指定新文件（不覆盖已有报告）。目录扫描会记录每个文件的结果，所以样本多时报告可能较大。

默认最多等待模型 300 秒，可用 `--startup-timeout 600` 调整。若未就绪，脚本会保存等待记录、跳过其余接口并返回非零状态；实际接口测试失败也返回非零状态。默认只测试管理写接口的拒绝路径，不修改服务状态。

要测试实际签名日更，仅在使用**已初始化的隔离签名卷**的实例上运行：

```bash
bash CoDefenderC3/test_api_local.sh --update-signatures
```

脚本默认上传 `/mnt/hgfs/VM_Share/models/vtcsv.zip`，可用 `--signature-zip` 覆盖。HTTP 202 只表示已接收，脚本会继续查询任务，直至 `published` 或 `no_changes` 才判通过。ZIP 必须按已有签名协议将 CSV 放入 `blacklist/add/`、`blacklist/delete/`、`allowlist/add/` 或 `allowlist/delete/`。

### 共享服务（含 Web 兼容和开发接口）

先按[依赖安装说明](docs/README.md#21-安装依赖)准备 Python 环境和 `ensemble.pkl`。从本目录执行：

```bash
CODEFENDER_ENV=dev CODEFENDER_HASH_DB_ENABLED=0 CODEFENDER_FUZZY_DB_ENABLED=0 \
CODEFENDER_REQUIRE_HASH_DB=0 CODEFENDER_RUNTIME_CFG_DISABLE=1 \
CODEFENDER_WEB_COMPAT_HOST=127.0.0.1 CODEFENDER_WEB_COMPAT_PORT=8001 \
CODEFENDER_ENABLE_DEV_API=1 python -m engine.serve
```

Windows 环境变量写法见[开发启动](docs/README.md#22-启动共享模型服务推荐)。共享启动默认 SMDA；显式 `CODEFENDER_DISASM_BACKEND=bn` 才使用已安装并授权的 BinaryNinja。

| 入口 | 示例端口 | 协议 |
|---|---:|---|
| `engine.web_compat:app` | 8001 | 完整 Web 兼容响应及 `/predict-stream` |
| `engine.app:app` | 18001 | 生产业务字段投影 |
| `engine.dev.app:app` | 18002 | 开发诊断，移除三个重复字段 |

三个入口共享运行时，不要分别启动多个 Uvicorn worker。`CODEFENDER_ENV` 控制配置档位，不自动切换返回协议。只启动单独开发接口可用 `dev_model_only.cmd` / `bash dev_model_only.sh`，它不提供 Web 流式入口。

```bash
curl http://127.0.0.1:18002/readyz
curl -X POST "http://127.0.0.1:18002/predict-single?include_de=true" -F "file=@sample.exe"
```

## 目录

| 目录/文件 | 职责 |
|---|---|
| `engine/` | 共享模型运行时、三种 HTTP 契约、响应投影 |
| `feature_extraction/` | fast 特征、SMDA/BN D/E、候选 ProgramIR 缓存 |
| `models/`、`model_registry.py` | 模型实现及通用训练注册；MalGraph 使用特殊管线 |
| `scaner/` | 签名库、静态信息、文件类型和壳检测 |
| `train/`、`experiments/` | 数据集/训练及离线实验；非默认在线自动更新链路 |
| `tools/`、`tests/` | 契约回归、真实 PE 验证与只读冻结校验 |
| `docker/`、`Dockerfile*` | 构建暂存、自检、测试和 CPU/GPU 镜像 |
| `docs/`、`papers/` | 当前指南、历史记录及参考材料 |

## 运行约束

- 样本只做静态分析，不执行待检 PE；Windows 防护拦截应先检查保护历史，不自动关闭防护。
- 训练默认写 `runs/<run-id>/`，不覆盖生产模型；验证后再显式发布。
- 签名库更新和模型重载会修改共享状态，测试时使用独立环境；生产管理接口必须限制访问。
- BinaryNinja 是商业组件；SMDA 后端无需 BN 许可证。模型来源与参考论文不代表严格复现或性能承诺。
