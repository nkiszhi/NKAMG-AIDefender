# p10 Docker 构建 / 运行 / 打包

镜像内默认加载 **p10 33 模型（32 视图 + MalGraph）+ top-3 融合**，纯 CPU 生产镜像只打包发布目录中的配套文件，旧 `ensemble.pkl` 仅用于其他镜像或本地回退。

> ⚠️ 当前交付镜像 `codefender-c3:smda-p10-main5` 使用 `published_model/trained_models_runtime.pkl`；
> main 分支的 `codefender.smda.ini` 指向另一套布局（`trained_models_runtime_mg.pkl` + `published_model/runtime`），不要与本镜像混用。

## 1. 构建上下文准备

```bash
cd CoDefenderC3
mkdir -p published_model
RELEASE_DIR=/absolute/path/to/model-release
# 三份文件必须来自同一发布，源码修订必须与镜像一致（包括换行字节）。
cp "$RELEASE_DIR/trained_models_runtime.pkl" "$RELEASE_DIR/fusion_policy.json" \
  "$RELEASE_DIR/manifest.json" published_model/
```

`published_model/` 是唯一发布目录。模型（约 917 MB）、融合策略和清单必须来自同一次发布；更新内嵌文件时重建镜像和容器。只有在另行挂载了受控的模型发布目录时，才在三个文件全部就位后调用 `/reload-model`（不传 `model_path`）。

## 2. 纯 CPU 镜像（engine.app:app，端口 8000）

当前交付两份互斥的 CPU 镜像，均为 Python 3.11+、SMDA 4.3.10 主后端、33 模型发布包、CPU 推理、Uvicorn 单进程，默认端口 8000：

| Dockerfile | 标签 | 签名库 | 交付接口 | 适用 |
|---|---|---|---|---|
| `Dockerfile.cpu.cnvt` | `codefender-c3:cnvt` | **整卷携带** `signatures/` | 生产全套：`/predict-single`（精简投影）、`/predict-single-detail`、`/predict-stream`、`/predict-directory` | 需要 hash 预检和签名日更的生产 |
| `Dockerfile.cpu.txy` | `codefender-c3:txy` | **不携带**，签名层全关 | 只承诺 `/predict-single-detail` 与 `/predict-stream` | 纯模型、无签名库的模型调用 |

两者都不装 CUDA / BinaryNinja，不打入旧 `ensemble.pkl`，不动用 supervisor，均用 `/readyz` 做健康检查。发布模型必须是 `published_model/trained_models_runtime_mg.pkl`，并与同目录 `fusion_policy.json`、`malgraph/` 与 `runtime/` 来自同一次发布。

> ⚠️ 构建前先跑 `python docker/check_published_model.py`，返回 0 才继续。若报 `bundle revision … != source revision …`，说明工作区源码与 bundle 冻结的 `implementation_revision` 不一致（Windows 上常见诱因是 CRLF/LF 行尾变化），必须按 [PUBLISH_BUNDLE_WORKFLOW.md](PUBLISH_BUNDLE_WORKFLOW.md) 重签发 bundle；`CODEFENDER_ALLOW_RUNTIME_MISMATCH=1` 只 waive 包版本，**不能**绕过这道门禁。

### 2.1 带签名库：Dockerfile.cpu.cnvt

构建前必须确认签名卷已初始化且停写，根目录含 `catalog.sqlite3`、`versions/`、`jobs/`：

```bash
cd CoDefenderC3
python docker/check_published_model.py
python docker/stage_signature_volume.py check signatures
python docker/check_context.py --dockerfile Dockerfile.cpu.cnvt
docker build -f Dockerfile.cpu.cnvt -t codefender-c3:cnvt .
```

`signature-seeds/` 只是初始化种子，不进镜像。若没有现成运行卷，先在构建侧离线初始化（不要复制仍在写入的 SQLite）：

```bash
python3 -m engine.signature_seed --volume "$PWD/signatures" \
  --blacklist /absolute/path/to/active-blacklist-release \
  --allowlist /absolute/path/to/sha256_allowlist.sqlite3 \
  --ownership-csv /absolute/path/to/original-blacklist.csv
```

运行与持久化日更：

```bash
docker run -d --name cf-cnvt -p 127.0.0.1:8000:8000 codefender-c3:cnvt

# 需要持久化签名更新时使用全新命名卷；Docker 首次挂载会预填镜像内签名卷。
docker volume create cf-cnvt-signatures
docker run -d --name cf-cnvt -p 127.0.0.1:8000:8000 \
  --mount type=volume,src=cf-cnvt-signatures,dst=/app/signatures \
  codefender-c3:cnvt
```

空宿主 bind mount 会遮蔽镜像内置卷；已有命名卷不会被镜像覆盖。每个写卷只给一个实例使用。`/reload-model`、`/admin/config`、`/update-signatures` 不提供应用层鉴权，生产应置于可信内网或带鉴权的代理后。

### 2.2 不带签名库：Dockerfile.cpu.txy

```bash
cd CoDefenderC3
python docker/check_published_model.py
python docker/check_context.py --dockerfile Dockerfile.cpu.txy
docker build -f Dockerfile.cpu.txy -t codefender-c3:txy .

docker run -d --name cf-txy -p 127.0.0.1:8000:8000 codefender-c3:txy
```

镜像内不存在 `/app/signatures` 与 `/app/signature-seeds`，环境变量显式设置 `HASH_DB_ENABLED=0`、`FUZZY_DB_ENABLED=0`、`REQUIRE_HASH_DB=0`、`REQUIRE_ALLOWLIST=0`，`signature_runtime.acquire()` 直接返回 `None`。`/predict-single-detail` 固定 `precheck='none'`，`/predict-stream` 使用 dev 纯模型实现（逐模型进度、软断开保护），二者都不读签名库。

调用示例：

```bash
curl -sS -X POST http://127.0.0.1:8000/predict-single-detail \
  -F "file=@/path/to/sample.exe"

curl -N -sS -X POST http://127.0.0.1:8000/predict-stream \
  -F "file=@/path/to/sample.exe"
```

### 2.3 通用自检

```bash
curl -s http://127.0.0.1:8000/readyz     # {"ready":true,"model_count":33,...}
curl -s http://127.0.0.1:8000/health     # status=ok，model_count=33
curl -s http://127.0.0.1:8000/model-info # MalGraph 已加载
curl -s http://127.0.0.1:8000/metrics    # cnvt: hash_db.enabled=true；txy: false
```

两个 opt-in（`CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1`、`CODEFENDER_ALLOW_RUNTIME_MISMATCH=1`）已写进 Dockerfile ENV。后者只 waive 包版本，不豁免源码 `implementation_revision`、模型来源或特征契约。`CODEFENDER_INCLUDE_DE=1` 已显式写入，33 模型契约不要改成 `false`。


## 3. GPU 镜像（Dockerfile.smda.gpu）

与训练运行时对齐（python 3.11.17 / torch 2.6.0+cu124 / numpy 2.4.6）：

```bash
docker build -f Dockerfile.smda.gpu --target train \
  --build-arg BASE_PYTHON=python:3.11.17-slim-bookworm \
  --build-arg TORCH_INDEX_URL=https://download.pytorch.org/whl/cu124 \
  --build-arg TORCH_VERSION=2.6.0+cu124 \
  --build-arg TORCHVISION_VERSION=0.21.0+cu124 \
  -t codefender-c3:gpu-p10-train .

# 生产（开启哈希预检，必须先暂存签名库）
python docker/stage_signatures.py
docker build -f Dockerfile.smda.gpu --target serve \
  --build-arg BASE_PYTHON=python:3.11.17-slim-bookworm \
  --build-arg TORCH_INDEX_URL=https://download.pytorch.org/whl/cu124 \
  --build-arg TORCH_VERSION=2.6.0+cu124 \
  --build-arg TORCHVISION_VERSION=0.21.0+cu124 \
  -t codefender-c3:gpu-p10-serve .

docker run -d --name codefender --gpus all -p 8000:8000 codefender-c3:gpu-p10-serve
```

GPU 镜像的 `codefender.smda.gpu-{train,serve}.ini` 同样指向
`/app/published_model/trained_models_runtime.pkl` 并带两个显式开关。

## 4. 验收后导出及离线交付

从通过验收的 CPU 镜像生成归档及校验文件（命令需要 Bash），按交付镜像替换 `<tag>`：

```bash
set -o pipefail
TAG=codefender-c3:cnvt   # 或 codefender-c3:txy
docker save "$TAG" | gzip -1 > codefender-c3-cpu.tar.gz
sha256sum codefender-c3-cpu.tar.gz > codefender-c3-cpu.tar.gz.sha256
```

在目标机（Linux x86_64）验证、导入：

```bash
sha256sum -c codefender-c3-cpu.tar.gz.sha256
docker load -i codefender-c3-cpu.tar.gz
```

## 4.1 MalGraph（33 模型版，历史手工打包说明）

当前 `Dockerfile.cpu.cnvt` / `Dockerfile.cpu.txy` 已直接 `COPY published_model/`，
其中 `malgraph/` 与 `runtime/` 随发布包整目录进镜像，无需再手工复制。
以下命令只供理解发布包结构或离线重建发布目录时参考：

```bash
# 1) 固定运行时：把重训用的 SMDA 5.0.2 整个目录放进镜像
mkdir -p /app/_tools/smda-5.0.2
cp -a <训练环境的 smda 5.0.2 runtime 目录>/. /app/_tools/smda-5.0.2/

# 2) MalGraph 权重与词表
mkdir -p /app/published_model/malgraph
cp best_checkpoint.pt /app/published_model/malgraph/
cp train_external_function_name_vocab.jsonl /app/published_model/malgraph/

# 3) 33 模型 bundle 与融合策略（必须成对放置：融合策略在 bundle 同目录自动加载）
cp trained_models_runtime_mg.pkl /app/published_model/
cp fusion_policy_mg.json        /app/published_model/fusion_policy.json
```

**解释器 ABI**：固定的 SMDA 运行时里的 `lief` 是 CPython 3.11 的二进制扩展，
镜像的解释器必须是 **Python 3.11**（3.10 加载会报 `undefined symbol: PyObject_Vectorcall`）。
把镜像基线换成 3.11 **不会**改变 32 个 p10 模型的输入：实测 3.10 与 3.11 产出的
D/E 特征与训练缓存 **200/200 逐字节一致**。

运行期环境变量见 [USAGE_P10.md](USAGE_P10.md) 第 6 节；
语义与实测差异见 [MALGRAPH_SERVING.md](MALGRAPH_SERVING.md)。

## 5. 故障排查

| 现象 | 原因 / 处理 |
|---|---|
| `retrain artifact is not certified deployable` | 缺 `CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1`（bundle 的 deployable=false） |
| `model package version mismatch` | 运行时与训练 pin 不一致；用匹配的 GPU 运行时，或显式 `CODEFENDER_ALLOW_RUNTIME_MISMATCH=1` |
| `contract-bound extraction bundle required` | 旧代码的 staged_scan 不支持 contract bundle；使用 main（含 `run_contract_staged`） |
| `/health` 仍是旧权重 | 检查实际访问的容器与镜像标签，以及是否覆盖了 CODEFENDER_MODEL_PATH |
| 融合未生效 | 模型同目录缺 `fusion_policy.json`，或可用模型不齐（回退加权平均，`fusion_applied=false`） |
