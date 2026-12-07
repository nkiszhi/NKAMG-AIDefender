# p10 Docker 构建 / 运行 / 打包

镜像内默认加载 **p10 33 模型（32 视图 + MalGraph）+ top-3 融合**，纯 CPU 生产镜像只打包发布目录中的配套文件，旧 `ensemble.pkl` 仅用于其他镜像或本地回退。

> ⚠️ 当前交付镜像 `codefender-c3:smda-p10-main2` 使用 `published_model/trained_models_runtime.pkl`；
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

## 2. 纯 CPU 生产镜像（engine.app:app）

在 Linux x86_64 Docker 构建机，从项目目录执行。生产使用 Dockerfile.smda.cpu-serve；旧 Dockerfile.smda 是无签名预检的评估镜像，不作为本交付物。

### 构建侧准备完整签名卷

构建直接读取项目根目录的 `signatures/`。该目录必须是**已初始化且停写的完整卷**，根目录应含 `catalog.sqlite3`、`versions/` 和 `jobs/`。项目根目录的 `signature-seeds/` 仅作种子，不进 CPU 镜像。先让待处理日更全部完成，停止所有使用该卷的服务后再取快照；不能复制仍在写入的 SQLite 文件。

仅在没有现成运行卷时，在**构建侧**用已安装项目依赖的 Python 环境离线初始化一次。黑名单路径需指向 CURRENT 指定的实际发布目录，有 `MD5_DISABLED` 标记；所有者 CSV 必须是用于生成该版黑名单的完整原始文件。

```bash
# 已有初始化完成的整卷就跳过这条初始化命令。
python3 -m engine.signature_seed --volume "$PWD/signatures" \
  --blacklist /absolute/path/to/active-blacklist-release \
  --allowlist /absolute/path/to/sha256_allowlist.sqlite3 \
  --ownership-csv /absolute/path/to/original-blacklist.csv
```

### 构建镜像

```bash
bash docker/build_smda_cpu.sh codefender-c3:smda-cpu --platform linux/amd64 --progress=plain
```

脚本校验源卷，拒绝活动写者、缺损卷、待处理任务及非空 SQLite WAL/回滚日志。Dockerfile 直接执行 `COPY signatures/ /app/signatures/`，不再建暂存副本；保留目录结构、各版本和作业历史，仅排除本机写锁文件。镜像构建时检查目录、活动/保留版本及其库表。黑白名单种子和原始 CSV 不进镜像。`CODEFENDER_HASH_DB_DIR` 指向空置的 `/app/signature-seeds`，与运行卷路径分开。

镜像校验模型、融合策略的大小/SHA256 及源码修订，并检查 CPU PyTorch、torchvision ABI、SMDA 和生产入口可导入。不安装 CUDA 或 BinaryNinja，不打入旧 `ensemble.pkl`。Uvicorn 单进程启动 `engine.app:app`，容器只提供 `18001`，Docker 健康检查使用 `/readyz`。

### 运行及验收

无需执行 seed，也无需挂载签名卷就能直接运行：

```bash
docker run -d --name cf-smda-cpu -p 127.0.0.1:18001:18001 codefender-c3:smda-cpu
```

不挂载时，后续签名更新只留在该容器的可写层，删除容器即丢失。需要持久化时，将**全新 Docker 命名卷**挂到 `/app/signatures`；Docker 首次挂载时会预填镜像内容，不要设置 `volume-nocopy`。空宿主 bind mount 会遮蔽镜像内置卷。已有命名卷中的数据不会被镜像覆盖，重建镜像也不会更新该卷。升级旧部署时，停止原容器，再把同一个命名卷的挂载目标改为 `/app/signatures`，即可保留日更。每个写卷只给一个实例使用。

下方完整验收命令与上面二选一（使用同一端口）；用未使用过的验收卷名，不要接入正在使用的生产卷。确保 HOST_TEST_DIR 是仅放可信、小体积 PE 测试文件的绝对目录，包含 sample.exe；该文件不要命中黑/白签名以覆盖实际模型推理。验收端口只映射到回环地址；签名更新不要求应用层 Token。

```bash
export HOST_TEST_DIR=/absolute/path/to/benign-pe-fixtures
docker volume create cf-smda-cpu-accept-signatures
docker run -d --name cf-smda-cpu-accept \
  -p 127.0.0.1:18001:18001 \
  --mount type=volume,src=cf-smda-cpu-accept-signatures,dst=/app/signatures \
  --mount "type=bind,src=$HOST_TEST_DIR,dst=/fixtures,readonly" \
  codefender-c3:smda-cpu

docker logs --tail 100 cf-smda-cpu-accept
python3 docker/test_production_api.py --sample "$HOST_TEST_DIR/sample.exe" \
  --server-directory /fixtures --expected-models 32 --isolated-write-tests
```

验收脚本返回 0 才表示所测项目通过。默认不会重载模型或提交签名；全量选项仅用于独立容器和验收卷。分别检测省略 `include_de`、显式为 `true` 和显式为 `false` 的请求，不用成功的健康探针代替推理测试。目录参数是**容器路径**，不是宿主机路径。运行实例还应确认 Docker `health=healthy`，查看 CPU 推理及 SMDA 日志。不加 `--gpus`。`/reload-model`、`/admin/config` 和 `/update-signatures`（含任务查询）不提供应用层鉴权，生产应在可信内网或带鉴权的代理后按路由控制访问。

当前 p10 产物声明 deployable=false，默认拒绝启动。上面的命令面向已验收的 bundle；如只做内部复测，且确认模型来源可信、明确同意包版本差异，可在 docker run 时额外传入 -e CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1 和 -e CODEFENDER_ALLOW_RUNTIME_MISMATCH=1。后者用于本轮 CUDA 训练 wheel 与 CPU wheel 的版本差异，不豁免源码修订/模型源文件校验；两项都不应作为掩盖生产验收失败的手段。

> 已知验收阻塞：当前 p10 bundle 绑定了完整特征输入。生产、开发和 Web 兼容入口的单文件和目录接口省略 `include_de` 时均默认 `true`；不要在 p10 部署中将 `CODEFENDER_INCLUDE_DE` 设为 `false`。以不命中签名的可信 PE 试跑时，显式传 `include_de=false` 仍可能导致单文件 HTTP 500，或目录返回 HTTP 200 但条目标记 `Error`。应在明确快速模式的接口契约并复测通过后交付。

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

从通过验收的 CPU 镜像生成归档及校验文件（命令需要 Bash）：

```bash
set -o pipefail
docker save codefender-c3:smda-cpu | gzip -1 > codefender-c3-smda-cpu.tar.gz
sha256sum codefender-c3-smda-cpu.tar.gz > codefender-c3-smda-cpu.tar.gz.sha256
```

在目标机（Linux x86_64）验证、导入：

```bash
sha256sum -c codefender-c3-smda-cpu.tar.gz.sha256
docker load -i codefender-c3-smda-cpu.tar.gz
```

## 4.1 MalGraph（33 模型版）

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
