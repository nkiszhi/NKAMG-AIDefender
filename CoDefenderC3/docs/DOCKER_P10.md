# p10 Docker 构建 / 运行 / 打包

镜像内默认加载 **p10 32 模型 + top-3 融合**，旧 `ensemble.pkl` 保留为回退。

## 1. 构建上下文准备

```bash
cd CoDefenderC3
mkdir -p p10
cp /path/to/runs/2026-full-gpu-v2-p10full/trained_models_runtime.pkl p10/
cp /path/to/runs/2026-full-gpu-v2-p10full/fusion_policy_top3.json p10/fusion_policy.json
cp /path/to/ensemble.pkl ensemble.pkl     # 旧版权重，仅用于回退
```

`p10/trained_models_runtime.pkl`（~917 MB）和 `p10/fusion_policy.json`（~145 KB）**不进 git**，按需从运行目录拷贝。

## 2. CPU 镜像（Dockerfile.smda）

```bash
docker build -f Dockerfile.smda -t codefender-c3:smda-p10 .
docker run -d --name codefender -p 8000:8000 codefender-c3:smda-p10

curl -s http://127.0.0.1:8000/health
# model_path=/app/p10/trained_models_runtime.pkl、model_count=32

curl -s -F "file=@/path/sample.exe" "http://127.0.0.1:8000/predict-single?include_de=true"
```

镜像内已设置：

```
CODEFENDER_MODEL_PATH=/app/p10/trained_models_runtime.pkl
CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1
CODEFENDER_ALLOW_RUNTIME_MISMATCH=1
```

> `supervisord` 的 `environment=` 会覆盖容器 ENV；模型路径同时写在
> `codefender.smda.ini` 与 Dockerfile 中，改路径时两处一起改。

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
`/app/p10/trained_models_runtime.pkl` 并带两个显式开关。

## 4. 导出与拷贝

```bash
docker save codefender-c3:smda-p10 -o /tmp/cf-p10.tar
gzip -1 -c /tmp/cf-p10.tar > codefender-c3-smda-p10.tar.gz
sha256sum codefender-c3-smda-p10.tar.gz
rm -f /tmp/cf-p10.tar
```

已构建参考产物：`codefender-c3-smda-p10.tar.gz`（2.07 GB），
SHA256 `d789a96cddbad8b8bce8e9a81f5105108e79179c0f461ef1210b4a973b5a25cb`。
目标机：

```bash
gunzip -c codefender-c3-smda-p10.tar.gz | docker load
docker run -d --name codefender -p 8000:8000 codefender-c3:smda-p10
```

## 5. 故障排查

| 现象 | 原因 / 处理 |
|---|---|
| `retrain artifact is not certified deployable` | 缺 `CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=1`（bundle 的 deployable=false） |
| `model package version mismatch` | 运行时与训练 pin 不一致；用匹配的 GPU 运行时，或显式 `CODEFENDER_ALLOW_RUNTIME_MISMATCH=1` |
| `contract-bound extraction bundle required` | 旧代码的 staged_scan 不支持 contract bundle；使用 main（含 `run_contract_staged`） |
| `/health` 仍是 33 模型 / `/app/ensemble.pkl` | supervisord ini 未改，或镜像未包含 p10 目录 |
| 融合未生效 | 模型同目录缺 `fusion_policy.json`，或可用模型不齐（回退加权平均，`fusion_applied=false`） |
