# 2026 全模型重训运行手册（T5 / v9 切分，63,946 对）

> 数据切分与门禁依据：`train/RETRAIN_2026_PLAN.md`（v5）
> 选样：**T5（v9）= 63,946 对 / 127,892 样本**（train 33,300 / model_val+calibration 8,998 / test 21,648）
> 基线生产权重 `ensemble.pkl` **本轮全程不动**；候选写 `runs/<run-id>/`，只有门禁全绿才允许发布。

本手册只写**可执行的动作**。每一步都有"通过条件"，不通过就停下，不要往下推。

---

## 0. 产物清单

| 产物 | 位置 | 说明 |
|---|---|---|
| 选样清单 | `docs/test-records/retrain_selection_manifest_2026-11-17_v9.csv` | 127,892 行，逐样本 split 决策 |
| 切分方案 | `docs/test-records/retrain_split_plan_2026-11-17_v9.json` | 月份到 split 的映射、逐格供给、metadata-only AUC |
| 窗口搜索 | `docs/test-records/retrain_split_window_search_2026-11-17.json` | 候选布局与可达对数上界 |
| 定位报告 | `docs/test-records/resolution_report_2026-11-17_v9.json` | 服务器侧定位与完整性结果 |
| 门禁报告 | `docs/test-records/training_gate_report_2026-11-17_v9.json` | 剔除原因分解 |
| 最终训练清单 | `docs/test-records/retrain_training_manifest_2026-11-17_v9.csv` | 门禁后、可直接用于训练 |
| 剔除台账 | `docs/test-records/retrain_excluded_rows_2026-11-17_v9.csv` | 每一条被剔除的样本及原因 |
| 良性 ssdeep | `docs/test-records/benign_ssdeep_2026-11-17.tsv` | 新 BE 集补算的近重复指纹 |

---

## 1. 服务器端：完整性门禁（必须先过）

在**持有样本库的机器**上执行（`zeh@10.134.2.28:44605`）。
只读样本库，只写 `/home/zeh/`。

    cd /home/zeh/retrain_audit
    python resolve_sample_paths.py \
      --manifest selection_v9.csv --root /home/zeh \
      --month-dir 2026-01=malware_2026_01 --month-dir 2026-02=malware_2026_02 \
      --month-dir 2026-03=malware_2026_03 --month-dir 2026-04=malware_2026_04 \
      --month-dir 2026-05=malware_2026_05 --month-dir 2026-06=malware_2026_06 \
      --month-dir 2026-07=malware_2026_07 --month-dir 2026-08=malware_2026_08 \
      --month-dir 2026-09=malware_2026_09 --month-dir 2026-10=malware_2026_10 \
      --benign-dir benign/samples \
      --out-dir resolve_v9 --hash-sample 2000

    python build_training_manifest.py \
      --resolved resolve_v9/resolved_manifest.csv \
      --resolution-report resolve_v9/resolution_report.json \
      --out training_manifest_v9.csv \
      --excluded-out excluded_rows_v9.csv \
      --gate-report gate_report_v9.json

**通过条件**

- 11 个 scope 命中率 **100.00%**，`not_found` 为空；
- 重算 sha256 的抽样中**不一致数 = 0**（若不一致的文件恰好也是长度不一致的截断文件，计入剔除台账即可）；
- 最终清单每行 `(exists, readable, length_match) = (1,1,1)`，标签只有 `0` / `1`；
- **良性侧一行未损失**（截断与不可读只发生在恶意归档上）。

---

## 2. 构建四角色数据集（上游契约层）

训练入口 `train_all.py --split-aware` 走上游 `retrain_loader.py`，它要求
`retrain-four-split-v1` 目录。本地采样器只产出 train/val/test 三档，
因此用 `build_four_split_dataset.py` 转成四角色（`val` 按 sha256 确定性拆成
`model_val` + `calibration`，两者仍在同一时间窗内）。

    python build_four_split_dataset.py \
      --manifest training_manifest_v9.csv \
      --plan split_plan_v9.json \
      --out /home/zeh/retrain_data/v9 --link \
      --calibration-ratio 0.5

**通过条件**

- 输出 `metadata.json`（`split_contract = retrain-four-split-v1`）、`metadata.jsonl`、
  `verified_selection_manifest.csv`、`split_plan.json`、`path_audit.json`；
- 四个角色**每个都有良恶两类**（否则 loader 直接拒绝）；
- 近重复组**没有跨角色**（工具会直接报错，不会静默放行）；
- `--link` 走硬链接，`samples/` 不占额外磁盘（149 GiB 的样本不会复制一遍）。

---

## 3. 冻结契约 + 特征提取（最长的一步，后台跑）

**这两件事必须一起做**：特征契约决定缓存命名空间与掩码，
`train_all.py --split-aware` **不会自动提取特征**（`retrain_run` 里的
`loader.get_split(...)` 明确"no extraction"），
所以缓存必须先填满，训练才能开跑。

    python -B -X utf8 train/extract_split_features.py \
      --dataset /home/zeh/retrain_data/v9 \
      --cache-dir /home/zeh/retrain_cache/v9 \
      --splits train,model_val,calibration,test \
      --profile fast+smda \
      --hard-timeout 600 \
      --package-path /home/zeh/retrain_runtime \
      --report-out /home/zeh/retrain_cache/v9/extraction_report.json

> **为什么有 `--profile`**：受审计的 worker 只能产出 `B01–B07` 与
> `D01–D07 / E03 / E04` 共 16 个特征（6 个视角：V1_byte、V2_byte_stat、
> V6_func_embed、V6_opcode_seq、V6_opcode_stat、V7_graph）。
> 图拓扑族（MalGraph）**不在这个 worker 里**，走独立管线（§5 的说明）。
> 契约在提取前会做一次预检，**不会**先烧掉 12 万个样本才发现特征凑不齐。
>
> 契约文档口径见 `docs/FEATURE_CONTRACT.md`；实现见 `feature_extraction/cache_contract.py`。
> 掩码开关会同时改变指纹与缓存命名空间，掩与不掩**不共用缓存**。

**算力预算（基于 2026-11-17 实测 pilot，不是估算）**

| 项 | 实测 / 推算 |
|---|---|
| **fast 档实测**（B01–B07，2 视角） | 500 样本 / 32 并发 = 57.5s ⇒ **8.70 样本/s**；64 并发实测 **12.5 样本/s** |
| **fast+smda 档实测**（16 特征，6 视角） | 200 样本 / 32 并发 = 613.5s ⇒ **0.326 样本/s** |
| 127,881 样本外推 | fast 档 **≈ 2.8 小时**（64 并发）；fast+smda 档 **≈ 44 小时**（64 并发，按 32 并发实测线性折算） |
| 单样本耗时（引擎侧 pilot） | p50 **2.95s**、mean **48.2s**、p90 63.0s、**max 2,829.9s** |

**两个 profile 的用途不同**：fast 档覆盖字节族模型（MalConv / EmberDNN / NatarajKNN 等），
fast+smda 档额外覆盖 opcode 与图族（OpcodeStatNet / OpcodeLSTM / CallGraphGNN / GraphStatNet 等）。
两档的缓存命名空间不同（契约指纹不同），**不共用缓存**。

**两个必须记住的坑**

1. **600s 是软上限不是硬杀**（SMDA 进程内自限时）。离线必须有外部硬超时，
   否则一个挂死样本会占死一个 worker 槽位。
2. **不要用 p50 乘核数估工期**（会低估两个数量级）。按 mean 估。

**fast+smda 档的覆盖率不是 100%（2026-11-17 实测：200 个里 17 个失败 = 8.5%）**

| 失败类型 | 数量 | 性质 |
|---|---:|---|
| 硬进程超时（600s） | 5 / 200 | 少数超长样本 |
| `SMDA extracted no instructions` | 12 / 200 | 加壳 / 截断 / 非 PE，**数据属性不是缺陷** |

而上游 `retrain_run.checked_batch` **硬性要求全覆盖**（`coverage == 1`、`excluded == 0`）。
⇒ **训练用的数据集必须是"特征可抽取"的子集**：
先抽取，再按抽取成功的样本重建四角色数据集，然后才开训。
不要为了凑满而把失败的样本补零——那正是门禁 D6 禁止的事。

**通过条件**

- train / model_val / calibration 的特征覆盖率 **100%**
  （工具默认不满足就返回退出码 2，不会带着缺口进入训练）；
  test 的失败样本可以保留，但必须**状态可追溯**（门禁 D6）；
- 缓存目录里没有 `status != ok` 的静默条目。

**另一个实测成本（2026-11-17）**：四角色数据集的**硬链接物化**在网络文件系统上
约 **23 样本/s**，127,881 个样本约需 **92 分钟**。
用 `--link` 时**不占额外字节**，但要占 inode；不在同一文件系统时会退化为复制。

**运行位置**：提取必须在 **docker 镜像 `codefender-c3:smda`** 里跑——
镜像带 SMDA / LIEF / Capstone / pefile，而宿主 conda 环境没有这些依赖。
把源码树 bind-mount 到 `/app`、数据集挂 `/data`、缓存挂 `/cache`，
并用 `--user $(id -u):$(id -g)` 让产物归宿主用户所有。

**必须用训练镜像 `codefender-c3:smda-train`**（见 `Dockerfile.smda.train`）：
推理镜像 `codefender-c3:smda` **不含 `train/` 目录**，根本跑不了训练。

**镜像基座必须钉补丁版本**（`python:3.10.21-slim-bookworm`）：
Python 版本进了特征契约（`runtime_packages`），
基座 tag 一漂移（3.10.21 → 3.10.22）**契约指纹就变**，
已缓存的 28 GB 特征与 11 GB 矩阵全部失效、要重算约 4 小时。
钉死后实测：新旧镜像产出的契约指纹一致（`7ea72b57…`），
5 个样本全部命中缓存（`cached`），npz 数不变。

**并发纪律（2026-11-18 实测踩坑）**

| 事项 | 实测 |
|---|---|
| SMDA 每个 worker 派生线程数 | 24 workers ⇒ 主机 load **302**（80 核机器，超订 3.8×） |
| **SMDA 单个 worker 的内存峰值** | **≈4.8 GB**（12 workers ⇒ 容器 57 GB）。这是 SMDA intel 后端的固有开销，不是泄漏 |
| SMDA 提取与训练预检**并发** | SMDA 从 0.82 样本/s 掉到 **0.055 样本/s**；两者都做不完 |
| 主机负载 > 240 时的后果 | SSH 时通时断（banner 握手超时），运维窗口基本关闭 |
| 容器内存上限设得比实际需求低 | 容器在 99% 上限 + 宿主 swap 用满 ⇒ 速率从 0.99/s 掉到 **0.17/s**（抖动，不是算力不足） |

⇒ **提取与训练必须串行**，或给容器加 CPU 配额
（`docker update --cpu-quota 160000 --cpu-period 100000` = 16 核），
不要让两个重 I/O 作业同时跑。

**共享主机上的配比（本轮实际采用）**

    docker run --rm --entrypoint python \
      --cpus 20 --memory 96g \
      ...
      --workers 12 --worker-memory-mb 6144

| 项 | 值 | 理由 |
|---|---|---|
| 并发 | **12** | 11–12 个 worker 实际占用 **25–27 GB** |
| **每 worker 内存上限** | **6144 MB** | **关键**：SMDA 单样本峰值 1–10 GB，不限就 12 个 worker 吃掉 76 GB 并触发 swap 抖动；限到 6 GB 后，畸形样本快速失败（记为 error），而不是拖垮整机 |
| CPU 上限 | **20 核** | 剩 60 核给其他人 |
| 容器内存上限 | **96g** | 要**宽松**：上限低于实际需求就会 swap 抖动（实测速率掉 6 倍）；真正控制占用的是 worker 数与每 worker 上限 |
| 实测速率 | **0.91–1.06 样本/s** | 限内存后反而比不限时快 3.5 倍（没有 swap 抖动，每个 worker 跑得更顺） |
| 主机占用 | **47–50 GB 用 / 75 GB 可用** | 给他人留出 60% 内存，负载 ~20/80 核 |
| 全量 127,881 样本 | **≈ 1.4–1.6 天** | 之后自动进入：扫状态 → 重建子集数据集 → 建矩阵 → 训练 |

> 这条主机是**共享**的。宁可慢，也不要把别人的作业挤死。
> 若后续确认独占，可把并发提到 24–40（速率 0.6–1.0/s），但要先和机器的其他使用者确认。

> **限内存的代价**：超过 6 GB 的样本会 MemoryError 失败，被记为 `error` 并从训练集剔除。
> 这是**可见的、可统计的**损失（台账里有原因），比让整机 swap 抖动要好；
> 若要提高覆盖率，把 `--worker-memory-mb` 调到 10240 并相应减少 `--workers`。

### 3.1 GPU 训练分支（34 个模型）

**这台宿主的 docker 没有 NVIDIA runtime**（`docker run --gpus all` 报
`could not select device driver`），但宿主 conda 环境的 torch 原生带 CUDA
（2× RTX 3090 可见）⇒ **提取在容器、训练在宿主**，两者读同一份缓存与契约。

    /home/zeh/retrain_gpu/bin/python -c "import torch; print(torch.cuda.is_available(), torch.cuda.device_count())"
    # -> True 2

`retrain_gpu` 是 `python -m venv --system-site-packages` 建的，继承宿主的 CUDA torch，
再补 `pefile / scikit-learn / lightgbm / scipy`（**不动共享 conda 环境**）。

    cd /home/zeh/codefender-src
    MODELS=$(/home/zeh/retrain_gpu/bin/python train/list_trainable_models.py)
    CUDA_VISIBLE_DEVICES=0,1 /home/zeh/retrain_gpu/bin/python -X utf8 train/train_all.py --split-aware \
      --dataset /home/zeh/retrain_data/v9 \
      --feature-contract /home/zeh/retrain_cache/v9_full/feature_contract.json \
      --split-cache-dir /home/zeh/retrain_cache/v9_full \
      --models "$MODELS" \
      --baseline /home/zeh/codefender-src/ensemble.pkl \
      --run-dir /home/zeh/runs --run-id "2026-full-gpu" \
      --epochs 20 --patience 3 --device cuda

### 3.2 MalGraph 独立分支（1 个模型）

MalGraph 是 special 占位，**必须用 SMDA 5.0.2 的隔离运行时**
（生产镜像是 4.3.10，两者不可混用）。

    # 隔离运行时（已就位）
    /home/zeh/retrain_runtime5   # smda 5.0.2 / demangle 0.6.0 / purepdb 0.6.0 / dncil / dnfile

    # 1) 用与主干同一份门禁清单，构造 8 层等额的 balanced selection
    /home/zeh/retrain_gpu/bin/python -X utf8 train/build_malgraph_selection.py \
      --manifest /home/zeh/retrain_audit/training_manifest_v9.csv \
      --extracted /home/zeh/retrain_audit/extracted_ok_full.txt \
      --out /home/zeh/retrain_audit/malgraph_selection.jsonl

    # 2) 上游 make_plan（角色比例 0.60/0.15/0.10/0.15 固定）
    # 3) cache → train → evaluate-test（上游 retrain_malgraph.py，--package-path 指向隔离运行时）

完整脚本见宿主的 `/home/zeh/retrain_audit/run_malgraph.sh`。

**镜像里的 SMDA 是 4.3.10**（与生产引擎一致），
上游 MalGraph 独立入口要求的 5.0.2 是另一条管线，不要混用。
镜像缺 `demangle` / `purepdb`，契约如实记为 `absent`。

---

## 4. 分批训练（33 个模型，五批）

批次顺序与动作见 `RETRAIN_2026_PLAN.md` §5。**每批独立成 run**，不要一次训完 33 个。

### 4.0 全量重训的实际流程（2026-11-18 实测顺序）

**可训模型 = 35 个视角条目里的 32 个**
（`Ember_NDF`/`EmberGBDT` 的 V11_ensemble 视角拿不到特征、`MalGraph` 走独立管线）。
清单由 `train/list_trainable_models.py` 从视角表与受审计特征集推导，不要手写。

    # 1) 全族特征提取（39 个特征 / 15 个视角），独占机器
    docker run --rm --entrypoint python --user "$(id -u):$(id -g)" \
      -v /home/zeh/retrain_data:/data -v /home/zeh/retrain_cache:/cache \
      -e OPENBLAS_NUM_THREADS=1 -e OMP_NUM_THREADS=1 -e MKL_NUM_THREADS=1 \
      -e CODEFENDER_DISASM_BACKEND=smda -e CODEFENDER_ANALYSIS_TIMEOUT=600 \
      codefender-c3:smda-train -X utf8 /app/train/extract_split_features.py \
        --dataset /data/v9 --cache-dir /cache/v9_full \
        --splits train,model_val,calibration,test --profile full \
        --workers 40 --hard-timeout 600 --analysis-timeout 600 \
        --contract-out /cache/v9_full/feature_contract.json \
        --report-out /cache/v9_full/extraction_full.json

    # 2) 扫描抽取状态，得到"抽得出来"的样本清单
    python3 run_scan_status.py /cache/v9_full/status/<fingerprint> extracted_ok_full.txt

    # 3) 按可抽取子集重建数据集契约（复用已物化的样本，不重链接）
    docker run --rm --entrypoint python --user "$(id -u):$(id -g)" \
      -v /home/zeh/retrain_data:/data -v /home/zeh/retrain_audit:/audit \
      codefender-c3:smda-train -X utf8 /app/train/build_four_split_dataset.py \
        --manifest /audit/training_manifest_v9.csv --plan /audit/split_plan_v9.json \
        --out /data/v9 --reuse-samples --calibration-ratio 0.5 \
        --keep-successful-list /audit/extracted_ok_full.txt

    # 4) 先把矩阵建好（get_split 会重算源文件哈希，约 4 小时；先做掉，训练才不会长时间没输出）
    docker run --rm --entrypoint python --user "$(id -u):$(id -g)" \
      -v /home/zeh/retrain_data:/data -v /home/zeh/retrain_cache:/cache \
      codefender-c3:smda-train -X utf8 /app/train/build_matrices.py \
        --dataset /data/v9 --cache-dir /cache/v9_full \
        --contract /cache/v9_full/feature_contract.json \
        --roles train,model_val,calibration

    # 5) 全量训练（32 个模型）
    MODELS=$(docker run --rm --entrypoint python codefender-c3:smda-train -X utf8 \
      /app/train/list_trainable_models.py)
    docker run --rm --entrypoint python --user "$(id -u):$(id -g)" \
      -v /home/zeh/retrain_data:/data -v /home/zeh/retrain_cache:/cache -v /home/zeh/runs:/runs \
      -e OPENBLAS_NUM_THREADS=8 -e OMP_NUM_THREADS=8 -e MKL_NUM_THREADS=8 \
      codefender-c3:smda-train -X utf8 /app/train/train_all.py --split-aware \
        --dataset /data/v9 --feature-contract /cache/v9_full/feature_contract.json \
        --split-cache-dir /cache/v9_full --models "$MODELS" \
        --baseline /app/ensemble.pkl --run-dir /runs --run-id "2026-full" \
        --epochs 20 --patience 3 --device cpu

> **缓存目录必须与契约一一对应**：特征集变了 ⇒ 契约指纹变了 ⇒ 缓存命名空间也变了。
> 字节族的旧缓存留在 `retrain_cache/v9`，全族在 `retrain_cache/v9_full`，**不要混用**。

**前置条件**：用**特征可抽取的子集**重建四角色数据集（§3 的覆盖率说明），
并确认 `train_all.py --split-aware` 的 `--dataset` 指向它。

**先单独预热矩阵**（`get_split` 会重算每个源文件的 sha256，三个训练角色合计约读 130 GB，
在网络文件系统上要 2.5–3 小时；矩阵按指针缓存，只付一次）：

    docker run --rm --entrypoint python \
      --user "$(id -u):$(id -g)" \
      -v /home/zeh/codefender-src:/app \
      -v /home/zeh/retrain_data:/data \
      -v /home/zeh/retrain_cache:/cache \
      codefender-c3:smda -X utf8 -c "
    import sys
    sys.path.insert(0, '/app'); sys.path.insert(0, '/app/train')
    from train.retrain_loader import RetrainSplitLoader
    loader = RetrainSplitLoader('/data/v9', contract='/cache/v9/feature_contract.json', cache_dir='/cache/v9')
    loader.load()
    for role in ('train', 'model_val', 'calibration'):
        batch = loader.get_split(role, views=['V1_byte', 'V2_byte_stat'])
        print(role, batch.report['covered'], batch.report['coverage'])
        for arr in list(batch.views.values()):
            arr._mmap.close()
    "

    # 批次 1 · P0 opcode 族 4 个
    python -B -X utf8 train_all.py --split-aware \
      --dataset /home/zeh/retrain_data/v9 \
      --feature-contract /home/zeh/retrain_data/v9/feature_contract.json \
      --split-cache-dir /home/zeh/retrain_cache/v9 \
      --models OpcodeStatNet,OpcodeLSTM,OpcodeTransformer,AsmEmbedNet \
      --baseline /app/ensemble.pkl \
      --run-id 2026-b1-opcode --epochs 20 --patience 3 --device cuda

| 批次 | 模型 | 验证目标 |
|---|---|---|
| 1 | OpcodeStatNet / OpcodeLSTM / OpcodeTransformer / AsmEmbedNet | 掩码选型 + 口径统一；AUC 必须**明显超过 0.51 元数据基线** |
| 2 | DrebinImport / ALOHANet / EmberGBDT_Import / DrebinString / RaffFeatureNet | crc32 修复 + 训练期拟合可部署尺度变换 |
| 3 | CallGraphGNN / GraphStatNet / CFGGCN / CFGDGCNN / CFGGAT | SMDA 语义对齐，恢复 BN 水平并越过 |
| 4 | InceptionV3 / IMCFN / DL4MD / DrebinSVM | **先诊断**（标签方向 / 输入尺度 / 输出方向 / 训练状态），再决定重训或停用 |
| 5 | MalConv / MalConv2 / PEMinerRF / EmberDNN / SaxeBerlinDNN / HashEmbedNet / MarkovCNN / ColorCNN / ByteTransformer / NatarajKNN | 冻结或微调，**只确认不退化** |

> **MalGraph 不由 `train_all.py` 重训**（special 占位 + 外部权重 + 词表），
> 走 `train/retrain_malgraph.py` 的独立入口（上游 `run_full_retrain.py` 的 quota=3728
> 是**单模型研究规模**，不是全量）。

**通过条件（每批）**

- `runs/<run-id>/partial/<model>.pkl` 全部落盘（可断点续跑）；
- 训练日志里的 `model_val` 必须是**外部独立集**，不是训练集随机切分；
- 阈值只在 `calibration` 上选，**test 只评一次**。

---

## 5. 集成、决策包与发布前校验

    # 决策包发布前校验（权重 / 阈值 / 校准是否真的生效）
    python -B -X utf8 ../tools/verify_decision_policy.py --run-dir runs/2026-b1-opcode

    # 全量候选的最终评测（test 一次性）
    python -B -X utf8 verify_trained_ensemble.py \
      --candidate runs/<run-id>/ensemble.pkl --baseline ensemble.pkl

**发布门禁（任一不过则不发布）**

| # | 门禁 | 判据 |
|---|---|---|
| D1 | 样本完整性 | 最终清单 100% 存在、可读、长度一致 |
| D2 | 捷径中和 | 整体 metadata-only AUC 不高于 **0.52** |
| D3 | 近重复隔离 | 跨 split 近重复组为 **0**，repeat_group 为 0 |
| D4 | 时间外推 | 恶意侧与良性侧都按时间切分，无回迁 |
| D5 | 特征契约 | 训练侧与服务侧契约指纹一致（`tools/verify_ir_feature_equivalence.py`） |
| M1 | 早停 | 用外部 model_val，不是训练集随机 10% |
| M2 | 阈值 | 只在 calibration 上选；test 未参与任何选择 |
| M3 | 决策包 | 权重 / 白名单 / 阈值 / 校准**真的生效**（不是被存着） |
| M4 | 集成 | 无负贡献模型（单模型 AUC 低于 0.5 且拉低集成的必须停用） |
| M7 | 低误报 | test 侧 **21,648 条独立良性**样本，**仍不满足 1e-4 认证所需的 29,956 条**，本轮**不宣称 1e-4 误报率** |

---

## 6. 回滚

- 生产 `ensemble.pkl` **本轮不动**；候选只写 `runs/<run-id>/`；
- `reload-model` **不等于全链路升级**：它主要换集成对象与模型路径，
  不自动同步特征代码、环境掩码、校准器与阈值；
- 任何一步失败，删掉 `runs/<run-id>/` 即可，生产状态不受影响。

---

*编制：2026-11-17　依据 `RETRAIN_2026_PLAN.md` v5 与 2026-11-17 实测门禁结果*
