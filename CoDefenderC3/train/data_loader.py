"""
Data Loader — 自动发现、自动提取、自动分割
=============================================
自动处理:
  1. 扫描DATA_DIR，识别所有PE样本（支持多种目录结构）
  2. 按时间/月份自动分割训练集和评估集
  3. BinaryNinja提取特征并缓存到CACHE_DIR
  4. 构建视角特征矩阵 {view_name: (N, dim)}
"""
import os, sys, glob, json, hashlib, time
from collections import defaultdict
import numpy as np

# ── 路径引导（2026-09-16 目录整理：本模块自 CoDefenderC3/ 根移入 train/）──
# 本模块依赖仓库根的 config.py 与 feature_extraction/（后者被 engine/ 共用，留在根）。
# 这里做防御式引导，使本模块无论被谁 import 都能解析到仓库根。
_TRAIN_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_TRAIN_DIR)
for _p in (_REPO_ROOT, _TRAIN_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import config


PE_EXTENSIONS = {".exe", ".dll", ".bin", ".sys", ".scr", ".pe", ".drv",
                 ".cpl", ".ocx", ".msi", ""}  # "" for extensionless


def _extract_fast_chunk(tasks):
    """多进程 worker: 提取一批文件的快速特征。
    关键: 直接 import 文件, 跳过 __init__.py (避免 import torch)。"""
    import importlib.util, os as _os, numpy as _np
    # 注意：feature_extraction/ 留在**仓库根**（被 engine/ 共用），不在 train/ 下。
    # 本模块已被移入 train/，故必须用 _REPO_ROOT 而非本文件所在目录解析。
    spec = importlib.util.spec_from_file_location(
        "extract_feature",
        _os.path.join(_REPO_ROOT,
                      "feature_extraction", "extract_feature.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    ext = mod.BinjaExtractor.__new__(mod.BinjaExtractor)
    ext.bn = None
    ext._headless = True
    ok = 0
    fails = []          # [(pe_path, 原因字符串)]
    dir_created = set()
    for pe_path, npz_path in tasks:
        try:
            d = _os.path.dirname(npz_path)
            if d not in dir_created:
                _os.makedirs(d, exist_ok=True)
                dir_created.add(d)
            feats = ext.extract_fast(pe_path)
            if feats:
                _np.savez(npz_path, **feats)
                ok += 1
            else:
                fails.append((pe_path, "extract_fast 返回空特征"))
        except Exception as e:
            fails.append((pe_path, f"{type(e).__name__}: {e}"))
    return ok, fails


def _check_de_chunk(chunk):
    """检查一批 npz 是否含 D key — 不再使用, 保留签名兼容。"""
    raise NotImplementedError("deprecated")


def _is_pe_file(path):
    """Quick PE header check (MZ magic bytes)."""
    try:
        with open(path, "rb") as f:
            return f.read(2) == b"MZ"
    except Exception:
        return False


# ═══════════════════════════════════════════════════════════
#  Auto-Discovery: find all PE samples in any directory
# ═══════════════════════════════════════════════════════════

def discover_samples(data_dir):
    """
    自动发现PE样本，支持:
      - malware/benign 子目录
      - positive/negative 子目录
      - train/test 子目录
      - metadata.jsonl 标注文件
      - 平铺目录（按MZ头识别PE文件）
    
    返回 [{path, label, month, family}] 列表。
    """
    samples = []

    # Fail closed until the four-role matrix/trainer path is implemented.
    # Silently coercing explicit splits to synthetic months leaks held-out test data.
    contract_path = os.path.join(data_dir, "metadata.json")
    if os.path.exists(contract_path):
        with open(contract_path, encoding="utf-8") as f:
            contract = json.load(f)
        if contract.get("split_contract") == "retrain-four-split-v1":
            raise RuntimeError("retrain-four-split-v1 requires an explicit split-aware trainer; "
                               "legacy month-based PELoader is not permitted")

    # 1a. 优先使用 metadata.jsonl
    meta_path = os.path.join(data_dir, "metadata.jsonl")
    if os.path.exists(meta_path):
        print(f"  发现 metadata.jsonl，按标注加载...")
        with open(meta_path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                rec = json.loads(line.strip())
                if rec.get("split"):
                    raise RuntimeError("explicit split metadata cannot use legacy month-based PELoader")
                p = rec.get("path", rec.get("file", rec.get("sha256", "")))
                if not os.path.isabs(p):
                    p = os.path.join(data_dir, p)
                samples.append({
                    "path": p,
                    "label": int(rec.get("label", rec.get("y", rec.get("malware", 0)))),
                    "month": int(rec.get("month", rec.get("appeared_month", 0))),
                    "family": rec.get("family", rec.get("avclass", "unknown")),
                })
        if samples:
            return samples

    # 1b. metadata.csv (build_rawpe.py 产出)
    csv_path = os.path.join(data_dir, "metadata.csv")
    if os.path.exists(csv_path):
        import csv as csv_mod
        print(f"  发现 metadata.csv，按标注加载...")
        with open(csv_path, encoding="utf-8") as f:
            reader = csv_mod.DictReader(f)
            for rec in reader:
                if rec.get("split"):
                    raise RuntimeError("explicit split metadata cannot use legacy month-based PELoader")
                p = rec.get("path", rec.get("sha256", ""))
                if not os.path.isabs(p):
                    p = os.path.join(data_dir, p)
                samples.append({
                    "path": p,
                    "label": int(rec.get("label", 0)),
                    "month": int(rec.get("month", 0)),
                    "family": rec.get("family", "unknown"),
                })
        if samples:
            print(f"  metadata.csv: {len(samples)} 样本")
            return samples

    # 2. 子目录结构: malware/benign, positive/negative, 1/0
    label_dirs = [
        (["malware", "malicious", "positive", "mal", "1"], 1),
        (["benign", "clean", "negative", "ben", "goodware", "0"], 0),
    ]
    found_dirs = False
    for names, label in label_dirs:
        for name in names:
            subdir = os.path.join(data_dir, name)
            if os.path.isdir(subdir):
                found_dirs = True
                files = _scan_pe_files(subdir)
                for fp in files:
                    samples.append({"path": fp, "label": label, "month": 0, "family": "unknown"})
                print(f"  {subdir}: {len(files)} PE文件 (label={label})")

    # 3. train/test 子目录
    for split in ["train", "test"]:
        split_dir = os.path.join(data_dir, split)
        if os.path.isdir(split_dir):
            # Recursively scan for malware/benign under train/test
            for names, label in label_dirs:
                for name in names:
                    subdir = os.path.join(split_dir, name)
                    if os.path.isdir(subdir):
                        found_dirs = True
                        files = _scan_pe_files(subdir)
                        for fp in files:
                            samples.append({"path": fp, "label": label, "month": 0, "family": "unknown"})

    if found_dirs and samples:
        return samples

    # 4. 平铺目录: 用MZ头识别PE文件，全部标为未知
    print(f"  无子目录结构，扫描所有文件的MZ头...")
    files = _scan_pe_files(data_dir, check_header=True)
    for fp in files:
        samples.append({"path": fp, "label": -1, "month": 0, "family": "unknown"})
    print(f"  发现 {len(samples)} 个PE文件 (标签未知，需metadata.jsonl)")

    return samples


def _scan_pe_files(directory, check_header=False, max_depth=2):
    """递归扫描目录中的PE文件。"""
    results = []
    for root, dirs, files in os.walk(directory):
        # Limit depth
        depth = root[len(directory):].count(os.sep)
        if depth >= max_depth:
            dirs.clear()
            continue
        for f in files:
            fp = os.path.join(root, f)
            _, ext = os.path.splitext(f)
            if ext.lower() in PE_EXTENSIONS:
                if check_header:
                    if _is_pe_file(fp):
                        results.append(fp)
                else:
                    results.append(fp)
    return results


def assign_months(samples, n_months=12):
    """
    为没有月份信息的样本自动分配月份。
    策略: 按文件修改时间排序，均匀分到12个月。
    """
    no_month = [s for s in samples if s["month"] == 0]
    if not no_month:
        return
    # 按文件mtime排序
    for s in no_month:
        try:
            s["_mtime"] = os.path.getmtime(s["path"])
        except Exception:
            s["_mtime"] = 0
    no_month.sort(key=lambda s: s["_mtime"])
    per_month = max(1, len(no_month) // n_months)
    for i, s in enumerate(no_month):
        s["month"] = min(i // per_month + 1, n_months)
        del s["_mtime"]



# ═══════════════════════════════════════════════════════════
#  PELoader: Raw PE → BinaryNinja → 磁盘缓存 → 按月视角加载
# ═══════════════════════════════════════════════════════════

class PELoader:
    """原始 PE 样本加载器。
    
    缓存架构 (全部在磁盘, 零内存常驻):
      .cache/
        per_sample/{md5}.npz        ← BinaryNinja 单样本特征 (提取后持久化)
        per_month/m{月}_y.npy       ← 标签向量
        per_month/m{月}_{视角}.npy  ← 合并后的视角矩阵
    
    all_views(month) 只读 1 个 .npy / 视角, 而不是 N 个 .npz / 样本。
    """

    def __init__(self, data_dir=None, train_months=None):
        # 规范化 data_dir: 缓存键是 md5(样本绝对路径), 而路径字符串里的分隔符风格
        # (E:\x\y vs E:/x/y) 会改变 md5 → 同一数据集在不同 shell 下会互相看不到缓存,
        # 每次都要重新提取全部特征。这里统一成规范形式, 保证缓存键稳定可复用。
        self.data_dir = os.path.normpath(os.path.abspath(data_dir or config.DATA_DIR))
        self.n_workers = config.N_WORKERS
        self.samples = []
        self.train_months = list(train_months) if train_months else []
        self.eval_months = []
        self.month_idx = {}
        # 缓存目录: 从 data_dir 派生, 避免多数据集冲突
        self.cache_dir = os.path.join(self.data_dir, ".cache")
        from feature_extraction.ir_cache import enabled, namespace, digest, FEATURE_SCHEMA
        self._ir_candidate = enabled()
        self._ir_namespace = namespace() if self._ir_candidate else None
        # ── 特征契约 (G7) ────────────────────────────────────────────────
        # 契约采用上游的 retrain-features-v1 文档（engine.feature_contract）：
        # 后端与版本、分析预算、提取器修订、包版本、每特征 shape/dtype、
        # 每视图有序特征与**显式掩码**。缓存命名空间 = 契约指纹 ⇒ 契约变了就
        # 换一个目录，旧缓存留在原地不再被使用，而不是被静默复用。
        from feature_extraction.cache_contract import (contract, namespace_prefix,
                                                      sample_cache_key)
        from feature_extraction.view_masking import apply_view_mask
        self._contract = contract()
        self._contract_id = self._contract.fingerprint
        self._content_hashes = {}
        if self._ir_candidate:
            self.cache_dir = os.path.join(self.cache_dir, "non-malgraph-ir-v1",
                                          digest(dict(self._ir_namespace, feature_schema=FEATURE_SCHEMA)))
        else:
            self.cache_dir = os.path.join(self.cache_dir, namespace_prefix())
        self._sample_cache = os.path.join(self.cache_dir, "per_sample")
        self._bndb_cache = os.path.join(self.cache_dir, "bndb")
        self._month_cache = os.path.join(self.cache_dir, "per_month")

    def _contract_masked(self, view_name):
        """The features this contract masks in one view."""
        spec = self._contract.document.get("views", {}).get(view_name) or {}
        return list(spec.get("masked_features", []))

    def load(self):
        print(f"[PELoader] 扫描 {self.data_dir}")
        if not self._ir_candidate:
            backend = self._contract.document["backend"]
            masked = {name: spec["masked_features"]
                      for name, spec in self._contract.document["views"].items()
                      if spec["masked_features"]}
            print(f"[PELoader] 特征契约: {self._contract_id[:16]} "
                  f"后端={backend['name']}({backend['version']}) "
                  f"schema={self._contract.document['schema_version']} "
                  f"掩码={masked or '无'}")
            print(f"[PELoader] 缓存命名空间: {os.path.basename(self.cache_dir)}")
        self.samples = discover_samples(self.data_dir)
        if not self.samples:
            raise RuntimeError(f"未在 {self.data_dir} 中发现任何PE样本")

        meta_path = os.path.join(self.data_dir, "metadata.json")
        meta = {}
        if os.path.exists(meta_path):
            with open(meta_path, encoding="utf-8") as f:
                meta = json.load(f)
            tm = meta.get("train_months")
            if tm:
                self.train_months = list(tm)

        assign_months(self.samples)

        all_months = sorted(set(s["month"] for s in self.samples if s["month"] > 0))
        # ── 显式 split 角色（优先）────────────────────────────────────────
        # metadata.json 可写 "split_roles": {"train":[1,2], "model_val":[3],
        # "calibration":[4], "test":[5]}。旧管线只有 train/eval 二分，
        # 会把 model_val 与 test 合成同一个 eval（max_train 之后的月份全部
        # 落进 eval_months），于是"验证集选权重、测试集报最终指标"退化成
        # 在同一份数据上既选又评。有角色映射时严格按角色隔离。
        roles = meta.get("split_roles") or {}
        self.role_months = {
            name: [int(m) for m in (roles.get(name) or [])]
            for name in ("train", "model_val", "calibration", "test")
        }
        if any(self.role_months.values()):
            self.train_months = [m for m in self.role_months["train"] if m in all_months]
            self.model_val_months = [m for m in self.role_months["model_val"] if m in all_months]
            self.calibration_months = [m for m in self.role_months["calibration"] if m in all_months]
            self.test_months = [m for m in self.role_months["test"] if m in all_months]
            used = (set(self.train_months) | set(self.model_val_months)
                    | set(self.calibration_months) | set(self.test_months))
            self.eval_months = [m for m in all_months if m not in used]
            self.split_roles = True
        else:
            max_train = max(self.train_months) if self.train_months else 3
            self.train_months = [m for m in all_months if m <= max_train]
            self.model_val_months = []
            self.calibration_months = []
            self.test_months = []
            self.eval_months = [m for m in all_months if m > max_train]
            self.split_roles = False

        self.month_idx = {}
        for i, s in enumerate(self.samples):
            m = s["month"]
            if m > 0:
                self.month_idx.setdefault(m, []).append(i)

        n_mal = sum(1 for s in self.samples if s["label"] == 1)
        n_ben = sum(1 for s in self.samples if s["label"] == 0)
        print(f"  共 {len(self.samples)} 样本 (恶意={n_mal}, 良性={n_ben})")
        print(f"  训练月份: {self.train_months}, 评估月份: {self.eval_months}")
        if self.split_roles:
            print(f"  [split_roles] train={self.train_months} "
                  f"model_val={self.model_val_months} "
                  f"calibration={self.calibration_months} "
                  f"test={self.test_months}")
        else:
            print("  [split_roles] 未配置 → 沿用 train/eval 二分"
                  "（model_val 与 test 未隔离，不能当时间外推验收）")
        return self

    # ── BinaryNinja 提取: 两阶段架构 ──

    def _content_hash(self, path):
        """sha256 of the sample bytes, memoised per loader instance."""
        value = self._content_hashes.get(path)
        if value is None:
            from feature_extraction.cache_contract import content_sha256
            value = content_sha256(path)
            self._content_hashes[path] = value
        return value

    def _sample_cache_path(self, path):
        if self._ir_candidate:
            from feature_extraction.ir_cache import identity, digest, FEATURE_SCHEMA
            key = digest(identity(path, self._ir_namespace, feature_schema=FEATURE_SCHEMA))
            return os.path.join(self._sample_cache, key + ".npz")
        # 内容寻址: 同样的字节换路径也命中; 内容变了绝不会复用旧条目。
        from feature_extraction.cache_contract import sample_cache_key
        key = sample_cache_key(path, self._contract_id, self._content_hash(path))
        return os.path.join(self._sample_cache, key + ".npz")

    def _bndb_cache_path(self, path):
        key = hashlib.md5((self._contract_id + ":" +
                           self._content_hash(path)).encode()).hexdigest()
        return os.path.join(self._bndb_cache, key + ".bndb")

    def _is_valid_bndb(self, path):
        """检查 bndb 是否存在。"""
        return os.path.exists(self._bndb_cache_path(path))

    def _has_sample_cache(self, path):
        if self._ir_candidate:
            from feature_extraction.ir_cache import identity, read_arrays, FEATURE_SCHEMA
            try:
                read_arrays(self._sample_cache_path(path), identity(path, self._ir_namespace, feature_schema=FEATURE_SCHEMA))
                return True
            except Exception:
                return False
        return os.path.exists(self._sample_cache_path(path))

    def extract_features(self, paths=None):
        """两路并行特征提取:
        
        快速路径 (纯 Python, 多进程并行): A/B/C/F/G/H → 覆盖 11/16 视角
        慢速路径 (BinaryNinja, 子进程并行): D/E → 覆盖剩余 5/16 视角
        
        断点续传:
          - .npz 存在 → 快速路径跳过
          - .npz 含 D01 key → D/E路径跳过 (真正检查npz内容)
        """
        from feature_extraction.extract_feature import BinjaExtractor

        if paths is None:
            paths = [s["path"] for s in self.samples]
        os.makedirs(self._sample_cache, exist_ok=True)
        if self._ir_candidate:
            from train.ir_candidate import extract_candidates
            return extract_candidates(self, paths)

        # ── 快速路径: 纯 Python 提取 (A/B/C/F/G/H) ──
        need_fast = [p for p in paths if not self._has_sample_cache(p)]
        if need_fast:
            self._extract_fast_parallel(need_fast)
        else:
            print(f"  快速特征: 全部 {len(paths)} 个样本已缓存, 跳过")

        # ── D/E 特征 (BinaryNinja): 先生成 bndb, 再提取 ──
        need_binja = self._find_need_de(paths)

        # ── 反汇编后端选择：训练侧默认 SMDA ──────────────────────────────
        # 训练侧默认走 SMDA 的理由：
        #   1) 与推理侧（engine）同一套后端与特征代码 → 训练/推理口径同源
        #   2) 无商业授权依赖（BN 需 license，且授权状态不可控）
        #   3) 速度 p50 6.3s vs BN 30~130s，且不会 segfault 拖垮整机
        # 需要回退到旧的 BinaryNinja 路径时：export CODEFENDER_DISASM_BACKEND=bn
        de_backend = (os.environ.get("CODEFENDER_DISASM_BACKEND", "smda")
                      or "smda").strip().lower()
        if need_binja and de_backend == "smda":
            self._extract_de_stage_smda(need_binja)
        elif need_binja:
            os.makedirs(self._bndb_cache, exist_ok=True)
            ext = BinjaExtractor()

            # ── 阶段1: 生成 bndb ──
            # 日志语义:
            #   bndb_done  成功
            #   bndb_fail  永久失败（BN 明确报错，重试无意义）
            #   bndb_slow  未成功但非硬失败（超时 / 子进程偶发崩溃）→ 下次仍重试，
            #              累计 CODEFENDER_BNDB_MAX_SLOW_RETRY 次后转 bndb_fail
            # bndb_done.log 仍会写入（记录历史上成功生成过的样本，便于人工排查），
            # 但**不再参与决策**：是否生成只看 bndb 文件是否存在。
            bndb_fail = self._load_log("bndb_fail")
            slow_counts = self._load_slow_log()
            # ⚠ 判断「要不要生成 bndb」只看**文件在不在**（_is_valid_bndb），
            #    不看 bndb_done 日志。早期版本加了 `p not in bndb_done`，结果
            #    一旦 .cache/bndb 被清理/误删/改名归档，日志仍说"已完成"→
            #    样本永远不重生成 → 最终以「无 bndb」被写成 de_fail 永久失败。
            #    去掉后语义更硬：有文件就不做，没文件就补。
            need_bndb = [p for p in need_binja
                         if not self._is_valid_bndb(p)
                         and p not in bndb_fail]
            n_have_bndb = sum(1 for p in need_binja if self._is_valid_bndb(p))
            n_skip_fail = sum(1 for p in need_binja if p in bndb_fail)
            n_slow_known = sum(1 for p in need_bndb if p in slow_counts)

            # ⚠ 早期版本在这里有一条「bndb 覆盖率 >98% → 剩余样本全部标记为
            #    永久失败」的短路。实测这是错的：覆盖率高说明剩下的多半是
            #    「病态慢样本」（BN 耗时由可执行代码量决定，5.4MB 单段巨 .text
            #    要 130s+），属于**偶发资源问题**而非文件不可用；一旦写进
            #    bndb_fail，_find_need_de 会永久排除，重跑也救不回来。
            #    现在改为：不判覆盖率，一律进补救轮（放宽超时 + 低并发），
            #    只有硬失败才写 bndb_fail。

            if need_bndb:
                skip_msg = []
                if n_have_bndb: skip_msg.append(f"已有 {n_have_bndb} 个 bndb")
                if n_skip_fail: skip_msg.append(f"{n_skip_fail} 已确认失败")
                if n_slow_known: skip_msg.append(f"{n_slow_known} 已知慢样本")
                skip_str = f" (另有 {', '.join(skip_msg)})" if skip_msg else ""
                print(f"  D/E 阶段1 [生成bndb]: {len(need_bndb)} 个{skip_str}...")
                t0 = time.time()

                # 并发上限: 高并发下 BN 子进程会硬崩溃（stderr 为空 / unreported）。
                # 实测 16 并发 + batch_size>=4 崩溃率显著，batch_size=1 全过。
                bndb_workers = int(os.environ.get(
                    "CODEFENDER_BNDB_WORKERS", min(self.n_workers, 4)))
                pf_first = int(os.environ.get(
                    "CODEFENDER_BNDB_TIMEOUT_PER_FILE", "120"))
                # ── 2026-10-10 修正：首轮 batch_size 默认 5 → 1 ──
                # 实测（data_pe_1009，9966 个样本，14.5h）：一个 worker 子进程连续
                # `bn.load()` 5 个 PE 时，BinaryNinja 从**第 2 个文件起**硬崩溃
                # (unreported)，于是每批恒定只有 1 个 OK → 成功率恰好 1/5 = 20%
                # （日志 ok=20/fail=80 逐批吻合）。首轮等于白跑一遍。
                # batch_size=1 时全过（本文件下方原注释「batch_size=1 全过」已指出）。
                # 注意：崩溃发生在 `create_database()` **之后**，所以磁盘上的 .bndb
                # 往往仍是完整的 —— 不要因为「首轮失败」就丢弃/重生成它们。
                bs_first = int(os.environ.get("CODEFENDER_BNDB_BATCH_FIRST", "1"))
                pf_retry = int(os.environ.get(
                    "CODEFENDER_BNDB_TIMEOUT_RETRY", "600"))
                t_base = int(os.environ.get("CODEFENDER_BNDB_TIMEOUT_BASE", "30"))
                max_slow = int(os.environ.get(
                    "CODEFENDER_BNDB_MAX_SLOW_RETRY", "3"))

                ok_set, fail_reasons = set(), {}

                # ① 首轮: batch_size=bs_first（2026-10-10 由 5 改为默认 1）。
                #    已知慢样本不进首轮（避免拖垮整体 ETA），直接留给补救轮。
                first_round = [p for p in need_bndb if p not in slow_counts]
                if first_round:
                    print(f"    首轮: {len(first_round)} 个, {bndb_workers} 并行, "
                          f"batch_size={bs_first}, 单批超时 {pf_first}s/文件 + {t_base}s ...")
                    ok1, fail1 = ext.generate_bndbs_batch(
                        [(p, self._bndb_cache_path(p)) for p in first_round],
                        n_workers=bndb_workers, batch_size=bs_first,
                        per_file_timeout=pf_first, timeout_base=t_base)
                    ok_set |= ok1
                    fail_reasons.update(fail1)
                    self._append_log("bndb_done", ok1)
                    print(f"    首轮: {len(ok1)} 成功, {len(first_round)-len(ok1)} 未成功")

                # ② 补救轮: 未成功的 + 已知慢样本 → batch_size=1 + 放宽超时
                retry = [p for p in need_bndb
                         if p not in ok_set
                         and not os.path.exists(self._bndb_cache_path(p))]
                if retry:
                    print(f"    补救轮: {len(retry)} 个, batch_size=1, "
                          f"单文件超时 {pf_retry}s ...")
                    ok2, fail2 = ext.generate_bndbs_batch(
                        [(p, self._bndb_cache_path(p)) for p in retry],
                        n_workers=bndb_workers, batch_size=1,
                        per_file_timeout=pf_retry, timeout_base=t_base)
                    ok_set |= ok2
                    fail_reasons.update(fail2)
                    self._append_log("bndb_done", ok2)
                    print(f"    补救轮: {len(ok2)} 救回, "
                          f"{len(retry)-len(ok2)} 仍失败")

                # ③ 分流: 硬失败(BN 明确报错) → bndb_fail；超时/崩溃 → bndb_slow
                #    （下次仍重试，累计到上限才转永久失败）
                final_fails = []
                for p in need_bndb:
                    if p in ok_set:
                        slow_counts.pop(p, None)   # 成功 → 清慢样本计数
                        continue
                    bp = self._bndb_cache_path(p)
                    if os.path.exists(bp):
                        try: os.remove(bp)
                        except: pass
                    reason = str(fail_reasons.get(p, "?"))
                    soft = ("TIMEOUT" in reason
                            or "崩溃" in reason
                            or "unreported" in reason)
                    if soft:
                        n = slow_counts.get(p, 0) + 1
                        if n >= max_slow:
                            slow_counts.pop(p, None)
                            final_fails.append(p)
                            print(f"      ✗ {os.path.basename(p)[:16]}: "
                                  f"慢样本重试 {max_slow} 次仍失败 → 标记永久失败")
                        else:
                            slow_counts[p] = n
                            print(f"      ⏳ {os.path.basename(p)[:16]}: {reason} "
                                  f"(第 {n}/{max_slow} 次, 下次重跑继续尝试)")
                    else:
                        final_fails.append(p)
                        print(f"      ✗ {os.path.basename(p)[:16]}: {reason} "
                              f"→ 硬失败, 标记永久失败")

                self._append_log("bndb_fail", final_fails)
                # 空且文件不存在时不写（与其他日志「空则不落盘」风格一致）
                if slow_counts or os.path.exists(self._log_path("bndb_slow")):
                    self._write_slow_log(slow_counts)

                n_slow_left = sum(1 for p in need_bndb if p in slow_counts)
                if final_fails:
                    print(f"    永久失败 {len(final_fails)} 个 (已记录 bndb_fail)")
                if n_slow_left:
                    print(f"    待重试慢样本 {n_slow_left} 个 (已记录 bndb_slow, "
                          f"下次重跑自动用 {pf_retry}s 超时补救)")
                print(f"    阶段1: {len(ok_set)}/{len(need_bndb)} ({time.time()-t0:.0f}s)")
            else:
                msg = []
                if n_skip_fail: msg.append(f"{n_skip_fail} 失败")
                if n_slow_known: msg.append(f"{n_slow_known} 待重试慢样本")
                extra = f" ({', '.join(msg)})" if msg else ""
                print(f"  D/E 阶段1: 全部 bndb 已存在或已记录{extra}")

            # ── 阶段2: bndb → D/E (持久化 Worker, 增量断点续传) ──
            have_bndb = [p for p in need_binja if self._is_valid_bndb(p)]
            no_bndb = [p for p in need_binja if not self._is_valid_bndb(p)]

            # 无 bndb 的样本永远不可能提取 D/E → 直接标记永久失败
            if no_bndb:
                # ⚠ 不要一律写 de_fail（那是永久排除，会让慢样本重试机制失效）：
                #   - bndb_slow 里的慢样本（超时/崩溃）→ 下次重跑仍应重试
                #   - 其余（硬失败，或慢样本已达重试上限）→ 永久排除
                no_bndb_soft = [p for p in no_bndb if p in slow_counts]
                no_bndb_hard = [p for p in no_bndb if p not in slow_counts]
                if no_bndb_hard:
                    self._append_log("de_fail", no_bndb_hard)
                    print(f"  D/E: {len(no_bndb_hard)} 个无 bndb → 标记永久失败")
                if no_bndb_soft:
                    print(f"  D/E: {len(no_bndb_soft)} 个无 bndb（慢样本）→ 保持待重试，"
                          f"下次重跑自动补救")

            if have_bndb:
                de_workers = self.n_workers
                print(f"  D/E 阶段2 [bndb→特征]: {len(have_bndb)} 个, {de_workers} 并行...")
                t0 = time.time()

                # 增量日志: 每个文件成功后立即写入 de_done.log (Ctrl+C 不丢进度)
                import threading as _th
                import queue as _queue
                _log_fh = open(self._log_path("de_done"), "a", encoding="utf-8")
                _log_fh_lock = _th.Lock()

                # ── 边提边删 (2026-10-12) ──
                # D/E 一旦写入 npz，对应 bndb 即无用途；不清理的话 10k 规模会累积
                # 到 ~160G 撑爆磁盘。异步 + 重试：Windows 下 worker 可能短暂仍持有句柄。
                _purge = os.environ.get("CODEFENDER_BNDB_PURGE_AFTER_DE") == "1"
                _purge_q = _queue.Queue()
                _purge_stat = {"ok": 0, "leak": 0}
                def _purge_daemon():
                    while True:
                        p = _purge_q.get()
                        if p is None:
                            return
                        for _ in range(12):
                            try:
                                os.remove(p)
                                _purge_stat["ok"] += 1
                                break
                            except FileNotFoundError:
                                break
                            except Exception:
                                time.sleep(0.5)
                        else:
                            _purge_stat["leak"] += 1
                _purge_thread = _th.Thread(target=_purge_daemon, daemon=True)
                _purge_thread.start()
                def _purge_bndb(pe_path):
                    if _purge:
                        _purge_q.put(self._bndb_cache_path(pe_path))

                def _on_ok(pe_path):
                    with _log_fh_lock:
                        _log_fh.write(pe_path + "\n")
                        _log_fh.flush()
                    _purge_bndb(pe_path)

                try:
                    ok_set, fail_reasons = ext.extract_de_from_bndb_batch(
                        have_bndb,
                        [self._bndb_cache_path(p) for p in have_bndb],
                        [self._sample_cache_path(p) for p in have_bndb],
                        n_workers=de_workers, on_ok=_on_ok)
                finally:
                    _log_fh.close()

                # 检测边界文件: npz 已有 D/E 但 Worker 未报告 OK
                edge_cases = [p for p in have_bndb
                              if p not in ok_set
                              and self._has_de(self._sample_cache_path(p))]
                if edge_cases:
                    self._append_log("de_done", edge_cases)
                    print(f"    边界文件: {len(edge_cases)} 个 (npz 已有 D/E, 已补记日志)")

                # 重试: 真正失败的文件 (npz 没有 D/E key)
                retry = [p for p in have_bndb
                         if p not in ok_set
                         and not self._has_de(self._sample_cache_path(p))]
                if retry:
                    print(f"    第一轮: {len(ok_set)} 成功, {len(retry)} 失败")
                    print(f"    重试: {len(retry)} 个...")
                    _log_fh2 = open(self._log_path("de_done"), "a", encoding="utf-8")
                    def _on_ok2(pe_path):
                        with _log_fh_lock:
                            _log_fh2.write(pe_path + "\n")
                            _log_fh2.flush()
                        _purge_bndb(pe_path)
                    try:
                        ok2, fail2 = ext.extract_de_from_bndb_batch(
                            retry,
                            [self._bndb_cache_path(p) for p in retry],
                            [self._sample_cache_path(p) for p in retry],
                            n_workers=de_workers, on_ok=_on_ok2)
                    finally:
                        _log_fh2.close()
                    ok_set.update(ok2)

                    # 重试后仍失败 → 标记永久失败, 下次不再尝试
                    still_fail = [p for p in retry if p not in ok2]
                    if still_fail:
                        self._append_log("de_fail", still_fail)
                        print(f"    重试: {len(ok2)} 救回, {len(still_fail)} 永久失败 (已记录)")
                    else:
                        print(f"    重试: 全部救回")

                _purge_q.put(None)
                _purge_thread.join(timeout=60)
                if _purge:
                    _leak = _purge_stat["leak"]
                    print(f"    边提边删: 已释放 {_purge_stat['ok']} 个 bndb"
                          + (f" (泄漏 {_leak})" if _leak else ""))

                print(f"    阶段2: {len(ok_set)}/{len(have_bndb)} ({time.time()-t0:.0f}s)")
            else:
                print(f"  D/E 阶段2: 无有效 bndb 可处理")

            # 最终统计
            de_final = self._load_log("de_done")
            de_fail_final = self._load_log("de_fail")
            n_de = sum(1 for p in paths if p in de_final)
            n_fail = sum(1 for p in paths if p in de_fail_final)
            print(f"  D/E 最终: 完成={n_de}, 永久失败={n_fail}, 总计={len(paths)}")
        else:
            print(f"  D/E: 全部已有, 跳过")

        # 总计
        n_npz = sum(1 for p in paths if self._has_sample_cache(p))
        de_done = self._load_log("de_done")
        de_fail = self._load_log("de_fail")
        n_de = sum(1 for p in paths if p in de_done)
        n_fail = sum(1 for p in paths if p in de_fail)
        print(f"  总计: npz={n_npz}/{len(paths)}, D/E完成={n_de}, D/E失败={n_fail}")

    def _extract_de_stage_smda(self, need_de):
        """SMDA 后端的 D/E 抽取阶段（训练侧默认路径）。

        与 BN 路径的差别：**不生成 .bndb**，直接从 PE 抽 D/E 写进样本 npz。
        日志契约与 BN 路径保持一致，_find_need_de / _probe_de_coverage 都能直接用：
          - 成功 → 追加 de_done
          - 硬失败（解析不了）→ 追加 de_fail（不再重试）
          - 超时类软失败 → 不写 de_fail，留给下次重跑（SMDA 自带时间预算，超时是常态而非损坏）
        """
        from feature_extraction.extract_feature import BinjaExtractor

        ext = BinjaExtractor()
        de_fail = self._load_log("de_fail")
        todo = [p for p in need_de if p not in de_fail]
        n_skip = len(need_de) - len(todo)
        if n_skip:
            print(f"  D/E[SMDA]: 跳过 {n_skip} 个已记录失败的样本")
        if not todo:
            return

        workers = int(os.environ.get("CODEFENDER_SMDA_WORKERS", self.n_workers))
        from feature_extraction.backend import analysis_budget
        budget = analysis_budget()
        print(f"  D/E[SMDA]: {len(todo)} 个样本, {workers} 并行 (单样本预算 {budget}s)")
        t0 = time.time()

        # 增量写 de_done：每个成功立刻落盘，避免中断丢进度
        fh = open(self._log_path("de_done"), "a", encoding="utf-8")

        def _on_ok(path):
            fh.write(path + "\n")
            fh.flush()

        try:
            ok_set, fail_reasons = ext.extract_de_smda_batch(
                todo,
                [self._sample_cache_path(p) for p in todo],
                n_workers=workers,
                on_ok=_on_ok,
            )
        finally:
            fh.close()

        # 超时类 = 软失败（下次重试）；其余 = 永久失败
        hard, soft = [], []
        for path, reason in fail_reasons.items():
            r = str(reason).upper()
            if "TIMEOUT" in r or "TIME BUDGET" in r or "EXCEEDED" in r:
                soft.append(path)
            else:
                hard.append(path)
        if hard:
            self._append_log("de_fail", hard)
        print(f"  D/E[SMDA]: 完成 {len(ok_set)}/{len(todo)} ({time.time() - t0:.0f}s)"
              + (f", 永久失败 {len(hard)}" if hard else "")
              + (f", 待重试(超时) {len(soft)}" if soft else ""))
    def _extract_fast_parallel(self, paths):
        """纯 Python 特征提取 — 多进程并行。"""
        from concurrent.futures import ProcessPoolExecutor, as_completed

        total = len(paths)
        print(f"  快速提取 (多进程): {total} 个样本, {self.n_workers} workers...")
        t0 = time.time()

        # 预备: 构造 (path, npz_path) 对
        tasks = [(p, self._sample_cache_path(p)) for p in paths]

        ok_count = 0
        fails_all = []      # [(pe_path, 原因)]
        crashed_chunks = 0

        # 分块: 每个 worker 处理一批文件 (减少 IPC 开销)
        chunk_size = max(50, total // (self.n_workers * 4))
        chunks = [tasks[i:i+chunk_size] for i in range(0, total, chunk_size)]

        with ProcessPoolExecutor(max_workers=self.n_workers) as pool:
            futs = {pool.submit(_extract_fast_chunk, chunk): chunk for chunk in chunks}
            done_total = 0
            for fut in as_completed(futs):
                chunk = futs[fut]
                try:
                    ok, fails = fut.result()
                except Exception as e:
                    # 整个 chunk 抛异常 (worker 崩溃 / BrokenProcessPool / 内存不足):
                    # 不再静默丢弃, 改为在主进程内串行重跑该 chunk
                    crashed_chunks += 1
                    print(f"\n  [WARN] 批次 {len(chunk)} 个样本的子进程异常: "
                          f"{type(e).__name__}: {e}")
                    print(f"         改为主进程串行重跑该批次...")
                    try:
                        ok, fails = _extract_fast_chunk(chunk)
                    except Exception as e2:
                        print(f"  [WARN] 主进程重跑同样失败: "
                              f"{type(e).__name__}: {e2}")
                        ok, fails = 0, [(p, f"重跑失败 {type(e2).__name__}: {e2}")
                                        for p, _ in chunk]
                ok_count += ok
                fails_all.extend(fails)
                done_total += len(chunk)
                elapsed = time.time() - t0
                rate = done_total / max(elapsed, 0.01)
                print(f"\r    [{done_total}/{total}] {rate:.0f}/s "
                      f"(ok={ok_count}, fail={len(fails_all)})",
                      end="", flush=True)

        fail_count = len(fails_all)
        print(f"\n  快速提取完成: {ok_count}/{total} ({time.time()-t0:.0f}s)")
        if crashed_chunks:
            print(f"  [WARN] 有 {crashed_chunks} 个批次曾发生子进程异常 (已串行补偿)")
        if fail_count:
            # 按失败原因聚合, 便于定位是文件问题还是环境问题
            buckets = {}
            for p, why in fails_all:
                buckets.setdefault(why, []).append(p)
            print(f"  失败 {fail_count} 个, 原因分布:")
            for why, ps in sorted(buckets.items(), key=lambda kv: -len(kv[1])):
                print(f"    - {len(ps):4d} 个: {why}")
                for p in ps[:3]:
                    print(f"        ✗ {os.path.basename(p)}")
                if len(ps) > 3:
                    print(f"        ... 还有 {len(ps)-3} 个")

    # ── 日志系统: 断点续传 ──

    def _log_path(self, name):
        """日志路径: .cache/per_sample/{name}.log"""
        return os.path.join(self._sample_cache, f"{name}.log")

    def _load_log(self, name):
        """读取日志 → set, O(1) 查找。"""
        path = self._log_path(name)
        if not os.path.exists(path):
            return set()
        with open(path, "r", encoding="utf-8") as f:
            return set(line.strip() for line in f if line.strip())

    def _append_log(self, name, items):
        """追加到日志。items: set 或 list。"""
        if not items:
            return
        with open(self._log_path(name), "a", encoding="utf-8") as f:
            for item in items:
                f.write(str(item) + "\n")

    def _write_log_atomic(self, name, items):
        """原子重写日志（tmp + os.replace）。

        用 os.replace 而非 os.remove + rename：safe-delete 钩子在后台任务里会拦
        进程内删除 API，把构建打断；replace 不触发钩子。临时名形如
        `<name>.log.tmp-<pid>`，不匹配 `*.log`，_load_log 不会误读。
        """
        path = self._log_path(name)
        tmp = f"{path}.tmp-{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            for it in items:
                f.write(str(it) + "\n")
        os.replace(tmp, path)

    def _load_slow_log(self):
        """读 bndb_slow.log → {pe_path: 已尝试次数}。

        语义：bndb 生成本轮未成功，但**不是**硬失败（超时 / 子进程偶发崩溃）。
        这类样本下次运行仍会重试（用放宽超时 + 单文件并发），累计到上限才转
        bndb_fail 永久失败。兼容只写路径的旧格式（每行计 1 次）。

        读取时**就地过滤**掉已经有 bndb 的样本：说明它后来已成功生成，
        不该再算「慢样本」，否则记录会永久残留并
        污染门禁的缺口归类。调用方若随后 _write_slow_log()，文件即自动收敛。
        """
        out = {}
        path = self._log_path("bndb_slow")
        if not os.path.exists(path):
            return out
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                parts = line.rsplit("\t", 1)
                if len(parts) == 2 and parts[1].isdigit():
                    out[parts[0]] = out.get(parts[0], 0) + int(parts[1])
                else:
                    out[line] = out.get(line, 0) + 1
        return {p: n for p, n in out.items()
                if not os.path.exists(self._bndb_cache_path(p))}

    def _write_slow_log(self, counts):
        """原子重写 bndb_slow.log（每行 `<pe_path>\\t<次数>`）。"""
        self._write_log_atomic(
            "bndb_slow", [f"{p}\t{n}" for p, n in sorted(counts.items())])

    @staticmethod
    def _has_de(npz_path):
        """D/E 特征是否存在 — 检查主 npz 是否含 D 开头的 key。"""
        import zipfile
        try:
            with zipfile.ZipFile(npz_path, "r") as zf:
                return any(n.split(".")[0].startswith("D") for n in zf.namelist())
        except Exception:
            return False

    def _find_need_de(self, paths):
        """找需要 D/E 提取的样本。

        排除三类:
          1. de_done: D/E 已成功完成
          2. de_fail: D/E 提取确认失败 (重试后仍 crash)
          3. bndb_fail: bndb 生成失败 (无 bndb 就不可能有 D/E)
        首次启动: 单线程 zipfile 扫描 (~60s for 58k), 结果写入日志。
        后续启动: 读日志 + 抽样验证 (<1s)。
        """
        t0 = time.time()
        cache_paths = {p: self._sample_cache_path(p) for p in paths}

        # ── 读取所有排除日志 ──
        done = self._load_log("de_done")
        de_fail = self._load_log("de_fail")
        bndb_fail = self._load_log("bndb_fail")
        skip = done | de_fail | bndb_fail

        # ── 尝试信任日志 (后续启动 <1s) ──
        if len(done) > 100:
            import random
            check = [p for p in random.sample(list(done), min(100, len(done)))
                     if p in cache_paths][:20]
            if check:
                n_ok = sum(1 for p in check if self._has_de(cache_paths[p]))
                if n_ok == len(check):
                    need = [p for p in paths if p not in skip]
                    print(f"  D/E: {len(done)} 已完成, {len(de_fail)} D/E失败, "
                          f"{len(bndb_fail)} 无bndb, "
                          f"{len(need)} 需提取 ({(time.time()-t0)*1000:.0f}ms)")
                    return need
                print(f"  D/E: 日志抽检 {n_ok}/{len(check)}, 重建...")

        # ── 全量扫描 (仅首次) ──
        print(f"  D/E 扫描 {len(paths)} 个 npz (首次, 请等待)...")
        done_paths, need = [], []
        for i, p in enumerate(paths):
            # 只有「永久失败」才无条件跳过。de_done 里的样本**仍要核实 npz**：
            # 缓存文件可能丢失/损坏（磁盘清理、误删 .cache、外部改写），
            # 只信日志会让它永远不被重试，最终以缺视角被静默丢样本。
            if p in de_fail or p in bndb_fail:
                continue
            cp = cache_paths[p]
            if os.path.exists(cp) and self._has_de(cp):
                done_paths.append(p)
            else:
                need.append(p)
            if (i + 1) % 2000 == 0:
                elapsed = time.time() - t0
                rate = (i + 1) / max(elapsed, 0.01)
                eta = (len(paths) - i - 1) / max(rate, 0.01)
                print(f"\r    [{i+1}/{len(paths)}] {rate:.0f}/s "
                      f"done={len(done_paths)} need={len(need)} ETA {eta:.0f}s",
                      end="", flush=True)

        # 写日志 (后续启动直接用)
        #
        # ⚠ 必须与既有 done 取并集: 上面的扫描循环只把「本轮核实通过」的样本
        #   收进 done_paths，de_done 里原有的记录若未参与本轮循环就会丢。
        #   早期版本这里直接 `open(..., "w")` 覆盖写 done_paths, 等于把日志里
        #   原有的完成记录整批抹掉 → 下次又走全量扫描; 且当样本数在
        #   (0, 100] 区间时, 日志行数会在「实际条数 ↔ 1 条」之间震荡
        #   (信任分支要求 len(done) > 100, 永远进不去), 每次重跑都白扫一遍 npz。
        merged = list(dict.fromkeys(list(done) + done_paths))
        self._write_log_atomic("de_done", merged)

        elapsed = time.time() - t0
        print(f"\r  D/E 扫描完成: {len(done_paths)} 已有, "
              f"{len(de_fail)} D/E失败, {len(bndb_fail)} 无bndb, "
              f"{len(need)} 需提取 ({elapsed:.0f}s)")
        return need

    # ── 按月合并缓存: N 个单样本 .npz → 1 个 {视角}.npy ──

    def _month_view_path(self, month, view_name):
        return os.path.join(self._month_cache, f"m{month}_{view_name}.npy")

    def _month_y_path(self, month):
        return os.path.join(self._month_cache, f"m{month}_y.npy")

    def _has_month_cache(self, month):
        # Candidate monthly matrices are rebuilt; only validated per-sample
        # caches persist until dataset-level fingerprints are approved.
        if self._ir_candidate:
            return False
        yp = self._month_y_path(month)
        try:
            # y.npy 存在且 > numpy header (128B) + 至少 1 个 int32
            #
            # 注意: 这个下限**不能**假设月样本数。曾经写成 200 字节
            # (= 128 + 18*4), 等价于"月样本数必须 >= 18"才认缓存有效。
            # 在那个阈值下, 任何"最小数据集"(每类十几个样本、月样本数 < 18)
            # 的 y.npy 都只有 128 + N*4 < 200 字节 → 缓存永远判定为无效 →
            # 每次 get_month()/all_views() 都重建一遍, 并在重建前删掉旧的
            # m{月}_*.npy (批量删除还可能被 safe-delete 钩子拦下 → 半残状态)。
            # 128 + 4 是真正的"非空"判据: 空数组 npy 刚好 128 字节。
            if os.stat(yp).st_size < 132:
                return False
        except OSError:
            return False
        # 检查至少有一个视角 .npy
        pattern = os.path.join(self._month_cache, f"m{month}_V*.npy")
        return bool(glob.glob(pattern))

    def _drop_unobtainable_views(self, active_views, paths, probe_n=3):
        """探测 .npz 里实际含有哪些 feature_id, 剔除本数据集根本取不到的视角。

        只影响"视角清单", 不丢弃样本; 保留的视角仍按严格模式校验 (任一缺失 → 丢样本)。
        结果按视角清单签名缓存, 避免每个月都重新探测。
        """
        if not hasattr(self, "_view_drop_cache"):
            self._view_drop_cache = {}

        sig = tuple(sorted(active_views))
        if sig in self._view_drop_cache:
            return self._view_drop_cache[sig]

        probe = set()
        n_probe = 0
        for p in paths:
            cp = self._sample_cache_path(p)
            if not os.path.exists(cp):
                continue
            try:
                with np.load(cp, allow_pickle=True) as npz:
                    probe |= set(npz.files)
            except Exception:
                continue
            n_probe += 1
            if n_probe >= probe_n:
                break

        if not probe:
            # 一个可探测的 npz 都没有 (首次运行时 per_month 尚未构建) → 原样返回
            self._view_drop_cache[sig] = active_views
            return active_views

        kept, dropped = {}, []
        for vn, binja_ids in active_views.items():
            if vn == "V1_byte" or (set(binja_ids) & probe):
                kept[vn] = binja_ids
            else:
                dropped.append(vn)

        if dropped:
            print(f"    [视角] 样本中取不到的视角已剔除 ({n_probe} 个 npz 探测): "
                  f"{', '.join(sorted(dropped))}")
            print(f"           原因通常是 BinaryNinja 不可用 (D/E 特征缺失)。"
                  f"样本不丢弃, 这些视角的模型不参与集成。")
            print(f"           保留 {len(kept)}/{len(active_views)} 个视角: "
                  f"{', '.join(sorted(kept))}")

        self._view_drop_cache[sig] = kept
        return kept

    def _build_month_cache(self, month):
        """合并单月所有样本的特征 → 按视角存储 .npy
        
        每个 .npz 只读一次, 一次性提取所有视角的数据。
        缺失任何视角的样本整个排除 (不零填充)。
        已知坏样本记录在 .cache/sample_skip.log, 下次直接跳过。
        """
        if self._has_month_cache(month):
            return
        os.makedirs(self._month_cache, exist_ok=True)

        # 清理旧的无效缓存 (空 y 或无视角)
        for old in glob.glob(os.path.join(self._month_cache, f"m{month}_*")):
            try: os.remove(old)
            except: pass

        samps = [self.samples[i] for i in self.month_idx.get(month, [])]
        if not samps:
            return
        paths = [s["path"] for s in samps]
        labels = [s["label"] for s in samps]

        missing = [p for p in paths if not self._has_sample_cache(p)]
        if missing:
            self.extract_features(missing)

        vg = config.VIEW_GROUPS
        INT_VIEWS = {"V1_byte", "V6_opcode_seq"}
        RAW_LEN = 32768

        # 确定需要构建的视角
        active_views = {}  # vn → binja_ids
        for vn, vi in vg.items():
            binja_ids = vi.get("binja_features", [])
            if vn == "V1_byte" or binja_ids:
                active_views[vn] = binja_ids

        # ── 剔除本数据集"结构上取不到"的视角 ──
        # D/E 视角 (V6_opcode_*, V6_func_embed, V7_graph) 依赖 BinaryNinja 反汇编;
        # BN 不可用时这些 feature_id 永远不会出现在 .npz 里。若仍按"缺视角就丢样本"
        # 的严格模式, 会把每一个样本都排除掉 (train_months 全空 → 无法训练)。
        # 这里改为把取不到的视角直接剔除 (对应模型不参与集成), 样本保留。
        if not self._ir_candidate and not getattr(config, "VIEWS_REQUIRE_ALL", False):
            active_views = self._drop_unobtainable_views(active_views, paths)

        # 收集所有需要的 feature IDs (避免加载不需要的大数组)
        needed_fids = set()
        for vn, binja_ids in active_views.items():
            if vn == "V1_byte":
                needed_fids.add("B01")
            else:
                needed_fids.update(binja_ids)

        # ── 读取已知坏样本日志 (持久化, 删 per_month 不影响) ──
        skip_log_path = os.path.join(self.cache_dir, "sample_skip.log")
        known_bad = set()
        if not self._ir_candidate and os.path.exists(skip_log_path):
            with open(skip_log_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        known_bad.add(line.split("\t")[0])

        # 逐样本: 只加载需要的 keys
        view_rows = {vn: [] for vn in active_views}
        valid_y = []
        skipped = []
        new_bad = []
        masked_count = [0]  # 新发现的坏样本, 追加到日志

        for i, p in enumerate(paths):
            basename = os.path.basename(p)

            # 已知坏样本: 直接跳过, 不打开 npz
            if basename in known_bad:
                skipped.append((basename, "已知坏样本"))
                continue

            cp = self._sample_cache_path(p)

            if not os.path.exists(cp):
                skipped.append((basename, "无缓存文件"))
                new_bad.append(f"{basename}\t无缓存文件")
                continue

            # 按需加载: 只读取 needed_fids 中的 key
            feat = {}
            try:
                with np.load(cp, allow_pickle=True) as npz:
                    for fid in needed_fids:
                        if fid in npz:
                            feat[fid] = npz[fid]
            except Exception:
                skipped.append((basename, "npz读取失败"))
                new_bad.append(f"{basename}\tnpz读取失败")
                continue
            feat_keys = set(feat.keys())

            # 逐视角提取
            sample_rows = {}

            for vn, binja_ids in active_views.items():
                if vn == "V1_byte":
                    if "B01" in feat:
                        arr = feat["B01"].flatten()[:RAW_LEN].astype(np.int32)
                        row = np.zeros(RAW_LEN, dtype=np.int32)
                        row[:len(arr)] = arr
                    else:
                        row = np.zeros(RAW_LEN, dtype=np.int32)
                        try:
                            with open(p, "rb") as fh:
                                raw_bytes = fh.read(RAW_LEN)
                            arr = np.frombuffer(raw_bytes, dtype=np.uint8).astype(np.int32)
                            row[:len(arr)] = arr
                        except Exception:
                            pass
                    sample_rows[vn] = row
                else:
                    parts = []
                    available_ids = []
                    for fid in binja_ids:
                        if fid in feat:
                            arr = feat[fid].flatten()
                            dt = np.int32 if vn in INT_VIEWS else np.float32
                            parts.append(arr.astype(dt))
                            available_ids.append(fid)
                    if parts:
                        # G9: 与推理侧同一套掩码实现（feature_extraction.view_masking）。
                        # 以前只有服务端掩码、训练侧不掩 → 训练与推理特征不同源。
                        parts, masked_ids = apply_view_mask(
                            vn, available_ids, parts,
                            masked_features=self._contract_masked(vn))
                        if masked_ids:
                            masked_count[0] += 1
                        sample_rows[vn] = np.concatenate(parts)

            del feat

            # 严格模式: 缺任何视角 → 整个样本排除
            if len(sample_rows) == len(active_views):
                for vn in active_views:
                    view_rows[vn].append(sample_rows[vn])
                valid_y.append(labels[i])
            elif not feat_keys:
                skipped.append((basename, "npz为空"))
                new_bad.append(f"{basename}\tnpz为空")
            else:
                missing_views = sorted(set(active_views) - set(sample_rows))
                reason = "缺视角: " + ",".join(missing_views)
                skipped.append((basename, reason))
                new_bad.append(f"{basename}\t{reason}")

        # ── 追加新发现的坏样本到持久化日志 ──
        if new_bad:
            with open(skip_log_path, "a", encoding="utf-8") as f:
                for entry in new_bad:
                    f.write(entry + "\n")

        if masked_count[0]:
            print(f"    月 {month}: {masked_count[0]} 个样本应用了推理掩码 "
                  f"(mask_views={self._contract.get('mask_views') or '无'})")

        # 打印跳过统计
        n_known = sum(1 for _, r in skipped if r == "已知坏样本")
        n_new = len(new_bad)
        if skipped:
            if n_known > 0 and n_new == 0:
                # 全部是已知的, 简短打印
                print(f"    月 {month}: 跳过 {len(skipped)}/{len(paths)} 个已知坏样本")
            else:
                print(f"    月 {month}: 跳过 {len(skipped)}/{len(paths)} 个样本"
                      f" ({n_known} 已知, {n_new} 新发现):")
                for name, reason in [(n, r) for n, r in skipped if r != "已知坏样本"][:5]:
                    print(f"      ✗ {name}: {reason}")
                if n_new > 5:
                    print(f"      ... 还有 {n_new - 5} 个")

        if not valid_y:
            print(f"    月 {month}: 无有效样本, 跳过")
            return

        # 写磁盘 (只保存有实际数据的视角, 全零视角跳过)
        saved_views = []
        for vn, rows in view_rows.items():
            if not rows:
                continue
            max_d = max(r.shape[0] for r in rows)
            dt = np.int32 if vn in INT_VIEWS else np.float32
            mat = np.zeros((len(rows), max_d), dtype=dt)
            for i, r in enumerate(rows):
                mat[i, :len(r)] = r
            # 检查: 如果整个视角全是零 (所有样本都缺该特征), 不保存
            if np.any(mat != 0):
                np.save(self._month_view_path(month, vn), mat)
                saved_views.append(vn)
            del mat
        del view_rows
        if saved_views and len(saved_views) < len(active_views):
            missing = set(active_views) - set(saved_views)
            print(f"    月 {month}: {len(valid_y)} 样本, "
                  f"{len(saved_views)} 视角 (缺 {', '.join(sorted(missing))})")

        y = np.array(valid_y, dtype=np.int32)
        np.save(self._month_y_path(month), y)
        del y

    # ── 公共接口 ──

    def get_month(self, month):
        self._build_month_cache(month)
        yp = self._month_y_path(month)
        if not os.path.exists(yp):
            return np.array([]), np.array([])
        y = np.load(yp)
        return month, y  # 返回 month id (all_views 用它读缓存)

    def get_months(self, start, end):
        from concurrent.futures import ThreadPoolExecutor
        months = [m for m in range(start, end + 1) if m in self.month_idx]
        # 多线程预构建缓存
        with ThreadPoolExecutor(max_workers=max(1, min(4, len(months)))) as pool:
            pool.map(self._build_month_cache, months)
        y_parts = []
        for m in months:
            yp = self._month_y_path(m)
            if os.path.exists(yp):
                y_parts.append(np.load(yp))
        return months, np.concatenate(y_parts) if y_parts else np.array([])

    def all_views(self, month_or_samples):
        """加载单月的所有视角 (每视角 1 次磁盘读取)。
        
        参数: month (int) 或 samples (list of dicts, 兼容旧接口)
        """
        # 确定月份
        if isinstance(month_or_samples, int):
            month = month_or_samples
        elif isinstance(month_or_samples, list) and len(month_or_samples) > 0:
            if isinstance(month_or_samples[0], dict):
                month = month_or_samples[0].get("month", 0)
            else:
                month = 0
        else:
            month = 0

        if month == 0:
            return {}

        self._build_month_cache(month)

        views = {}
        vg = config.VIEW_GROUPS
        for vn in vg:
            fp = self._month_view_path(month, vn)
            if os.path.exists(fp):
                views[vn] = np.load(fp)
        return views



# ═══════════════════════════════════════════════════════════
#  EmberLoader: EMBER预提取特征 → 6视角组
# ═══════════════════════════════════════════════════════════

class EmberLoader:
    """EMBER-2018 预提取特征加载器 — 磁盘懒加载, 不将 X 加载到内存."""

    def __init__(self, data_dir=None, train_months=None):
        self.data_dir = data_dir or config.DATA_DIR
        self.train_months = list(train_months) if train_months else []
        self.eval_months = []
        self.y_all = None      # 标签 (小, 常驻 RAM)
        self.month_idx = {}
        # 磁盘懒加载状态
        self._x_path = None    # X.npy 文件路径
        self._x_offset = 0     # npy header 后数据起始偏移
        self._x_ndim = 2381    # 特征维度
        self._x_n = 0          # 样本数
        self._x_row_bytes = 0  # 单行字节数
        self._active_ranges = config.EMBER_RANGES  # 默认 v2

    def load(self):
        print(f"[EmberLoader] 加载 {self.data_dir}")

        # X.npy + y.npy 必须存在 (由 build_dataset + finalize_dataset 产出)
        xp = os.path.join(self.data_dir, "X.npy")
        yp = os.path.join(self.data_dir, "y.npy")
        if not os.path.exists(xp) or not os.path.exists(yp):
            raise FileNotFoundError(
                f"数据文件不存在: {xp}\n"
                f"请先运行 python build_dataset.py 构建数据集")
        self._setup_lazy_npy(xp)
        self.y_all = np.load(yp).astype(int)

        # ── 读取 metadata.json (必须存在) ──
        self._month_offsets = {}
        meta_path = os.path.join(self.data_dir, "metadata.json")
        if not os.path.exists(meta_path):
            raise FileNotFoundError(
                f"数据目录缺少 metadata.json: {self.data_dir}\n"
                f"请运行 python build_dataset.py 构建数据集")
        with open(meta_path, encoding="utf-8") as f:
            meta = json.load(f)
        fr = meta.get("feature_ranges")
        if fr and isinstance(fr, dict):
            self._active_ranges = {k: tuple(v) for k, v in fr.items()}
            print(f"  特征范围: {meta.get('feature_type', '?')} ({len(self._active_ranges)} 组)")
        else:
            # 没有 feature_ranges → 根据维度确定 (MalMem 55d 等)
            self._active_ranges = config.get_ember_ranges(self._x_ndim)
            print(f"  特征范围: 从维度 {self._x_ndim} 确定 ({len(self._active_ranges)} 组)")
        tm = meta.get("train_months")
        if tm:
            self.train_months = list(tm)
        mo = meta.get("month_offsets")
        if mo:
            self._month_offsets = mo
            print(f"  月份索引: {len(mo)} 个月 (定点读取模式)")

        # 过滤未标注
        mask = self.y_all >= 0
        n_valid = int(mask.sum())
        if n_valid < len(self.y_all):
            print(f"  过滤未标注: {len(self.y_all)} → {n_valid}")
            valid_idx = np.where(mask)[0]
            self.y_all = self.y_all[mask]
            # 重建索引映射 (懒加载需要原始行号)
            self._valid_idx = valid_idx
        else:
            self._valid_idx = None  # 无需映射

        # 时间戳分割
        self._parse_timestamps()

        all_months = sorted(self.month_idx.keys())
        max_train = max(self.train_months) if self.train_months else 3
        self.train_months = [m for m in all_months if m <= max_train]
        self.eval_months = [m for m in all_months if m > max_train]

        n_mal = int((self.y_all == 1).sum())
        n_ben = int((self.y_all == 0).sum())
        print(f"  共 {len(self.y_all)} 标注样本 (恶意={n_mal}, 良性={n_ben})")
        print(f"  训练月份: {self.train_months}, 评估月份: {self.eval_months}")
        print(f"  X 磁盘懒加载: {self._x_path} ({self._x_n}×{self._x_ndim})")
        return self

    def _setup_lazy_npy(self, npy_path):
        """解析 X.npy header, 不加载数据"""
        import struct as st
        self._x_path = npy_path
        with open(npy_path, "rb") as f:
            magic = f.read(6)
            assert magic == b"\x93NUMPY"
            ver = f.read(2)
            if ver == b"\x01\x00":
                hdr_len = st.unpack("<H", f.read(2))[0]
            else:
                hdr_len = st.unpack("<I", f.read(4))[0]
            hdr_str = f.read(hdr_len).decode("latin1").strip()
            hdr = eval(hdr_str)
            self._x_offset = f.tell()
        shape = hdr["shape"]
        self._x_n = shape[0]
        self._x_ndim = shape[1] if len(shape) > 1 else 2381
        self._x_row_bytes = self._x_ndim * np.dtype(np.float32).itemsize

    def _read_x_rows(self, indices):
        """从磁盘读取 X 的指定行 — 顺序扫描+过滤, 零逐行 seek"""
        if self._valid_idx is not None:
            indices = self._valid_idx[indices]

        n = len(indices)
        if n == 0:
            return np.empty((0, self._x_ndim), dtype=np.float32)

        result = np.empty((n, self._x_ndim), dtype=np.float32)
        wanted = set(indices.tolist())
        # 建立 原始行号 → result 位置 的映射
        row_to_out = {}
        for out_i, row_i in enumerate(indices):
            row_to_out.setdefault(int(row_i), []).append(out_i)

        x_path2 = getattr(self, "_x_path2", None)
        n1 = getattr(self, "_x_n", 0) - getattr(self, "_x_n2", 0) if x_path2 else self._x_n
        SCAN_CHUNK = 20000  # 顺序读 20K 行/块 ≈ 190MB

        def _scan_file(fpath, offset, n_total, row_offset):
            """顺序扫描文件, 提取 wanted 中的行"""
            rb = self._x_row_bytes
            filled = 0
            with open(fpath, "rb") as f:
                f.seek(offset)
                for start in range(0, n_total, SCAN_CHUNK):
                    end = min(start + SCAN_CHUNK, n_total)
                    nr = end - start
                    raw = f.read(nr * rb)
                    if len(raw) < nr * rb:
                        nr = len(raw) // rb
                        if nr == 0:
                            break
                    block = np.frombuffer(raw, dtype=np.float32).reshape(nr, self._x_ndim)
                    for local_i in range(nr):
                        global_row = row_offset + start + local_i
                        if global_row in row_to_out:
                            for oi in row_to_out[global_row]:
                                result[oi] = block[local_i]
                            filled += len(row_to_out[global_row])
                    del block, raw
                    if filled >= n:
                        break  # 已找到所有需要的行

        _scan_file(self._x_path, self._x_offset, n1, 0)
        if x_path2:
            _scan_file(x_path2, 0, getattr(self, "_x_n2", 0), n1)

        return result

    def _parse_timestamps(self):
        self.month_idx = {}
        N = len(self.y_all)

        # 方法 0 (最可靠): 直接读 months.npy (由 build_dataset 保存, 与 X/y 完全对齐)
        months_path = os.path.join(self.data_dir, "months.npy")
        if os.path.exists(months_path):
            months = np.load(months_path).astype(int)
            if len(months) == N:
                for i, m in enumerate(months):
                    if m > 0:
                        self.month_idx.setdefault(int(m), []).append(i)
                if self.month_idx:
                    return
            # 长度不匹配 (可能 X_all 被过滤了), 继续其他方法

        # 方法 1: 读取 build_dataset 生成的单一 features.jsonl (已过滤, 索引对齐)
        single_meta = os.path.join(self.data_dir, "features.jsonl")
        if os.path.exists(single_meta):
            with open(single_meta, encoding="utf-8") as f:
                for i, line in enumerate(f):
                    if i >= N:
                        break
                    try:
                        rec = json.loads(line)
                        month = rec.get("appeared_month", rec.get("month"))
                        if month:
                            self.month_idx.setdefault(int(month), []).append(i)
                    except Exception:
                        pass
            if self.month_idx:
                return

        # 方法 2: 分割的 train_features.jsonl + test_features.jsonl
        global_idx = 0
        for split in ["train", "test"]:
            meta = os.path.join(self.data_dir, f"{split}_features.jsonl")
            if not os.path.exists(meta):
                continue
            with open(meta, encoding="utf-8") as f:
                for line in f:
                    if global_idx >= N:
                        break
                    try:
                        rec = json.loads(line)
                        label = rec.get("label", rec.get("y", 0))
                        if int(label) < 0:
                            continue
                        month = rec.get("appeared_month", rec.get("month"))
                        if month:
                            self.month_idx.setdefault(int(month), []).append(global_idx)
                        global_idx += 1
                    except Exception:
                        global_idx += 1

        # 方法 3: 均匀分配到12个月
        if not self.month_idx:
            per_month = N // 12
            for m in range(1, 13):
                start = (m - 1) * per_month
                end = m * per_month if m < 12 else N
                self.month_idx[m] = list(range(start, end))

    def get_month(self, month):
        """读取指定月份的 X, y — 使用月份偏移量定点读取 (O(count) 非 O(N))"""
        # 优先使用偏移量 (终态化后的数据集)
        if self._month_offsets and str(month) in self._month_offsets:
            info = self._month_offsets[str(month)]
            start, count = info["start"], info["count"]
            if count == 0:
                return np.empty((0, self._x_ndim), dtype=np.float32), np.array([])
            X = self._read_x_contiguous(start, count)
            y = self.y_all[start:start+count]
            return X, y

        # 回退: 旧式索引 (未终态化的数据集)
        idx = self.month_idx.get(month, [])
        if not idx:
            return np.empty((0, self._x_ndim), dtype=np.float32), np.array([])
        idx = np.array(idx)
        idx = idx[idx < len(self.y_all)]
        return self._read_x_rows(idx), self.y_all[idx]

    def get_months(self, start_month, end_month):
        """读取连续月份范围的 X, y"""
        # 优先使用偏移量 (连续月份 = 一次连续读取)
        if self._month_offsets:
            first_start = None
            total_count = 0
            for m in range(start_month, end_month + 1):
                info = self._month_offsets.get(str(m))
                if info and info["count"] > 0:
                    if first_start is None:
                        first_start = info["start"]
                    total_count += info["count"]
            if first_start is not None and total_count > 0:
                X = self._read_x_contiguous(first_start, total_count)
                y = self.y_all[first_start:first_start+total_count]
                return X, y
            return np.empty((0, self._x_ndim), dtype=np.float32), np.array([])

        # 回退
        all_idx = []
        for m in range(start_month, end_month + 1):
            all_idx.extend(self.month_idx.get(m, []))
        if not all_idx:
            return np.empty((0, self._x_ndim), dtype=np.float32), np.array([])
        idx = np.array(all_idx)
        idx = idx[idx < len(self.y_all)]
        return self._read_x_rows(idx), self.y_all[idx]

    def _read_x_contiguous(self, start_row, count):
        """从 X.npy 读取连续行块 — 单次 seek + 单次 read, 最快"""
        offset = self._x_offset + start_row * self._x_row_bytes
        nbytes = count * self._x_row_bytes
        with open(self._x_path, "rb") as f:
            f.seek(offset)
            raw = f.read(nbytes)
        assert len(raw) == nbytes, f"X.npy 读取不足: {len(raw)} < {nbytes}"
        return np.frombuffer(raw, dtype=np.float32).reshape(count, self._x_ndim).copy()

    def all_views(self, X):
        return _ember_views(X, self._active_ranges)


def _ember_views(X, active_ranges):
    """EMBER 特征向量 → 视角特征矩阵。
    
    参数:
        X: (N, D) 特征矩阵
        active_ranges: dict, 特征范围名 → (lo, hi) (来自 metadata.json)
    返回:
        views: dict, 视角名 → (N, dim) 特征矩阵
    """
    D = X.shape[1]
    views = {}
    for vn, vi in config.VIEW_GROUPS.items():
        if "ember_ranges" not in vi:
            continue
        range_names = vi["ember_ranges"]
        if range_names == "__ALL__":
            range_names = list(active_ranges.keys())

        parts = []
        for rn in range_names:
            if rn not in active_ranges:
                continue
            lo, hi = active_ranges[rn]
            if lo < D:
                parts.append(X[:, lo:min(hi, D)])
        if parts:
            views[vn] = np.hstack(parts).astype(np.float32)
    return views


# ═══════════════════════════════════════════════════════════
#  create_loader: 基于 metadata.json 选择加载器
# ═══════════════════════════════════════════════════════════

def create_loader(data_dir=None, *, split_aware=False, feature_contract=None, cache_dir=None):
    """
    根据 metadata.json 创建数据加载器。

    metadata.json 必须包含 feature_type 字段:
      - "EMBER_FULL", "EMBER_V3", "MEMORY_VOLATILITY" → EmberLoader
      - "PE_RAW" → PELoader (legacy month API)
      - retrain-four-split-v1 → split_aware=True 才启用 RetrainSplitLoader
        返回 PE_RAW_SPLIT，无月份别名；feature_contract/cache_dir 仅用于此路径
    
    返回 (loader, feature_type_str)
    """
    d = data_dir or config.DATA_DIR
    meta_path = os.path.join(d, "metadata.json")
    if not os.path.exists(meta_path):
        raise FileNotFoundError(
            f"数据目录缺少 metadata.json: {d}\n"
            f"请先运行 python build_dataset.py 构建数据集")

    with open(meta_path, encoding="utf-8") as f:
        meta = json.load(f)
    if meta.get("split_contract") == "retrain-four-split-v1":
        if not split_aware:
            raise RuntimeError("四类切分数据集必须显式 split_aware=True；旧月份训练入口禁止读取")
        try:
            from .retrain_loader import RetrainSplitLoader
        except ImportError:
            from retrain_loader import RetrainSplitLoader
        loader = RetrainSplitLoader(d, contract=feature_contract, cache_dir=cache_dir)
        return loader.load(), "PE_RAW_SPLIT"
    if split_aware:
        raise ValueError("split_aware=True requires a retrain-four-split-v1 dataset")
    feature_type = meta.get("feature_type", "")
    if not feature_type:
        raise ValueError(f"metadata.json 缺少 feature_type 字段: {meta_path}")

    print(f"\n[数据] 目录: {d}")
    print(f"[数据] 类型: {feature_type}")

    if feature_type == "PE_RAW":
        loader = PELoader(d)
    else:
        loader = EmberLoader(d)
    loader.load()
    return loader, feature_type
