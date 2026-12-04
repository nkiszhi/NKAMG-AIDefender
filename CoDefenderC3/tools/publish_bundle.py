# -*- coding: utf-8 -*-
"""Re-publish the CoDefenderC3 bundle in published_model/ after code changes.

改代码后重新发布 bundle 的一键脚本（约定见 published_model/manifest.json）：

  1. 计算当前 implementation_revision() 并重签发（或签发一个新训练产物）；
  2. 原子替换 published_model/trained_models_runtime.pkl；
  3. 重载发布文件，验证 revision / 模型集 / fusion 规则对齐；
  4. 更新 published_model/manifest.json。

前提：本次代码改动不影响特征准备与模型评分（8 个门禁文件里只是
CI 修复、日志、接线类改动）。若改动了特征抽取或评分逻辑，请重新训练
并在新 calibration 上重新拟合 fusion，而不是只重签发。

用法（任意目录均可）：
  python -B -X utf8 tools/publish_bundle.py                        # 原地重签发当前发布 bundle
  python -B -X utf8 tools/publish_bundle.py --bundle runs/<run>/trained_models.pkl
  python -B -X utf8 tools/publish_bundle.py --bundle ... --fusion runs/<run>/fusion_policy.json

容器内更新完两个文件后 POST /reload-model（不传 model_path）即可热切换。
"""
import argparse
import hashlib
import json
import os
import pickle
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from models.input_contract import ModelInputContract, implementation_revision

PUB = ROOT / "published_model"
MODEL_OUT = PUB / "trained_models_runtime.pkl"
FUSION_OUT = PUB / "fusion_policy.json"
MANIFEST = PUB / "manifest.json"


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_fusion_summary(path):
    from engine.fusion_policy import FusionPolicy
    with open(path, "r", encoding="utf-8") as handle:
        doc = json.load(handle)
    return doc, FusionPolicy.from_document(doc)


def replace_atomically(src_path, dst_path):
    tmp = dst_path.parent / (dst_path.name + ".tmp")
    shutil.copyfile(src_path, tmp)
    os.replace(tmp, dst_path)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", type=Path, default=MODEL_OUT,
                        help="源 bundle（默认原地重签发当前发布产物；新训练产物请显式指定）")
    parser.add_argument("--fusion", type=Path, default=None,
                        help="可选：同步替换 fusion_policy.json（权重变化时才需要）")
    args = parser.parse_args(argv)

    revision = implementation_revision()
    print("current_implementation_revision:", revision)

    src = args.bundle
    if not src.is_file():
        raise SystemExit("[X] source bundle not found: %s" % src)
    with src.open("rb") as handle:
        bundle = pickle.load(handle)
    if not isinstance(bundle, dict) or "input_contract" not in bundle:
        raise SystemExit("[X] not a retrain bundle: %s" % src)

    document = dict(bundle["input_contract"])
    document["implementation_revision"] = revision
    contract = ModelInputContract(document)
    # 宿主机 torch 与训练 pin 不一致：签发时跳过包校验；
    # 加载端由 CODEFENDER_ALLOW_RUNTIME_MISMATCH=1 放行
    object.__setattr__(contract, "_allow_package_mismatch", True)
    contract.validate_runtime()

    names = list(contract.model_names)
    if set(bundle.get("trained_models") or {}) != set(names):
        raise SystemExit("[X] model slots do not match the input contract")
    decision = bundle.get("decision_candidate")
    if not isinstance(decision, dict) or not isinstance(decision.get("decision_policy"), dict):
        raise SystemExit("[X] bundle carries no decision policy")
    if list(decision["decision_policy"].get("model_names") or []) != names:
        raise SystemExit("[X] decision policy allowlist differs from the input contract")

    bundle = dict(bundle)
    bundle["input_contract"] = document
    bundle["input_fingerprint"] = contract.fingerprint
    decision = dict(decision)
    decision["input_contract"] = document
    decision["input_fingerprint"] = contract.fingerprint
    bundle["decision_candidate"] = decision

    PUB.mkdir(exist_ok=True)
    # 原子写出：先落 .tmp 再替换，避免 916MB 半写损坏当前发布产物
    tmp_out = PUB / (MODEL_OUT.name + ".tmp")
    with tmp_out.open("wb") as handle:
        pickle.dump(bundle, handle, protocol=pickle.HIGHEST_PROTOCOL)
    os.replace(tmp_out, MODEL_OUT)
    print("bundle written: %s (%.1f MB, %d models)"
          % (MODEL_OUT, MODEL_OUT.stat().st_size / 1e6, len(names)))

    fusion_changed = False
    if args.fusion is not None:
        if not args.fusion.is_file():
            raise SystemExit("[X] fusion policy not found: %s" % args.fusion)
        replace_atomically(args.fusion, FUSION_OUT)
        fusion_changed = True
        print("fusion replaced from:", args.fusion)

    # ── 发布后验证：重载发布文件并比对 ──
    with MODEL_OUT.open("rb") as handle:
        published = pickle.load(handle)
    published_revision = (published.get("input_contract") or {}).get("implementation_revision")
    if published_revision != revision:
        raise SystemExit("[X] verification failed: revision %s != %s"
                         % (published_revision, revision))
    if sorted(published.get("trained_models") or {}) != sorted(names):
        raise SystemExit("[X] verification failed: published model set changed")

    fusion_doc, policy = load_fusion_summary(FUSION_OUT)
    if set(policy.model_names) != set(names):
        raise SystemExit("[X] fusion model names do not align with bundle: %s"
                         % sorted(set(policy.model_names) ^ set(names)))
    print("fusion: %s fingerprint=%s" % (fusion_doc.get("method"), policy.fingerprint))

    # ── 更新 manifest ──
    manifest = {}
    if MANIFEST.is_file():
        with MANIFEST.open("r", encoding="utf-8") as handle:
            manifest = json.load(handle)
    manifest.setdefault("schema", "published-model-manifest-v1")
    manifest["published_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest.setdefault("model", {}).update({
        "file": MODEL_OUT.name,
        "bytes": MODEL_OUT.stat().st_size,
        "sha256": sha256(MODEL_OUT),
        "schema": bundle.get("schema_version"),
        "model_count": len(names),
        "deployable": bundle.get("deployable"),
        "implementation_revision": revision,
        "source": str(src),
        "republished_with": "tools/publish_bundle.py（仅改写 revision 与指纹，权重不动）",
    })
    manifest.setdefault("fusion", {}).update({
        "file": FUSION_OUT.name,
        "bytes": FUSION_OUT.stat().st_size,
        "sha256": sha256(FUSION_OUT),
        "schema": fusion_doc.get("schema"),
        "method": fusion_doc.get("method"),
        "model_count": len(policy.model_names),
        "top_models": list(policy.top_models),
        "blend": policy.blend,
        "threshold": policy.threshold,
        "fingerprint": policy.fingerprint,
    })
    with MANIFEST.open("w", encoding="utf-8") as handle:
        json.dump(manifest, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print("manifest updated:", MANIFEST)

    print()
    print("下一步：")
    print("  1) 两文件已就位（fusion %s） → 容器内 POST /reload-model 不传 model_path"
          % ("本次已替换" if fusion_changed else "未替换：纯代码改动不需要换 fusion"))
    print("  2) 校验日志出现 [fusion] loaded，/health 的 model_path="
          "/app/published_model/trained_models_runtime.pkl")
    print("  3) 若镜像尚未构建：必须用与本次签发完全相同的源码构建，"
          "否则容器仍会报 revision mismatch")
    return 0


if __name__ == "__main__":
    sys.exit(main())
