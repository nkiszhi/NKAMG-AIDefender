#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
用法：bash start_local.sh

在 127.0.0.1:8000 启动 engine.app:app（单进程、纯 CPU，默认 SMDA）。
需要预先安装 Python 依赖，并准备发布模型和已初始化的完整签名卷。

可覆盖的环境变量：
  CODEFENDER_PYEXE                     Python 路径（默认优先 .venv/bin/python）
  CODEFENDER_PORT                      监听端口（其次 CODEFENDER_PRODUCTION_PORT）
  CODEFENDER_MODEL_PATH                默认 published_model/trained_models_runtime_mg.pkl
  CODEFENDER_PRODUCTION_SIGNATURE_DIR  默认 signatures/
  CODEFENDER_DISASM_BACKEND            默认 smda

仅对可信模型做本机验证：脚本默认允许未认证产物和运行环境版本差异。
可分别设置 CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT=0 和
CODEFENDER_ALLOW_RUNTIME_MISMATCH=0 保留相应门禁。
EOF
}

fail() {
    printf '[local] ERROR: %s\n' "$@" >&2
    exit 1
}

# Accept the previous local-only flag for existing launch commands.
if (( $# == 1 )) && [[ "$1" == --local-signature-upload ]]; then
    shift
fi
if (( $# > 0 )); then
    if (( $# == 1 )) && [[ "$1" == -h || "$1" == --help ]]; then
        usage
        exit 0
    fi
    usage >&2
    exit 2
fi

CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
project_dir="$(pwd -P)"
python_exe="${CODEFENDER_PYEXE:-}"
if [[ -z "$python_exe" ]]; then
    if [[ -x "$project_dir/.venv/bin/python" ]]; then
        python_exe="$project_dir/.venv/bin/python"
    elif command -v python3 >/dev/null 2>&1; then
        python_exe=python3
    else
        python_exe=python
    fi
fi

export CODEFENDER_MODEL_PATH="${CODEFENDER_MODEL_PATH:-$project_dir/published_model/trained_models_runtime_mg.pkl}"
# 33-model release: MalGraph is a real special slot and votes through fusion.
export CODEFENDER_ENABLE_MALGRAPH="${CODEFENDER_ENABLE_MALGRAPH:-1}"
export CODEFENDER_MALGRAPH_CKPT="${CODEFENDER_MALGRAPH_CKPT:-$project_dir/published_model/malgraph/best_checkpoint.pt}"
export CODEFENDER_MALGRAPH_VOCAB="${CODEFENDER_MALGRAPH_VOCAB:-$project_dir/published_model/malgraph/train_external_function_name_vocab.jsonl}"
export CODEFENDER_MALGRAPH_SMDA_PATH="${CODEFENDER_MALGRAPH_SMDA_PATH:-$project_dir/published_model/runtime}"
export CODEFENDER_MALGRAPH_SMDA_VERSION="${CODEFENDER_MALGRAPH_SMDA_VERSION:-5.0.2}"
export CODEFENDER_MALGRAPH_MAX_VOCAB_SIZE="${CODEFENDER_MALGRAPH_MAX_VOCAB_SIZE:-1000}"
export CODEFENDER_PRODUCTION_SIGNATURE_DIR="${CODEFENDER_PRODUCTION_SIGNATURE_DIR:-$project_dir/signatures}"
# Seeds are for initialization only; keep them separate from the runtime volume.
export CODEFENDER_HASH_DB_DIR="$project_dir/signature-seeds"
export CODEFENDER_HASH_DB_ENABLED=1 CODEFENDER_FUZZY_DB_ENABLED=1
export CODEFENDER_REQUIRE_HASH_DB=1 CODEFENDER_REQUIRE_ALLOWLIST=1
export CODEFENDER_ENV=prod CODEFENDER_RUNTIME_CFG_DISABLE=1
export CODEFENDER_DISASM_BACKEND="${CODEFENDER_DISASM_BACKEND:-smda}"
export CODEFENDER_MODEL_DEVICE=cpu CODEFENDER_MALGRAPH_DEVICE=cpu CUDA_VISIBLE_DEVICES=-1
export CODEFENDER_PRODUCTION_HOST=127.0.0.1
export CODEFENDER_PRODUCTION_PORT="${CODEFENDER_PORT:-${CODEFENDER_PRODUCTION_PORT:-8000}}"
export PYTHONIOENCODING=utf-8
# WorkBuddy/CodeBuddy injects a safe-delete sitecustomize into every Python
# child process. Signature updates stage many shards and drop the unchanged
# ones with Path.unlink(); the bulk-delete guard then raises SystemExit inside
# the daemon worker, leaving the job stuck at "running" forever. This is a
# long-lived server, not an IDE tool call: keep its file operations native.
export CODEBUDDY_SAFE_DELETE_ENABLED=0
# Match start_local.cmd for local verification; the code revision check still applies.
export CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT="${CODEFENDER_ALLOW_UNCERTIFIED_ARTIFACT:-1}"
export CODEFENDER_ALLOW_RUNTIME_MISMATCH="${CODEFENDER_ALLOW_RUNTIME_MISMATCH:-1}"

volume="$CODEFENDER_PRODUCTION_SIGNATURE_DIR"
if [[ ! -r "$volume/catalog.sqlite3" || ! -f "$volume/catalog.sqlite3" ||
      ! -d "$volume/versions" || ! -d "$volume/jobs" ]]; then
    fail "找不到已初始化的完整签名卷：$volume" \
         "应包含可读的 catalog.sqlite3、versions/ 和 jobs/；种子目录不是运行卷。" \
         "请放入初始化完成的整卷，或设置 CODEFENDER_PRODUCTION_SIGNATURE_DIR。"
fi
if [[ ! -f "$CODEFENDER_MODEL_PATH" || ! -r "$CODEFENDER_MODEL_PATH" ]]; then
    fail "找不到可读的模型文件：$CODEFENDER_MODEL_PATH" \
         "请准备配套的 published_model/ 发布文件，或设置 CODEFENDER_MODEL_PATH。"
fi
if ! "$python_exe" --version >/dev/null 2>&1; then
    fail "无法运行 Python：$python_exe。请激活已安装依赖的环境，或设置 CODEFENDER_PYEXE。"
fi

exec "$python_exe" -u -m uvicorn engine.app:app \
    --host "$CODEFENDER_PRODUCTION_HOST" --port "$CODEFENDER_PRODUCTION_PORT" --workers 1
