#!/usr/bin/env bash
# CPU SMDA full-engine build: embed an already initialized signature snapshot.
set -euo pipefail

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    cat <<'HELP'
Usage: bash docker/build_smda_cpu.sh [IMAGE_TAG] [docker build options...]
Default tag: codefender-c3:smda-cpu
Prerequisites: Docker (Linux containers), Python 3.11+, published_model/ and
an initialized project-root signatures/ volume. Stop its writer before building.
Signature seeds are not needed at build or runtime.
PYTHON=/path/to/python selects the build/check interpreter.
Example:
  bash docker/build_smda_cpu.sh codefender-c3:smda-cpu --progress=plain
HELP
    exit 0
fi

TAG=codefender-c3:smda-cpu
if [[ $# -gt 0 && "$1" != -* ]]; then
    TAG="$1"
    shift
fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONIOENCODING=utf-8

if ! command -v docker >/dev/null 2>&1; then
    echo "[build-smda-cpu] Docker CLI not found." >&2
    exit 2
fi
PY="${PYTHON:-}"
if [[ -z "$PY" ]]; then
    for candidate in python3 python py; do
        if command -v "$candidate" >/dev/null 2>&1; then
            PY="$candidate"
            break
        fi
    done
fi
if [[ -z "$PY" ]]; then
    echo "[build-smda-cpu] Python not found; set PYTHON=/path/to/python." >&2
    exit 2
fi

for artifact in trained_models_runtime_mg.pkl fusion_policy.json MANIFEST.json malgraph/best_checkpoint.pt malgraph/train_external_function_name_vocab.jsonl; do
    if [[ ! -s "published_model/$artifact" ]]; then
        echo "[build-smda-cpu] Missing or empty published_model/$artifact." >&2
        exit 2
    fi
done

exec "$PY" docker/stage_signature_volume.py build "$TAG" "$@"
