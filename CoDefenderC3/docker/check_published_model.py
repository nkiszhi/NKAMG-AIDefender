#!/usr/bin/env python3
"""Check the paired release files against their manifest without unpickling."""
from hashlib import file_digest
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]


def validate(directory, revision):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != "published-model-manifest-v1":
        raise ValueError("expected published-model-manifest-v1")
    for name, filename in (("model", "trained_models_runtime.pkl"), ("fusion", "fusion_policy.json")):
        entry = manifest[name]
        if entry["file"] != filename:
            raise ValueError(f"unexpected {name} filename in manifest")
        file = directory / filename
        if file.stat().st_size != entry["bytes"] or entry["bytes"] <= 0:
            raise ValueError(f"size mismatch: {file}")
        with file.open("rb") as handle:
            if file_digest(handle, "sha256").hexdigest() != entry["sha256"]:
                raise ValueError(f"SHA256 mismatch: {file}")
    if manifest["model"]["implementation_revision"] != revision:
        raise ValueError("published model and copied source implementation revisions differ")
    return manifest["model"].get("deployable") is True


def main():
    sys.path.insert(0, str(ROOT))
    from models.input_contract import implementation_revision

    try:
        certified = validate(ROOT / "published_model", implementation_revision())
    except (OSError, ValueError, KeyError) as error:
        print(f"[published model] {error}", file=sys.stderr)
        return 1
    print("[published model] sizes, SHA256 and source revision match; deployable=" + str(certified))
    return 0


if __name__ == "__main__":
    sys.exit(main())
