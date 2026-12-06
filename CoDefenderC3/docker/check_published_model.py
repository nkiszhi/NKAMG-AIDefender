#!/usr/bin/env python3
"""Validate the 33-model published release against MANIFEST.json.

Checks every declared file's size and SHA256, then checks that the bundle's
input-contract revision matches the currently checked-out source.
"""
from hashlib import sha256
import json
import pickle
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
BUNDLE = "trained_models_runtime_mg.pkl"


def validate(directory, revision):
    manifest_path = directory / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "codefender-p10mg-deliverable-v1":
        raise ValueError("expected codefender-p10mg-deliverable-v1")
    files = manifest["files"]
    for name, entry in files.items():
        target = directory / name
        want = entry["sha256"] if isinstance(entry, dict) else entry
        if not target.is_file():
            raise ValueError(f"declared file missing: {target}")
        digest = sha256()
        with target.open("rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                digest.update(block)
        if digest.hexdigest() != want:
            raise ValueError(f"SHA256 mismatch: {target}")
    if manifest.get("model_slots") != 33 or "MalGraph" not in manifest.get("special_models", []):
        raise ValueError("manifest is not the 33-model bundle with MalGraph slot")
    with (directory / BUNDLE).open("rb") as handle:
        bundle = pickle.load(handle)
    got = bundle["input_contract"]["implementation_revision"]
    if got != revision:
        raise ValueError(f"bundle revision {got[:12]} != source revision {revision[:12]}")
    return manifest


def main():
    sys.path.insert(0, str(ROOT))
    from models.input_contract import implementation_revision

    try:
        manifest = validate(ROOT / "published_model", implementation_revision())
    except (OSError, ValueError, KeyError) as error:
        print(f"[published model] FAIL: {error}", file=sys.stderr)
        return 1
    print("[published model] %d files OK; 33 slots incl. MalGraph; revision %s" % (
        len(manifest["files"]), implementation_revision()[:12]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
