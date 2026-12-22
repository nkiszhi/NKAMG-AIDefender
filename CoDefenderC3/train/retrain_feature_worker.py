"""One-sample worker. Analyze bytes; never execute a PE or import torch."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
import types
import numpy as np
try:
    from .retrain_contract import FeatureContract, ContractError
    from .retrain_cache import atomic_json, file_sha256, write_features
    from .retrain_feature_builder import validate_runtime, PURE_FEATURES, SMDA_FEATURES, EMBER_FEATURES
    from .verify_retrain_manifest import pe_header_type
except ImportError:
    from retrain_contract import FeatureContract, ContractError
    from retrain_cache import atomic_json, file_sha256, write_features
    from retrain_feature_builder import validate_runtime, PURE_FEATURES, SMDA_FEATURES, EMBER_FEATURES
    from verify_retrain_manifest import pe_header_type


def module_from_file(name, file):
    spec = importlib.util.spec_from_file_location(name, file)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def native_status(report):
    status = getattr(report, "status", None)
    if status not in {"ok", "timeout", "error"}:
        return "error"
    return status


def extract(sample, contract):
    validate_runtime(contract)
    pe_header_type(sample)
    project = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(project))
    featdir = project / "feature_extraction"
    # Expose only the directory; do not run the torch-importing package initializer.
    package = types.ModuleType("feature_extraction")
    package.__path__ = [str(featdir)]
    sys.modules["feature_extraction"] = package
    wanted = set(contract.document["features"])
    features = {}
    if wanted & PURE_FEATURES:
        mod = module_from_file("retrain_fast_extractor", featdir / "extract_feature.py")
        ex = mod.BinjaExtractor.__new__(mod.BinjaExtractor)
        ex.bn, ex._headless = None, True
        raw = Path(sample).read_bytes()
        # Direct audited stages, not extract_fast's exception-swallowing loop:
        # a stage that fails must fail the sample, not silently drop features.
        pe_obj = None
        try:
            import pefile
            pe_obj = pefile.PE(data=raw, fast_load=True)
            pe_obj.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
            ])
        except Exception:
            pe_obj = None
        try:
            values = {}
            for stage in (lambda: ex._extract_pe_structure_fast(raw, pe_obj),
                          lambda: ex._extract_byte_stats(raw),
                          lambda: ex._extract_strings_fast(raw),
                          lambda: ex._extract_visualization(raw),
                          lambda: ex._extract_hashes_fast(raw, pe_obj),
                          lambda: ex._extract_metadata_fast(raw)):
                values.update(stage())
        finally:
            if pe_obj is not None:
                try:
                    pe_obj.close()
                except Exception:
                    pass
        if wanted & EMBER_FEATURES:
            # The EMBER vector, computed the same way the serving engine
            # computes it: feature_extraction.unified uses the ember package
            # (or _tools/ember) when present.  Both the serving and the
            # training image ship it now, so the input is identical on both
            # sides.  If it is missing the worker refuses the sample instead
            # of silently falling back to a truncated vector: the fallback is
            # what broke the deployed Ember models in the first place.
            try:
                from ember.features import PEFeatureExtractor
            except ImportError as error:
                # The vendored copy lives next to the project root; the parent
                # normally passes it as --package-path, but the worker can also
                # find it on its own.
                vendored = Path(__file__).resolve().parents[1] / "_tools" / "ember"
                if vendored.is_dir() and str(vendored) not in sys.path:
                    sys.path.insert(0, str(vendored))
                try:
                    from ember.features import PEFeatureExtractor
                except ImportError:
                    raise ContractError("ember package is required for EMBER_FULL: " + str(error))
            values["EMBER_FULL"] = np.asarray(
                PEFeatureExtractor(feature_version=2, print_feature_warning=False)
                .feature_vector(raw), dtype=np.float32).reshape(-1)
        missing = sorted((wanted & PURE_FEATURES) - set(values))
        if missing:
            raise ContractError("pure-python extractor did not produce: " + ", ".join(missing))
        features.update({k: values[k] for k in wanted & PURE_FEATURES})
    if wanted & SMDA_FEATURES:
        cfg = contract.document["backend"]["config"]
        os.environ["CODEFENDER_SMDA_API_NAME_STYLE"] = cfg["api_name_style"]
        os.environ["CODEFENDER_SMDA_BACKEND"] = cfg["disassembler"]
        mod = module_from_file("retrain_smda_extractor", featdir / "smda_extract.py")
        ex = mod.SmdaExtractor(timeout=cfg["analysis_timeout_seconds"], backend=cfg["disassembler"])
        report = ex._analyze(str(sample))
        status = native_status(report)
        if status != "ok":
            return status, {}, "SMDA native analysis did not complete"
        values = ex.extract_de(str(sample))
        if mod.de_features_are_empty(values):
            raise ContractError("SMDA has no instructions/functions")
        if degenerate_de(values):
            raise ContractError("SMDA produced a degenerate D/E (no opcode n-grams)")
        features.update({k: values[k] for k in wanted & SMDA_FEATURES})
    contract.validate_features(features)
    if "torch" in sys.modules:
        raise ContractError("worker imported forbidden training runtime")
    return "ok", features, ""



def degenerate_de(values):
    """A D/E row without opcode n-grams carries no usable disassembly.

    The 2026-11 cache stored exactly such rows as "ok": D01 held a single
    token and D02 was all zero, so 8.5% of train, 21% of calibration and 12.5%
    of test were trained and fitted on an empty disassembly. Measured on the
    test role the two conditions coincide perfectly (5,187 rows, none with
    D01 == 0 and none with D02 all-zero while D01 > 1), so dropping them
    removes only that population.
    """
    import numpy as np
    d02 = values.get("D02")
    if d02 is not None and not bool(np.any(np.asarray(d02))):
        return True
    d01 = values.get("D01")
    if d01 is not None and int(np.count_nonzero(np.asarray(d01))) <= 1:
        return True
    return False


def apply_address_space_limit():
    """Bound this worker's address space, so one sample cannot eat the host.

    The native disassembler allocates several GB on some samples.  With a dozen
    workers that exhausts a shared machine; with a per-worker limit the worst
    case is a MemoryError that fails that one sample and is recorded as such.
    The limit is applied by the worker itself, which keeps the parent
    thread-safe (no preexec_fn).
    """
    raw = (os.environ.get("CODEFENDER_WORKER_RLIMIT_MB") or "").strip()
    if not raw:
        return
    try:
        limit = int(raw) * 1024 * 1024
    except ValueError:
        return
    if limit <= 0:
        return
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        ceiling = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        resource.setrlimit(resource.RLIMIT_AS, (ceiling, hard))
    except Exception:
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sample", "contract", "output", "response"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    apply_address_space_limit()
    contract = FeatureContract(json.loads(args.contract.read_text(encoding="utf-8")))
    sha = file_sha256(args.sample)
    try:
        status, arrays, error = extract(args.sample, contract)
        if status == "ok":
            if file_sha256(args.sample) != sha:
                raise ContractError("snapshot changed in worker")
            identity = dict(schema="retrain-worker-cache-v1", content_sha256=sha,
                            feature_fingerprint=contract.feature_fingerprint, analysis_status="ok")
            write_features(args.output, arrays, identity, contract)
    except Exception as exc:
        status, error = "error", "%s: %s" % (type(exc).__name__, exc)
    atomic_json(args.response, dict(status=status, error=error, content_sha256=sha,
                                  feature_fingerprint=contract.feature_fingerprint))
    return 0 if status == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
