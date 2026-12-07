"""Frozen generic-model input/constructor/serialization contract.

Trusted local artifacts only: pickle is not a safe format for untrusted input.
No graph/external pipelines, extraction fallback, registry defaults or deployment.
"""
from __future__ import annotations
from dataclasses import dataclass
import ast
import hashlib
import importlib
import importlib.metadata
import inspect
from pathlib import Path
import platform
import re
import numpy as np
from engine.feature_contract import FeatureContract, ContractError, canonical, digest, NAME_RE, SHA_RE

SCHEMA = "model-input-contract-v1"
ARTIFACT_SCHEMA = "ensemble-input-contract-v1"
MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
PROJECT = Path(__file__).resolve().parents[1]


def file_hash(path):
    h=hashlib.sha256()
    try:
        with open(path,"rb") as stream:
            for chunk in iter(lambda:stream.read(1 << 20),b""): h.update(chunk)
    except OSError as error:
        raise ContractError("pinned source unreadable") from error
    return h.hexdigest()


# HTTP-layer decorators on the FastAPI entry module. Functions carrying these
# are route/lifecycle plumbing, not feature preparation or model scoring, so
# editing them must not invalidate a trained bundle. Everything else in
# engine/app.py (feature extraction, per-model scoring, ensemble loading,
# MalGraph helpers, fusion input shaping) stays pinned.
_HTTP_DECORATORS = frozenset({
    "get", "post", "put", "delete", "patch", "head", "options", "api_route",
    "websocket", "on_event", "middleware", "exception_handler",
})
_HTTP_APP_NAMES = frozenset({"app", "web_app"})


def _is_http_layer(node):
    for decorator in getattr(node, "decorator_list", ()):
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if not isinstance(target, ast.Attribute) or target.attr not in _HTTP_DECORATORS:
            continue
        owner = target.value
        if isinstance(owner, ast.Name) and owner.id in _HTTP_APP_NAMES:
            return True
    return False


def app_source_hash():
    """Hash engine/app.py with route/lifecycle functions removed.

    Line-based removal keeps the digest stable across Python versions (no
    ast.dump dependence). Only module-level functions decorated as HTTP routes,
    middleware, exception handlers or lifecycle hooks are excluded; nested
    helpers inside them are removed together with the enclosing function.
    """
    path = PROJECT / "engine/app.py"
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    drop = set()
    for node in ast.parse(text).body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not _is_http_layer(node):
            continue
        start = min([decorator.lineno for decorator in node.decorator_list] + [node.lineno])
        end = getattr(node, "end_lineno", None) or node.lineno
        drop.update(range(start, end + 1))
        # Separator blank lines belong to the removed block: adding a new route
        # must not shift the digest merely by inserting a blank line before it.
        cursor = start - 1
        while cursor > 0 and not lines[cursor - 1].strip():
            drop.add(cursor)
            cursor -= 1
    kept = "".join(line for number, line in enumerate(lines, 1) if number not in drop)
    return hashlib.sha256(kept.encode("utf-8")).hexdigest()


def implementation_revision():
    return digest({name: (app_source_hash() if name == "engine/app.py" else file_hash(PROJECT / name))
                   for name in ("models/input_contract.py", "models/contract_serialization.py",
                                "models/ensemble.py", "engine/prediction_policy.py", "engine/feature_contract.py",
                                "engine/app.py", "engine/contract_pipeline.py", "engine/staged_scan.py")})


def freeze_constructor(cls, kwargs):
    if not inspect.isclass(cls) or not isinstance(kwargs,dict): raise ContractError("explicit class and constructor dictionary required")
    try:
        signature=inspect.signature(cls.__init__)
        bound=signature.bind(None,**kwargs)
        bound.apply_defaults()
        result={}
        for key,param in signature.parameters.items():
            if key=="self": continue
            value=bound.arguments[key]
            if param.kind==inspect.Parameter.VAR_POSITIONAL:
                if value: raise ContractError("positional constructor arguments unsupported")
            elif param.kind==inspect.Parameter.VAR_KEYWORD: result.update(value)
            elif param.kind==inspect.Parameter.POSITIONAL_ONLY:
                raise ContractError("positional-only constructor unsupported")
            else: result[key]=value
        if result.get("pretrained") is not None and result.get("pretrained") is not False:
            raise ContractError("pretrained downloads are not a frozen constructor")
        # No defaults may be supplied later by registry or an environment.
        import json
        return json.loads(canonical(result))
    except (TypeError,ValueError,KeyError) as error:
        raise ContractError("constructor is not completely explicit finite JSON") from error


def class_identity(cls):
    if not inspect.isclass(cls): raise ContractError("model class required")
    try:
        source=Path(inspect.getfile(cls)).resolve()
    except (TypeError, OSError) as error:
        raise ContractError("model has no pinnable source file") from error
    if not source.is_relative_to(PROJECT):
        raise ContractError("model implementation must be a pinned project source")
    if not MODULE_RE.fullmatch(cls.__module__) or not NAME_RE.fullmatch(cls.__qualname__):
        raise ContractError("top-level importable model class required")
    return dict(module=cls.__module__,class_name=cls.__qualname__,
                source=source.relative_to(PROJECT).as_posix(),source_sha256=file_hash(source))


@dataclass(frozen=True,init=False)
class ModelInputContract:
    _raw: bytes
    fingerprint: str
    _normalizers: dict

    def __init__(self,document):
        import json
        try: doc=json.loads(canonical(document))
        except (TypeError,ValueError) as error: raise ContractError("finite input-contract JSON required") from error
        required_keys={"schema_version","feature_contract","model_names","models","packages","implementation_revision"}
        if (not isinstance(doc,dict) or not required_keys.issubset(doc)
                or set(doc)-required_keys-{"normalization"} or doc["schema_version"]!=SCHEMA):
            raise ContractError("explicit model-input-contract-v1 required")
        feature=FeatureContract(doc["feature_contract"])
        doc["feature_contract"]=feature.document
        names=doc["model_names"]
        if (not isinstance(names,list) or not names or any(not isinstance(n,str) or not NAME_RE.fullmatch(n) for n in names)
                or len(names)!=len(set(names)) or not isinstance(doc["models"],dict) or set(doc["models"])!=set(names)):
            raise ContractError("unique explicit model allowlist/specs required")
        packages=doc["packages"]
        if (not isinstance(packages,dict) or not {"python","numpy"}.issubset(packages)
                or any(not isinstance(k,str) or not k or not isinstance(v,str) or not v for k,v in packages.items())
                or not isinstance(doc["implementation_revision"],str) or not SHA_RE.fullmatch(doc["implementation_revision"])):
            raise ContractError("exact package versions and implementation revision required")
        required={"view","engine","constructor","class_identity","tensor_dtype","output","output_container"}
        special_required={"engine","pipeline","output","output_container"}
        for name,spec in doc["models"].items():
            if not isinstance(spec,dict):
                raise ContractError("complete model input/constructor/output spec required: "+name)
            if spec.get("engine")=="special":
                # A special model owns its own pipeline (MalGraph reads the
                # CFG/FCG graph, not a feature view), so it has no view and no
                # constructor.  The serving path fills its score column from
                # that pipeline; the contract only pins the pipeline name.
                if (set(spec)!=special_required or not isinstance(spec["pipeline"],str)
                        or not spec["pipeline"] or spec["output"]!="probability_1"
                        or spec["output_container"]!="first_if_tuple"):
                    raise ContractError("complete special model spec required: "+name)
                continue
            if set(spec)!=required:
                raise ContractError("complete model input/constructor/output spec required: "+name)
            if (not isinstance(spec["view"],str) or spec["view"] not in feature.view_names or spec["engine"] not in ("numpy","pytorch")
                    or not isinstance(spec["constructor"],dict) or spec["output_container"]!="first_if_tuple"):
                raise ContractError("unsupported generic model spec")
            identity=spec["class_identity"]
            if (not isinstance(identity,dict) or set(identity)!={"module","class_name","source","source_sha256"}
                    or not isinstance(identity["module"],str) or not MODULE_RE.fullmatch(identity["module"])
                    or not isinstance(identity["class_name"],str) or not NAME_RE.fullmatch(identity["class_name"])
                    or not isinstance(identity["source_sha256"],str) or not SHA_RE.fullmatch(identity["source_sha256"])):
                raise ContractError("pinned importable class identity required")
            source=identity["source"]
            if (not isinstance(source,str) or not source or "\\" in source
                    or source.startswith("/") or any(c in {".","..",""} for c in source.split("/"))
                    or ":" in source or not source.endswith(".py")):
                raise ContractError("project-relative source path required")
            dtype=np.dtype(feature.view_spec(spec["view"])["dtype"])
            if spec["engine"]=="numpy":
                if spec["tensor_dtype"]!="float32" or dtype!=np.dtype("float32") or spec["output"]!="binary_proba":
                    raise ContractError("numpy generic model requires exact float32/probability columns")
            else:
                if "torch" not in packages or spec["output"] not in ("probability_1","logits_2"):
                    raise ContractError("torch version and explicit binary output required")
                if spec["tensor_dtype"]=="int64":
                    if dtype.kind not in "iu" or not np.can_cast(dtype,np.int64,casting="safe"):
                        raise ContractError("explicit safe integer token conversion required")
                elif spec["tensor_dtype"]!="float32" or dtype!=np.dtype("float32"):
                    raise ContractError("explicit exact float32 tensor input required")
            if spec["constructor"].get("pretrained") is not None and spec["constructor"].get("pretrained") is not False:
                raise ContractError("pretrained constructor forbidden")
            if "input_dim" in spec["constructor"] and (type(spec["constructor"]["input_dim"]) is not int
                    or spec["constructor"]["input_dim"]!=feature.view_dimension(spec["view"])):
                raise ContractError("constructor input_dim differs from frozen view")
        normalizers={}
        normalization=doc.get("normalization")
        if normalization is not None:
            if not isinstance(normalization,dict) or not normalization:
                raise ContractError("view normalisation section required")
            import base64
            for view,entry in normalization.items():
                if (not isinstance(view,str) or view not in feature.view_names
                        or not isinstance(entry,dict) or set(entry)!={"count","mean","scale","clip"}):
                    raise ContractError("complete per-view normalisation required: "+str(view))
                if (isinstance(entry["clip"], bool) or not isinstance(entry["clip"], (int, float))
                        or not np.isfinite(entry["clip"]) or entry["clip"] <= 0):
                    raise ContractError("normalisation clip must be a positive finite number: "+view)
                if type(entry["count"]) is not int or entry["count"]<=0:
                    raise ContractError("normalisation row count required: "+view)
                try:
                    mean=np.frombuffer(base64.b64decode(entry["mean"],validate=True),dtype=np.float32)
                    scale=np.frombuffer(base64.b64decode(entry["scale"],validate=True),dtype=np.float32)
                except Exception as error:
                    raise ContractError("normalisation payload is not valid float32 base64: "+view) from error
                dimension=feature.view_dimension(view)
                if mean.shape!=(dimension,) or scale.shape!=(dimension,):
                    raise ContractError("normalisation length differs from the frozen view: "+view)
                if not np.isfinite(mean).all() or not np.isfinite(scale).all() or (scale<=0).any():
                    raise ContractError("normalisation statistics must be finite with a positive scale: "+view)
                normalizers[view]=(mean,scale,float(entry["clip"]))
        raw=canonical(doc)
        object.__setattr__(self,"_raw",raw)
        object.__setattr__(self,"fingerprint",hashlib.sha256(raw).hexdigest())
        object.__setattr__(self,"_normalizers",normalizers)

    def with_normalization(self,normalization):
        """A copy of this contract with per-view standardisation attached.

        The scaler is part of the contract, so the training side and the
        serving side apply exactly the same transform: the statistics travel
        with the artefact instead of being recomputed anywhere.
        """
        document=self.document
        document["normalization"]=normalization
        return ModelInputContract(document)

    def normalizer(self,view):
        """The (mean, scale, clip) triple of a view, or None when it is not standardised."""
        return self._normalizers.get(view)

    @property
    def document(self):
        import json
        return json.loads(self._raw)

    @property
    def model_names(self): return tuple(self.document["model_names"])

    @property
    def feature_contract(self): return FeatureContract(self.document["feature_contract"])

    def spec(self,name):
        if name not in self.model_names: raise ContractError("model outside input allowlist")
        return self.document["models"][name]

    def validate_runtime(self, *, allow_package_mismatch=None):
        """Check the frozen runtime.

        ``allow_package_mismatch`` is an explicit operator waiver for serving a
        certified feature pipeline on a different interpreter/package build
        (e.g. a GPU-trained bundle on the CPU image).  It only relaxes the
        package-version loop; the implementation revision, model sources and
        feature contract are still enforced.
        """
        if allow_package_mismatch is None:
            allow_package_mismatch = bool(getattr(self, "_allow_package_mismatch", False))
        doc=self.document
        if doc["implementation_revision"]!=implementation_revision():
            raise ContractError("model-input implementation revision mismatch")
        for name,wanted in doc["packages"].items():
            try: actual=platform.python_version() if name=="python" else importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError as error: raise ContractError("required model package unavailable: "+name) from error
            if actual!=wanted:
                if allow_package_mismatch:
                    continue
                raise ContractError("model package version mismatch: "+name)
        for spec in doc["models"].values():
            if spec.get("engine")=="special":
                # A special pipeline model has no imported class and no
                # source file of its own; its runtime and weights are pinned
                # by the pipeline descriptor instead.
                continue
            identity=spec["class_identity"]; file=PROJECT/identity["source"]
            if file.resolve()!=file or not file.resolve().is_relative_to(PROJECT) or not file.is_file() or file_hash(file)!=identity["source_sha256"]:
                raise ContractError("model source identity mismatch")
        return self

    def verify_class(self,name,cls):
        spec=self.spec(name)
        if class_identity(cls)!=spec["class_identity"] or freeze_constructor(cls,spec["constructor"])!=spec["constructor"]:
            raise ContractError("class/constructor differs from frozen model spec: "+name)

    def load_class(self,name):
        self.validate_runtime()
        identity=self.spec(name)["class_identity"]
        try:
            cls=getattr(importlib.import_module(identity["module"]),identity["class_name"])
        except (ImportError, AttributeError) as error:
            raise ContractError("frozen class unavailable: "+name) from error
        self.verify_class(name,cls)
        return cls

    def validate_model(self,name,model,actual_kwargs):
        spec=self.spec(name)
        if spec.get("engine")=="special":
            # The pipeline model is scored by its own runtime; the contract
            # pins the pipeline and nothing else about its constructor.
            if canonical(actual_kwargs)!=canonical({}):
                raise ContractError("special model constructor must be empty: "+name)
            return None
        if model is None or canonical(actual_kwargs)!=canonical(spec["constructor"]):
            raise ContractError("missing model or actual constructor mismatch: "+name)
        self.verify_class(name,type(model))
        if spec["engine"]=="numpy":
            n_features=getattr(model,"n_features_in_",None)
            if n_features is not None and (isinstance(n_features, (bool,np.bool_))
                    or not isinstance(n_features, (int,np.integer))
                    or n_features!=self.feature_contract.view_dimension(spec["view"])):
                raise ContractError("fitted model input dimension mismatch")
        return model

    def prepare(self,name,value,*,batch):
        spec=self.spec(name)
        view=spec["view"]
        value=self.feature_contract.validate_view(view,value,batch=batch)
        scaler=self._normalizers.get(view)
        if scaler is not None:
            mean,scale,clip=scaler
            value=np.clip((value-mean)/scale,-clip,clip)
            if not np.isfinite(value).all():
                raise ContractError("standardised view is not finite: "+view)
        return value

    def transform_features(self,bundle,views=None):
        feature=self.feature_contract
        if (not isinstance(bundle,dict) or set(bundle)!={"features","feature_fingerprint"}
                or bundle["feature_fingerprint"]!=feature.feature_fingerprint):
            raise ContractError("contract-bound extraction bundle required (no legacy fallback)")
        return feature.transform(bundle["features"],views)

    @classmethod
    def build(cls,feature,names,declarations,*,packages=None):
        feature=feature if isinstance(feature,FeatureContract) else FeatureContract(feature)
        if (not isinstance(names,(list,tuple)) or not names
                or any(not isinstance(n,str) or not NAME_RE.fullmatch(n) for n in names)
                or len(names)!=len(set(names)) or not isinstance(declarations,dict) or set(declarations)!=set(names)):
            raise ContractError("explicit unique model declarations required")
        for declaration in declarations.values():
            if not isinstance(declaration,dict) or set(declaration)!={"class","view","engine","kwargs","tensor_dtype","output"}:
                raise ContractError("complete model declaration required")
        if packages is None:
            packages={"python":platform.python_version(),"numpy":np.__version__}
            if any(declarations[n]["engine"]=="pytorch" for n in names):
                try: packages["torch"]=importlib.metadata.version("torch")
                except importlib.metadata.PackageNotFoundError as error:
                    raise ContractError("required torch package unavailable") from error
        models={}
        for name in names:
            d=declarations[name]
            models[name]=dict(view=d["view"],engine=d["engine"],constructor=freeze_constructor(d["class"],d["kwargs"]),
                class_identity=class_identity(d["class"]),tensor_dtype=d["tensor_dtype"],output=d["output"],output_container="first_if_tuple")
        return cls(dict(schema_version=SCHEMA,feature_contract=feature.document,model_names=list(names),models=models,
                        packages=packages,implementation_revision=implementation_revision()))
