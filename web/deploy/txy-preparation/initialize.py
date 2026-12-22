"""Initialize only the dedicated report infrastructure. Run on TXY after compose up."""
import base64
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import urllib.request

ROOT = Path(__file__).resolve().parent
CONFIG = ROOT / ".env"


def credentials(create=False):
    if not CONFIG.exists():
        if not create:
            raise FileNotFoundError("Missing .env. Provision credentials explicitly before starting services.")
        values = {
            name: secrets.token_hex(24) + "Aa9!"
            for name in (
                "OPENSEARCH_ADMIN_PASSWORD",
                "SEARCH_READER_PASSWORD", "SEARCH_IMPORT_PASSWORD",
            )
        }
        descriptor = os.open(CONFIG, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as output:
            output.write("".join(f"{key}={value}\n" for key, value in values.items()))
    return dict(line.split("=", 1) for line in CONFIG.read_text().splitlines() if line)


def search_request(values, method, path, body=None):
    authorization = base64.b64encode(
        ("admin:" + values["OPENSEARCH_ADMIN_PASSWORD"]).encode()
    ).decode()
    request = urllib.request.Request(
        "https://127.0.0.1:19220" + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={"Authorization": "Basic " + authorization, "Content-Type": "application/json"},
    )
    context = ssl.create_default_context(cafile=str(ROOT / "certs/root-ca.pem"))
    with urllib.request.urlopen(request, context=context, timeout=60) as response:
        return json.load(response)


def initialize(values):
    existing = search_request(values, "GET", "/_cat/indices?format=json")
    if not any(row["index"] == "trace-samples-v1" for row in existing):
        mapping = json.loads((ROOT / "trace_index_mapping.json").read_text())
        search_request(values, "PUT", "/trace-samples-v1", mapping)
    search_request(values, "POST", "/_aliases", {"actions": [{"add": {"index": "trace-samples-v1", "alias": "trace-samples"}}]})
    for name, actions, password in [
        ("trace_reader", ["read"], values["SEARCH_READER_PASSWORD"]),
        ("trace_import", ["read", "write", "create_index"], values["SEARCH_IMPORT_PASSWORD"]),
    ]:
        search_request(values, "PUT", "/_plugins/_security/api/roles/" + name, {
            "cluster_permissions": ["cluster_composite_ops_ro", "cluster_monitor"],
            "index_permissions": [{"index_patterns": ["trace-samples*"], "allowed_actions": actions}],
        })
        search_request(values, "PUT", "/_plugins/_security/api/internalusers/" + name, {"password": password, "backend_roles": []})
        search_request(values, "PUT", "/_plugins/_security/api/rolesmapping/" + name, {"users": [name], "backend_roles": [], "hosts": []})
    print("Initialized search alias and restricted service identities.")


def configure_search_roles(values):
    """Apply narrow service actions after confirming them with the live plugin."""
    role_actions = {
        "trace_reader": ["indices:data/read/*"],
        "trace_import": ["crud", "indices:admin/refresh"],
    }
    for name, actions in role_actions.items():
        search_request(values, "PUT", "/_plugins/_security/api/roles/" + name, {
            "cluster_permissions": ["cluster_composite_ops_ro", "cluster_monitor"],
            "index_permissions": [{"index_patterns": ["trace-samples*"], "allowed_actions": actions}],
        })
    print("Applied restricted report search roles.")


if __name__ == "__main__":
    import sys
    settings = credentials(create="--credentials-only" in sys.argv)
    if "--roles-only" in sys.argv:
        configure_search_roles(settings)
    elif "--credentials-only" not in sys.argv:
        initialize(settings)
