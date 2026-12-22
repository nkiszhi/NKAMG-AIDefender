"""Create a private search CA and an admin-only bootstrap security configuration."""
import json
from pathlib import Path
import subprocess

import bcrypt
from initialize import ROOT, credentials

IMAGE = "public.ecr.aws/opensearchproject/opensearch@sha256:69588c664014fa3d3260ed5dd337f8538fec94790dad00bfbe92301eaaaac240"


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def prepare():
    values = credentials()
    certs = ROOT / "certs"
    security = ROOT / "security"
    certs.mkdir(mode=0o700, exist_ok=True)
    security.mkdir(mode=0o700, exist_ok=True)
    if not (certs / "root-ca.pem").exists():
        run("openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "3650",
            "-subj", "/CN=AIDefender Private Search CA", "-keyout", str(certs / "root-ca.key"), "-out", str(certs / "root-ca.pem"))
    for name, common_name in [("node", "AIDefenderSearch"), ("admin", "AIDefenderAdmin")]:
        if (certs / f"{name}.pem").exists():
            continue
        run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={common_name}",
            "-keyout", str(certs / f"{name}-key.pem"), "-out", str(certs / f"{name}.csr"))
        extension = certs / f"{name}.ext"
        extension.write_text("subjectAltName=DNS:localhost,DNS:aidefender-trace-search,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n")
        run("openssl", "x509", "-req", "-in", str(certs / f"{name}.csr"), "-CA", str(certs / "root-ca.pem"),
            "-CAkey", str(certs / "root-ca.key"), "-CAcreateserial", "-days", "825", "-extfile", str(extension), "-out", str(certs / f"{name}.pem"))
    for name in ["action_groups", "allowlist", "audit", "config", "nodes_dn", "roles", "tenants", "whitelist"]:
        path = security / (name + ".yml")
        if not path.exists():
            content = subprocess.check_output(["docker", "run", "--rm", "--entrypoint", "cat", IMAGE,
                                               f"config/opensearch-security/{name}.yml"])
            path.write_bytes(content)
    users = {"_meta": {"type": "internalusers", "config_version": 2}, "admin": {
        "hash": bcrypt.hashpw(values["OPENSEARCH_ADMIN_PASSWORD"].encode(), bcrypt.gensalt()).decode(),
        "reserved": True, "backend_roles": ["admin"],
    }}
    (security / "internal_users.yml").write_text(json.dumps(users))
    (security / "roles_mapping.yml").write_text(json.dumps({
        "_meta": {"type": "rolesmapping", "config_version": 2},
        "all_access": {"backend_roles": ["admin"]},
        "security_rest_api_access": {"backend_roles": ["admin"]},
    }))
    config = {
        "cluster.name": "aidefender-trace", "network.host": "0.0.0.0",
        "plugins.security.ssl.transport.pemcert_filepath": "certs/node.pem",
        "plugins.security.ssl.transport.pemkey_filepath": "certs/node-key.pem",
        "plugins.security.ssl.transport.pemtrustedcas_filepath": "certs/root-ca.pem",
        "plugins.security.ssl.transport.enforce_hostname_verification": False,
        "plugins.security.ssl.http.enabled": True,
        "plugins.security.ssl.http.pemcert_filepath": "certs/node.pem",
        "plugins.security.ssl.http.pemkey_filepath": "certs/node-key.pem",
        "plugins.security.ssl.http.pemtrustedcas_filepath": "certs/root-ca.pem",
        "plugins.security.nodes_dn": ["CN=AIDefenderSearch"],
        "plugins.security.authcz.admin_dn": ["CN=AIDefenderAdmin"],
        "plugins.security.allow_default_init_securityindex": True,
        "plugins.security.restapi.roles_enabled": ["all_access", "security_rest_api_access"],
    }
    (ROOT / "opensearch.yml").write_text(json.dumps(config, indent=2))
    # Service UID 1000 can read its private key, but cannot read the CA/admin keys.
    for path in security.iterdir():
        path.chmod(0o640)
        run("sudo", "-n", "chown", "1000:1000", str(path))
    run("sudo", "-n", "chown", "1000:1000", str(security))
    security.chmod(0o750)
    certs.chmod(0o755)
    for path in certs.iterdir():
        path.chmod(0o600 if "key" in path.name or path.suffix == ".key" else 0o644)
    run("sudo", "-n", "chown", "1000:1000", str(certs / "node-key.pem"))
    print("Private CA and admin-only search bootstrap configuration prepared.")


if __name__ == "__main__":
    prepare()
