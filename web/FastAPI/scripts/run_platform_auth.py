"""Start the isolated local registration API with explicit private configuration."""

import argparse
import json
import os
from pathlib import Path
import secrets
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.platform_mail import default_mail_config_path
from app.platform_registration import load_registration_secrets


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--database-config", type=Path, required=True)
    args = parser.parse_args()
    config = json.loads(args.database_config.read_text(encoding="utf-8"))
    for name in ("host", "port", "user", "password", "database"):
        suffix = "NAME" if name == "database" else name.upper()
        os.environ["AIDEFENDER_PLATFORM_DB_" + suffix] = str(config[name])
    # Existing SMTP setup owns the restricted private directory.
    private_directory = default_mail_config_path().parent
    if not default_mail_config_path().is_file():
        raise RuntimeError("Configure local SMTP before starting registration")
    secret_path = Path(os.environ.get("AIDEFENDER_AUTH_SECRETS", private_directory / "registration-secrets.json"))
    if not secret_path.exists():
        with secret_path.open("x", encoding="utf-8") as stream:
            json.dump({"code_hmac": secrets.token_hex(32), "key_encryption": secrets.token_hex(32)}, stream)
    load_registration_secrets()
    # This launcher binds only loopback HTTP. HTTPS deployments use Secure cookies.
    os.environ.setdefault("AIDEFENDER_COOKIE_SECURE", "false")
    import uvicorn
    uvicorn.run("app.platform_auth:app", host="127.0.0.1", port=5007, proxy_headers=False)


if __name__ == "__main__":
    main()
