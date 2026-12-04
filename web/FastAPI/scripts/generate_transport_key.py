#!/usr/bin/env python3
"""Provision a TXY-only RSA key for application-layer transport encryption.

Run on TXY. The private key stays in FastAPI/data (gitignored, mode 0600).
Only the public PEM printed to stdout may be copied to supported clients.
"""

import argparse
import os
from pathlib import Path
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--private-key",
        default=str(Path(__file__).resolve().parents[1] / "data" / "transport_private.pem"),
        help="TXY-only private key destination; existing files are never overwritten",
    )
    args = parser.parse_args()
    destination = Path(args.private_key).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        parser.error("refusing to overwrite existing private key")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(private_pem)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        destination.unlink(missing_ok=True)
        raise

    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    print(public_pem.decode("ascii"), end="")
    print("# Private key saved on TXY only; distribute only the public PEM.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
