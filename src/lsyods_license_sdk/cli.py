"""Key generation command for the server-side license issuer."""

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lsyods_license_sdk.license import LicenseError, public_key_base64, public_key_id


def build_parser(
    description: str = "Generate an Ed25519 product-license signing key",
    private_key: str = "license-private.pem",
    public_key: str = "license-public.pem",
    password_env: str = "LSYODS_LICENSE_KEY_PASSWORD",
) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--private-key", default=private_key)
    parser.add_argument("--public-key", default=public_key)
    parser.add_argument("--password-env", default=password_env)
    parser.add_argument("--no-password", action="store_true")
    return parser


def _run(parser: argparse.ArgumentParser) -> int:
    try:
        args = parser.parse_args()
        private_path = Path(args.private_key).resolve()
        public_path = Path(args.public_key).resolve()
        if private_path.exists() or public_path.exists():
            raise LicenseError("Refusing to overwrite an existing signing key")
        password = None
        if not args.no_password:
            password = os.environ.get(args.password_env) if args.password_env else None
            if password is None:
                password = getpass.getpass("Signing private key password: ")
                if password != getpass.getpass("Confirm password: "):
                    raise LicenseError("Passwords do not match")
            if not password:
                raise LicenseError("Signing private key password must not be empty")
        private_key = Ed25519PrivateKey.generate()
        encryption = serialization.NoEncryption() if password is None else serialization.BestAvailableEncryption(password.encode("utf-8"))
        private_path.parent.mkdir(parents=True, exist_ok=True)
        public_path.parent.mkdir(parents=True, exist_ok=True)
        private_path.write_bytes(private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption))
        public_path.write_bytes(private_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        print(
            json.dumps(
                {
                    "private_key": str(private_path),
                    "public_key": str(public_path),
                    "key_id": public_key_id(private_key.public_key()),
                    "public_key_base64": public_key_base64(private_key.public_key()),
                },
                indent=2,
            )
        )
        return 0
    except LicenseError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


def main() -> int:
    return _run(build_parser())


def artifact_main() -> int:
    return _run(
        build_parser(
            description="Generate an Ed25519 deployment-artifact signing key",
            private_key="artifact-private.pem",
            public_key="artifact-public.pem",
            password_env="LSYODS_ARTIFACT_KEY_PASSWORD",
        )
    )
