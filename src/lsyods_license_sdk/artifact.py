"""Ed25519 signing protocol for LSY ODS deployment and build artifacts."""

import base64
import hashlib
import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
ARTIFACT_SIGNATURE_SCHEMA_VERSION = 1
ARTIFACT_SIGNATURE_ALGORITHM = "ed25519"
ARTIFACT_SIGNATURE_DOMAIN = b"LSYODS-ARTIFACT-SIGNATURE-V1\n"
ARTIFACT_SIGNATURE_FIELDS = {
    "schema_version",
    "algorithm",
    "key_id",
    "sha256",
    "size_bytes",
    "deploy_method",
    "created_at",
    "signature",
}
MAX_SIGNATURE_BYTES = 64 * 1024
METHOD_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,127}$")


class ArtifactSignatureError(ValueError):
    """The artifact or signature does not satisfy the signing protocol."""


def calculate_artifact_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_artifact(path: Path, deploy_method: str) -> Path:
    path = Path(path).resolve()
    if not path.is_file():
        raise ArtifactSignatureError(f"Artifact file does not exist: {path}")
    if deploy_method == "python_exe_build":
        if path.suffix.lower() == ".exe":
            return path
        if path.suffix.lower() != ".zip":
            raise ArtifactSignatureError(f"Python EXE build artifact must use the .exe or .zip extension: {path}")
    if not zipfile.is_zipfile(path):
        raise ArtifactSignatureError(f"Package is not a valid ZIP file: {path}")
    return path


def _validate_deploy_method(deploy_method: str) -> str:
    if not isinstance(deploy_method, str):
        raise ArtifactSignatureError("deploy_method must be a string")
    if not METHOD_PATTERN.fullmatch(deploy_method):
        raise ArtifactSignatureError(f"Invalid deploy_method: {deploy_method!r}")
    return deploy_method


def artifact_public_key_id(public_key: Ed25519PublicKey) -> str:
    raw_key = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw_key).hexdigest()[:16]


def canonical_artifact_payload(payload: Mapping[str, Any]) -> bytes:
    return ARTIFACT_SIGNATURE_DOMAIN + json.dumps(dict(payload), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def create_artifact_signature(
    zip_path: Path,
    private_key: Ed25519PrivateKey,
    deploy_method: str,
    created_at: Optional[str] = None,
) -> Dict[str, Any]:
    deploy_method = _validate_deploy_method(deploy_method)
    zip_path = _validate_artifact(zip_path, deploy_method)
    payload = {
        "schema_version": ARTIFACT_SIGNATURE_SCHEMA_VERSION,
        "algorithm": ARTIFACT_SIGNATURE_ALGORITHM,
        "key_id": artifact_public_key_id(private_key.public_key()),
        "sha256": calculate_artifact_sha256(zip_path),
        "size_bytes": zip_path.stat().st_size,
        "deploy_method": deploy_method,
        "created_at": created_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    signature = private_key.sign(canonical_artifact_payload(payload))
    return {**payload, "signature": base64.b64encode(signature).decode("ascii")}


def load_artifact_signature(path: Path) -> Dict[str, Any]:
    path = Path(path)
    if not path.is_file():
        raise ArtifactSignatureError(f"Signature file does not exist: {path}")
    if path.stat().st_size > MAX_SIGNATURE_BYTES:
        raise ArtifactSignatureError(f"Signature file exceeds {MAX_SIGNATURE_BYTES} bytes")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArtifactSignatureError(f"Invalid signature JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ArtifactSignatureError("Signature JSON must contain an object")
    return document


def verify_artifact_signature(
    zip_path: Path,
    document: Mapping[str, Any],
    expected_method: str,
    trusted_keys: Mapping[str, str],
    expected_sha256: str = "",
) -> Dict[str, Any]:
    expected_method = _validate_deploy_method(expected_method)
    zip_path = _validate_artifact(zip_path, expected_method)
    document = dict(document)
    missing = sorted(ARTIFACT_SIGNATURE_FIELDS - document.keys())
    unexpected = sorted(document.keys() - ARTIFACT_SIGNATURE_FIELDS)
    if missing:
        raise ArtifactSignatureError(f"Signature is missing fields: {', '.join(missing)}")
    if unexpected:
        raise ArtifactSignatureError(f"Signature contains unsupported fields: {', '.join(unexpected)}")
    if document["schema_version"] != ARTIFACT_SIGNATURE_SCHEMA_VERSION or document["algorithm"] != ARTIFACT_SIGNATURE_ALGORITHM:
        raise ArtifactSignatureError("Unsupported artifact signature protocol")
    key_id = str(document["key_id"])
    encoded_key = trusted_keys.get(key_id)
    if not encoded_key:
        raise ArtifactSignatureError(f"Artifact signature key is not trusted: {key_id}")
    try:
        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(encoded_key, validate=True))
        signature = base64.b64decode(str(document["signature"]), validate=True)
    except (ValueError, TypeError) as exc:
        raise ArtifactSignatureError("Artifact public key or signature encoding is invalid") from exc
    if artifact_public_key_id(public_key) != key_id:
        raise ArtifactSignatureError("Artifact signature key_id does not match the trusted public key")
    actual_sha256 = calculate_artifact_sha256(zip_path)
    if expected_sha256 and actual_sha256 != expected_sha256.lower():
        raise ArtifactSignatureError("Artifact SHA-256 does not match the expected checksum")
    if document["sha256"] != actual_sha256 or int(document["size_bytes"]) != zip_path.stat().st_size:
        raise ArtifactSignatureError("Artifact size_bytes or sha256 does not match the signed digest")
    signed_method = _validate_deploy_method(document["deploy_method"])
    if signed_method != expected_method:
        raise ArtifactSignatureError("Signed and expected deploy methods must match")
    payload = {key: document[key] for key in ARTIFACT_SIGNATURE_FIELDS if key != "signature"}
    try:
        public_key.verify(signature, canonical_artifact_payload(payload))
    except InvalidSignature as exc:
        raise ArtifactSignatureError("Ed25519 artifact signature verification failed") from exc
    return payload


def verify_artifact_signature_with_key(
    zip_path: Path,
    document: Mapping[str, Any],
    expected_method: str,
    public_key: Ed25519PublicKey,
) -> Dict[str, Any]:
    key_id = artifact_public_key_id(public_key)
    raw_key = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return verify_artifact_signature(
        Path(zip_path),
        document,
        expected_method,
        {key_id: base64.b64encode(raw_key).decode("ascii")},
    )


def load_artifact_private_key(path: Path, password: Optional[str] = None) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=password.encode("utf-8") if password else None)
    except (OSError, ValueError, TypeError) as exc:
        raise ArtifactSignatureError(f"Unable to load artifact private key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ArtifactSignatureError("Artifact private key must be an Ed25519 key")
    return key


def load_artifact_public_key(path: Path) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError, TypeError) as exc:
        raise ArtifactSignatureError(f"Unable to load artifact public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ArtifactSignatureError("Artifact public key must be an Ed25519 key")
    return key
