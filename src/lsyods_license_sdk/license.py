"""Ed25519 issue and verification protocol for offline product licenses."""

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

LICENSE_SCHEMA_VERSION = 1
LICENSE_ALGORITHM = "ed25519"
LICENSE_DOMAIN = b"LSYODS-PRODUCT-LICENSE-V1\n"
LICENSE_FIELDS = {"schema_version", "algorithm", "key_id", "claims", "signature"}
LICENSE_TYPES = {"subscription", "perpetual"}


class LicenseError(ValueError):
    """The license document or signing key is invalid."""


def canonical_license_payload(payload: Dict[str, Any]) -> bytes:
    return LICENSE_DOMAIN + json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def public_key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def public_key_base64(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def load_private_key(path: Path, password: Optional[str] = None) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=password.encode("utf-8") if password else None)
    except (OSError, TypeError, ValueError) as exc:
        raise LicenseError(f"Unable to load license private key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise LicenseError("License private key must be an Ed25519 key")
    return key


def _parse_utc(value: str, field_name: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise LicenseError(f"{field_name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise LicenseError(f"{field_name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _validate_claims(claims: Mapping[str, Any]) -> Dict[str, Any]:
    required = {"license_id", "customer", "product", "installation", "license_type", "issued_at", "not_before", "expires_at"}
    missing = sorted(required - claims.keys())
    if missing:
        raise LicenseError(f"License claims are missing fields: {', '.join(missing)}")
    product = claims.get("product")
    installation = claims.get("installation")
    if not isinstance(product, dict) or not all(product.get(key) for key in ("code", "version", "edition")):
        raise LicenseError("License product must contain code, version, and edition")
    if not isinstance(installation, dict) or not all(installation.get(key) for key in ("installation_id", "machine_fingerprint")):
        raise LicenseError("License installation must contain installation_id and machine_fingerprint")
    license_type = claims.get("license_type")
    if license_type not in LICENSE_TYPES:
        raise LicenseError("license_type must be subscription or perpetual")
    issued_at = _parse_utc(str(claims.get("issued_at")), "issued_at")
    not_before = _parse_utc(str(claims.get("not_before")), "not_before")
    expires_at = claims.get("expires_at")
    if license_type == "subscription":
        if not expires_at:
            raise LicenseError("expires_at is required for subscription licenses")
        if _parse_utc(str(expires_at), "expires_at") <= not_before:
            raise LicenseError("expires_at must be later than not_before")
    elif expires_at is not None:
        raise LicenseError("expires_at must be null for perpetual licenses")
    if issued_at > not_before:
        raise LicenseError("issued_at must not be later than not_before")
    return dict(claims)


def issue_license(claims: Mapping[str, Any], private_key: Ed25519PrivateKey) -> Dict[str, Any]:
    validated_claims = _validate_claims(claims)
    payload = {
        "schema_version": LICENSE_SCHEMA_VERSION,
        "algorithm": LICENSE_ALGORITHM,
        "key_id": public_key_id(private_key.public_key()),
        "claims": validated_claims,
    }
    signature = private_key.sign(canonical_license_payload(payload))
    return {**payload, "signature": base64.b64encode(signature).decode("ascii")}


def evaluate_license_status(claims: Mapping[str, Any], now: Optional[datetime] = None) -> str:
    validated = _validate_claims(claims)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    current = current.astimezone(timezone.utc)
    if current < _parse_utc(validated["not_before"], "not_before"):
        return "not_yet_valid"
    if validated["license_type"] == "perpetual":
        return "perpetual"
    if current >= _parse_utc(validated["expires_at"], "expires_at"):
        return "expired"
    return "valid"


def verify_license(
    document: Mapping[str, Any],
    trusted_keys: Mapping[str, str],
    expected_product: str = "",
    expected_installation_id: str = "",
    expected_machine_fingerprint: str = "",
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    missing = sorted(LICENSE_FIELDS - document.keys())
    unexpected = sorted(document.keys() - LICENSE_FIELDS)
    if missing:
        raise LicenseError(f"License document is missing fields: {', '.join(missing)}")
    if unexpected:
        raise LicenseError(f"License document contains unsupported fields: {', '.join(unexpected)}")
    if document.get("schema_version") != LICENSE_SCHEMA_VERSION or document.get("algorithm") != LICENSE_ALGORITHM:
        raise LicenseError("Unsupported license protocol")
    key_id = str(document.get("key_id") or "")
    encoded_key = trusted_keys.get(key_id)
    if not encoded_key:
        raise LicenseError(f"License signing key is not trusted: {key_id}")
    try:
        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(encoded_key, validate=True))
        signature = base64.b64decode(str(document.get("signature")), validate=True)
    except (TypeError, ValueError) as exc:
        raise LicenseError("License public key or signature encoding is invalid") from exc
    payload = {key: document[key] for key in LICENSE_FIELDS if key != "signature"}
    try:
        public_key.verify(signature, canonical_license_payload(payload))
    except InvalidSignature as exc:
        raise LicenseError("Ed25519 license signature verification failed") from exc
    claims = _validate_claims(document["claims"])
    product = claims["product"]
    installation = claims["installation"]
    if expected_product and product["code"] != expected_product:
        raise LicenseError("License product does not match the running product")
    if expected_installation_id and installation["installation_id"] != expected_installation_id:
        raise LicenseError("License installation_id does not match this installation")
    if expected_machine_fingerprint and installation["machine_fingerprint"] != expected_machine_fingerprint:
        raise LicenseError("License machine_fingerprint does not match this machine")
    status = evaluate_license_status(claims, now)
    return {"valid": status in {"valid", "perpetual"}, "status": status, "key_id": key_id, "claims": claims}
