"""Shared identity and offline license primitives for LSY ODS products."""

from lsyods_license_sdk.artifact import (
    ArtifactSignatureError,
    artifact_public_key_id,
    calculate_artifact_sha256,
    canonical_artifact_payload,
    create_artifact_signature,
    load_artifact_private_key,
    load_artifact_public_key,
    load_artifact_signature,
    verify_artifact_signature,
    verify_artifact_signature_with_key,
)

from lsyods_license_sdk.identity import (
    FINGERPRINT_VERSION,
    IdentityError,
    calculate_machine_fingerprint,
    generate_installation_id,
    validate_machine_fingerprint,
)
from lsyods_license_sdk.license import (
    LicenseError,
    canonical_license_payload,
    evaluate_license_status,
    issue_license,
    load_private_key,
    public_key_base64,
    public_key_id,
    verify_license,
)

__version__ = "0.3.0"

__all__ = [
    "ArtifactSignatureError",
    "FINGERPRINT_VERSION",
    "IdentityError",
    "LicenseError",
    "artifact_public_key_id",
    "calculate_artifact_sha256",
    "calculate_machine_fingerprint",
    "canonical_artifact_payload",
    "canonical_license_payload",
    "create_artifact_signature",
    "evaluate_license_status",
    "generate_installation_id",
    "issue_license",
    "load_artifact_private_key",
    "load_artifact_public_key",
    "load_artifact_signature",
    "load_private_key",
    "public_key_base64",
    "public_key_id",
    "verify_artifact_signature",
    "verify_artifact_signature_with_key",
    "verify_license",
    "validate_machine_fingerprint",
]
