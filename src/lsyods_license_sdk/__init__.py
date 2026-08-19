"""Shared identity and offline license primitives for LSY ODS products."""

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

__version__ = "0.1.0"

__all__ = [
    "FINGERPRINT_VERSION",
    "IdentityError",
    "LicenseError",
    "calculate_machine_fingerprint",
    "canonical_license_payload",
    "evaluate_license_status",
    "generate_installation_id",
    "issue_license",
    "load_private_key",
    "public_key_base64",
    "public_key_id",
    "verify_license",
    "validate_machine_fingerprint",
]
