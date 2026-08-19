from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lsyods_license_sdk import LicenseError, issue_license, public_key_base64, public_key_id, verify_license


def claims(license_type="subscription"):
    return {
        "license_id": "LIC-1",
        "customer": "Example Customer",
        "product": {"code": "demo", "name": "Demo", "version": "1.0", "edition": "advanced", "edition_name": "Advanced"},
        "installation": {"installation_id": "INS-1", "machine_fingerprint": "sha256:" + "a" * 64},
        "license_type": license_type,
        "issued_at": "2026-08-19T00:00:00Z",
        "not_before": "2026-08-19T00:00:00Z",
        "expires_at": "2026-11-19T23:59:59Z" if license_type == "subscription" else None,
    }


def signed_document(license_type="subscription"):
    private_key = Ed25519PrivateKey.generate()
    document = issue_license(claims(license_type), private_key)
    trusted = {public_key_id(private_key.public_key()): public_key_base64(private_key.public_key())}
    return document, trusted


def test_issue_and_verify_subscription_license() -> None:
    document, trusted = signed_document()

    result = verify_license(
        document,
        trusted,
        expected_product="demo",
        expected_installation_id="INS-1",
        expected_machine_fingerprint="sha256:" + "a" * 64,
        now=datetime(2026, 9, 1, tzinfo=timezone.utc),
    )

    assert result["valid"] is True
    assert result["status"] == "valid"
    assert result["claims"]["product"]["edition"] == "advanced"


def test_perpetual_license_has_no_expiration() -> None:
    document, trusted = signed_document("perpetual")

    result = verify_license(document, trusted, now=datetime(2036, 1, 1, tzinfo=timezone.utc))

    assert result["valid"] is True
    assert result["status"] == "perpetual"


def test_expired_license_is_authentic_but_not_valid() -> None:
    document, trusted = signed_document()

    result = verify_license(document, trusted, now=datetime(2027, 1, 1, tzinfo=timezone.utc))

    assert result["valid"] is False
    assert result["status"] == "expired"


def test_modified_license_is_rejected() -> None:
    document, trusted = signed_document()
    document["claims"]["product"]["edition"] = "basic"

    with pytest.raises(LicenseError, match="signature"):
        verify_license(document, trusted)
