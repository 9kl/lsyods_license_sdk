# LSY ODS License SDK

Shared Python SDK for machine fingerprints, installation IDs, Ed25519 product-license issuance, and offline verification.

The license model binds one customer, product code, software version, product
edition, installation ID, and machine fingerprint. An edition is a commercial
level such as `basic` or `advanced`; feature/module decisions remain in the
licensed product. A perpetual license has no time limit, but it still applies
only to the software version written into its signed claims.

Generate the server-side signing key:

```powershell
uv run lsyods-license-keygen `
  --private-key D:\secure\license-private.pem `
  --public-key D:\secure\license-public.pem
```

Only the license server may access the private key. Licensed products receive the public key and use `verify_license` locally.

The ODS client calls `calculate_machine_fingerprint()` and reports only that
one-way fingerprint to the server. The server creates the installation ID when
an administrator issues a license; the client does not own or report product
installation IDs.

Licensed products should persist the generated `installation_id`, calculate
the local fingerprint with this SDK, and verify the downloaded license against
both values:

```python
from lsyods_license_sdk import calculate_machine_fingerprint, verify_license

result = verify_license(
    license_document,
    trusted_keys,
    expected_product="lnppm",
    expected_installation_id=installation_id,
    expected_machine_fingerprint=calculate_machine_fingerprint(),
)
if not result["valid"]:
    raise RuntimeError(f"License is {result['status']}")
```

The product must additionally compare `result["claims"]["product"]["version"]`
and `edition` with its own compatibility and feature rules.

Renewal creates a new signed document while retaining the original
installation ID and machine fingerprint. The previous document remains
verifiable and the new claims include `supersedes_license_id` for audit
tracking.
