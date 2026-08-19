import re

import pytest

from lsyods_license_sdk.identity import IdentityError, calculate_machine_fingerprint, generate_installation_id


def test_machine_fingerprint_is_stable_and_does_not_expose_source() -> None:
    first = calculate_machine_fingerprint("AABB-CCDD", "Windows")
    second = calculate_machine_fingerprint("  aabb-ccdd\n", "windows")

    assert first == second
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", first)
    assert "aabb" not in first


def test_machine_fingerprint_changes_with_machine() -> None:
    assert calculate_machine_fingerprint("machine-a", "linux") != calculate_machine_fingerprint("machine-b", "linux")


def test_machine_fingerprint_requires_identity() -> None:
    with pytest.raises(IdentityError, match="required"):
        calculate_machine_fingerprint("", "linux")


def test_installation_id_uses_stable_format() -> None:
    assert re.fullmatch(r"INS-[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}", generate_installation_id())
