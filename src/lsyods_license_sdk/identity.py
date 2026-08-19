"""Stable host identity helpers shared by agents and licensed products."""

import hashlib
import platform
import re
import uuid
from functools import lru_cache
from pathlib import Path
from typing import Optional

FINGERPRINT_VERSION = 1
FINGERPRINT_DOMAIN = b"LSYODS-MACHINE-FINGERPRINT-V1\n"
FINGERPRINT_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


class IdentityError(RuntimeError):
    """A stable operating-system machine identifier could not be obtained."""


def generate_installation_id() -> str:
    """Generate a product installation identifier owned by the license server."""

    return f"INS-{uuid.uuid4()}".upper()


def _normalize_identifier(value: str) -> str:
    return "".join(value.strip().lower().split())


def _read_windows_machine_guid() -> str:
    try:
        import winreg

        access = winreg.KEY_READ
        if hasattr(winreg, "KEY_WOW64_64KEY"):
            access |= winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, access) as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
            return str(value)
    except (ImportError, OSError) as exc:
        raise IdentityError(f"Unable to read Windows MachineGuid: {exc}") from exc


def _read_linux_machine_id() -> str:
    for path in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            value = path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value:
            return value
    raise IdentityError("Unable to read /etc/machine-id or /var/lib/dbus/machine-id")


@lru_cache(maxsize=1)
def read_machine_identifier() -> tuple[str, str]:
    """Return ``(operating_system, stable_machine_identifier)`` for the host."""

    system = platform.system().lower()
    if system == "windows":
        return system, _read_windows_machine_guid()
    if system == "linux":
        return system, _read_linux_machine_id()
    raise IdentityError(f"Unsupported operating system for machine fingerprint: {system or 'unknown'}")


def calculate_machine_fingerprint(machine_identifier: Optional[str] = None, operating_system: Optional[str] = None) -> str:
    """Return a versioned SHA-256 fingerprint without exposing the raw OS identifier."""

    if machine_identifier is None:
        detected_system, machine_identifier = read_machine_identifier()
        operating_system = operating_system or detected_system
    system = str(operating_system or platform.system()).strip().lower()
    normalized = _normalize_identifier(str(machine_identifier or ""))
    if not system or not normalized:
        raise IdentityError("Operating system and machine identifier are required")
    digest = hashlib.sha256(FINGERPRINT_DOMAIN + system.encode("utf-8") + b"\n" + normalized.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def validate_machine_fingerprint(value: str) -> str:
    fingerprint = str(value or "").strip().lower()
    if not FINGERPRINT_PATTERN.fullmatch(fingerprint):
        raise IdentityError("machine_fingerprint must use sha256:<64 lowercase hex characters>")
    return fingerprint
