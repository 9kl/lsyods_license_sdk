import base64
import zipfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lsyods_license_sdk import ArtifactSignatureError, artifact_public_key_id, create_artifact_signature, verify_artifact_signature


def _package(path, script_name="deploy.ps1"):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(script_name, "Write-Host 'ok'")
    return path


def _trusted_key(private_key):
    public_key = private_key.public_key()
    raw_key = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {artifact_public_key_id(public_key): base64.b64encode(raw_key).decode("ascii")}


def test_create_and_verify_artifact_signature(tmp_path):
    package = _package(tmp_path / "deploy.zip")
    private_key = Ed25519PrivateKey.generate()
    document = create_artifact_signature(package, private_key, "powershell_deploy", "2026-08-20T00:00:00Z")

    verified = verify_artifact_signature(package, document, "powershell_deploy", _trusted_key(private_key), document["sha256"])

    assert verified["deploy_method"] == "powershell_deploy"
    assert verified["key_id"] == artifact_public_key_id(private_key.public_key())


def test_rejects_changed_artifact(tmp_path):
    package = _package(tmp_path / "deploy.zip")
    private_key = Ed25519PrivateKey.generate()
    document = create_artifact_signature(package, private_key, "powershell_deploy")
    _package(package, "deploy-changed.ps1")

    with pytest.raises(ArtifactSignatureError, match="size_bytes|sha256"):
        verify_artifact_signature(package, document, "docker_compose_system_deploy", _trusted_key(private_key))


def test_rejects_missing_or_invalid_deploy_method(tmp_path):
    package = _package(tmp_path / "deploy.zip")
    private_key = Ed25519PrivateKey.generate()

    with pytest.raises(ArtifactSignatureError, match="Invalid deploy_method"):
        create_artifact_signature(package, private_key, "PowerShell Deploy")


def test_rejects_non_zip_artifact(tmp_path):
    package = tmp_path / "deploy.zip"
    package.write_text("not a zip", encoding="utf-8")

    with pytest.raises(ArtifactSignatureError, match="not a valid ZIP"):
        create_artifact_signature(package, Ed25519PrivateKey.generate(), "powershell_deploy")


def test_create_and_verify_python_exe_signature(tmp_path):
    executable = tmp_path / "example.exe"
    executable.write_bytes(b"MZ" + b"\x00" * 126)
    private_key = Ed25519PrivateKey.generate()

    document = create_artifact_signature(executable, private_key, "python_exe_build")
    verified = verify_artifact_signature(
        executable,
        document,
        "python_exe_build",
        _trusted_key(private_key),
        document["sha256"],
    )

    assert verified["deploy_method"] == "python_exe_build"


def test_python_exe_signature_rejects_other_file_types(tmp_path):
    artifact = tmp_path / "example.bin"
    artifact.write_bytes(b"MZ" + b"\x00" * 126)

    with pytest.raises(ArtifactSignatureError, match=".exe or .zip extension"):
        create_artifact_signature(artifact, Ed25519PrivateKey.generate(), "python_exe_build")


def test_create_and_verify_python_exe_directory_signature(tmp_path):
    package = tmp_path / "example.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("example/example.exe", b"MZ" + b"\x00" * 126)
        archive.writestr("example/_internal/runtime.dll", b"runtime")
    private_key = Ed25519PrivateKey.generate()
    document = create_artifact_signature(package, private_key, "python_exe_build")
    verified = verify_artifact_signature(
        package, document, "python_exe_build", _trusted_key(private_key), document["sha256"],
    )
    assert verified["deploy_method"] == "python_exe_build"
    assert verified["size_bytes"] == package.stat().st_size


def test_python_exe_directory_signature_rejects_invalid_zip(tmp_path):
    package = tmp_path / "example.zip"
    package.write_bytes(b"not a ZIP archive")
    with pytest.raises(ArtifactSignatureError, match="not a valid ZIP"):
        create_artifact_signature(package, Ed25519PrivateKey.generate(), "python_exe_build")


def test_python_exe_directory_signature_detects_tampering(tmp_path):
    package = _package(tmp_path / "example.zip", "example/example.exe")
    private_key = Ed25519PrivateKey.generate()
    document = create_artifact_signature(package, private_key, "python_exe_build")
    with zipfile.ZipFile(package, "a") as archive:
        archive.writestr("example/added.dll", b"changed")
    with pytest.raises(ArtifactSignatureError, match="size_bytes|sha256"):
        verify_artifact_signature(package, document, "python_exe_build", _trusted_key(private_key))


def test_python_exe_directory_signature_rejects_wrong_method(tmp_path):
    package = _package(tmp_path / "example.zip", "example/example.exe")
    private_key = Ed25519PrivateKey.generate()
    document = create_artifact_signature(package, private_key, "powershell_deploy")
    with pytest.raises(ArtifactSignatureError, match="deploy methods must match"):
        verify_artifact_signature(package, document, "python_exe_build", _trusted_key(private_key))
