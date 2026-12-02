"""Tests for preparing a platform-specific OCI layout for Docker Scout indexing."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts.prepare_scout_scan_layout import ScanLayoutError, main, prepare_scan_layout

pytestmark = pytest.mark.unit


def _write_blob(layout: Path, document: dict[str, object]) -> str:
    raw = json.dumps(document, separators=(",", ":")).encode()
    digest = hashlib.sha256(raw).hexdigest()
    blob = layout / "blobs" / "sha256" / digest
    blob.parent.mkdir(parents=True, exist_ok=True)
    blob.write_bytes(raw)
    return f"sha256:{digest}"


def _layout(tmp_path: Path, *, duplicate: bool = False) -> tuple[Path, dict[str, str]]:
    source = tmp_path / "oci"
    (source / "blobs" / "sha256").mkdir(parents=True)
    (source / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n')
    digests: dict[str, str] = {}
    manifests = []
    for architecture in ("amd64", "arm64"):
        manifest_digest = _write_blob(
            source,
            {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {}, "layers": []},
        )
        digests[architecture] = manifest_digest
        manifests.append(
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "platform": {"os": "linux", "architecture": architecture},
            }
        )
        if duplicate and architecture == "arm64":
            manifests.append(dict(manifests[-1]))
        attestation_digest = _write_blob(
            source,
            {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {}, "layers": []},
        )
        manifests.append(
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": attestation_digest,
                "platform": {"os": "unknown", "architecture": "unknown"},
                "annotations": {
                    "vnd.docker.reference.digest": manifest_digest,
                    "vnd.docker.reference.type": "attestation-manifest",
                },
            }
        )
    nested_digest = _write_blob(
        source,
        {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": manifests},
    )
    root = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": nested_digest,
            }
        ],
    }
    (source / "index.json").write_text(json.dumps(root))
    return source, digests


@pytest.mark.parametrize(("platform", "architecture"), [("linux/amd64", "amd64"), ("linux/arm64", "arm64")])
def test_scan_layout_keeps_only_the_platform_image_and_excludes_attestation_manifests(
    tmp_path: Path, platform: str, architecture: str
) -> None:
    source, digests = _layout(tmp_path)
    destination = tmp_path / "scan"

    result = prepare_scan_layout(source, destination, platform)

    assert result["manifests"] == [
        {
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "digest": digests[architecture],
            "platform": {"os": "linux", "architecture": architecture},
        }
    ]
    assert (destination / "blobs").is_symlink()
    original_nested = json.loads(
        (
            source
            / "blobs"
            / "sha256"
            / json.loads((source / "index.json").read_text())["manifests"][0]["digest"].split(":")[1]
        ).read_text()
    )
    assert any(
        descriptor.get("annotations", {}).get("vnd.docker.reference.type") == "attestation-manifest"
        for descriptor in original_nested["manifests"]
    )
    assert len(json.loads((destination / "index.json").read_text())["manifests"]) == 1


@pytest.mark.parametrize("duplicate", [False, True])
def test_layout_requires_exactly_one_non_attestation_platform_manifest(tmp_path: Path, duplicate: bool) -> None:
    source, _ = _layout(tmp_path, duplicate=duplicate)
    if not duplicate:
        root = json.loads((source / "index.json").read_text())
        root["manifests"] = []
        (source / "index.json").write_text(json.dumps(root))

    with pytest.raises(ScanLayoutError, match="Expected exactly one"):
        prepare_scan_layout(source, tmp_path / "scan", "linux/arm64")


def test_scan_layout_cli_reports_success(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source, _ = _layout(tmp_path)
    assert main(["--source", str(source), "--destination", str(tmp_path / "scan"), "--platform", "linux/amd64"]) == 0
    assert capsys.readouterr().out == "Prepared scan-only OCI layout for linux/amd64: 1 manifest.\n"
