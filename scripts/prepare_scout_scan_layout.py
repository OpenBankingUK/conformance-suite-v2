"""Create a platform-specific OCI layout without BuildKit attestation manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path
from typing import cast

_PLATFORMS = {
    "linux/amd64": {"os": "linux", "architecture": "amd64"},
    "linux/arm64": {"os": "linux", "architecture": "arm64"},
}
_DIGEST = re.compile(r"^sha256:([0-9a-f]{64})$")
_INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json"
_MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json"
_ATTESTATION_TYPE = "attestation-manifest"


class ScanLayoutError(ValueError):
    """Raised when an OCI archive has no unique, valid platform image manifest."""


def _read_index(layout: Path, digest: str | None = None) -> dict[str, object]:
    if digest is None:
        path = layout / "index.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise ScanLayoutError("OCI layout index is missing or invalid JSON.") from error
    else:
        match = _DIGEST.fullmatch(digest)
        if match is None:
            raise ScanLayoutError("OCI index descriptor has an invalid SHA-256 digest.")
        path = layout / "blobs" / "sha256" / match.group(1)
        try:
            raw = path.read_bytes()
        except OSError as error:
            raise ScanLayoutError("OCI index descriptor blob is missing.") from error
        if hashlib.sha256(raw).hexdigest() != match.group(1):
            raise ScanLayoutError("OCI index descriptor blob does not match its digest.")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as error:
            raise ScanLayoutError("OCI index descriptor blob is not valid JSON.") from error
    if not isinstance(data, dict) or data.get("schemaVersion") != 2 or not isinstance(data.get("manifests"), list):
        raise ScanLayoutError("OCI index has an invalid schema.")
    return cast(dict[str, object], data)


def _platform_manifests(layout: Path, platform: str) -> list[dict[str, object]]:
    expected = _PLATFORMS.get(platform)
    if expected is None:
        raise ScanLayoutError(f"Unsupported platform {platform!r}.")
    root = _read_index(layout)
    if root.get("mediaType") != _INDEX_MEDIA_TYPE:
        raise ScanLayoutError("OCI layout root must be an OCI image index.")

    matches: list[dict[str, object]] = []
    active: set[str] = set()

    def visit(descriptor: object) -> None:
        if not isinstance(descriptor, dict):
            raise ScanLayoutError("OCI index contains an invalid descriptor.")
        annotations = descriptor.get("annotations")
        if isinstance(annotations, dict) and annotations.get("vnd.docker.reference.type") == _ATTESTATION_TYPE:
            return
        media_type = descriptor.get("mediaType")
        digest = descriptor.get("digest")
        if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
            raise ScanLayoutError("OCI index contains a descriptor with an invalid digest.")
        if media_type == _INDEX_MEDIA_TYPE:
            if digest in active:
                raise ScanLayoutError("OCI index contains a cycle.")
            active.add(digest)
            nested = _read_index(layout, digest)
            for item in cast(list[object], nested["manifests"]):
                visit(item)
            active.remove(digest)
        elif media_type == _MANIFEST_MEDIA_TYPE:
            if descriptor.get("platform") == expected:
                matches.append(cast(dict[str, object], descriptor))

    for item in cast(list[object], root["manifests"]):
        visit(item)
    return matches


def prepare_scan_layout(source: Path, destination: Path, platform: str) -> dict[str, object]:
    """Write an OCI layout containing only the unique requested platform image."""
    if destination.exists():
        raise ScanLayoutError(f"Scan layout destination already exists: {destination}.")
    if not (source / "oci-layout").is_file() or not (source / "blobs").is_dir():
        raise ScanLayoutError("Source is not a complete OCI image layout.")
    manifests = _platform_manifests(source, platform)
    if len(manifests) != 1:
        raise ScanLayoutError(f"Expected exactly one non-attestation manifest for {platform}; found {len(manifests)}.")
    destination.mkdir(parents=True)
    shutil.copyfile(source / "oci-layout", destination / "oci-layout")
    (destination / "blobs").symlink_to(source / "blobs", target_is_directory=True)
    result = {
        "schemaVersion": 2,
        "mediaType": _INDEX_MEDIA_TYPE,
        "manifests": manifests,
    }
    (destination / "index.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Extracted source OCI image layout.")
    parser.add_argument("--destination", type=Path, required=True, help="New scan-only OCI image layout.")
    parser.add_argument("--platform", choices=sorted(_PLATFORMS), required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Prepare a scan-only platform layout or report a validation error."""
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    try:
        result = prepare_scan_layout(args.source, args.destination, args.platform)
    except ScanLayoutError as error:
        sys.stderr.write(f"error: {error}\n")
        return 1
    manifest_count = len(cast(list[object], result["manifests"]))
    sys.stdout.write(f"Prepared scan-only OCI layout for {args.platform}: {manifest_count} manifest.\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
