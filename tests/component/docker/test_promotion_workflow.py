"""Execute CI-to-promotion handoffs and image import at offline boundaries."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import textwrap
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import quote

import pytest

pytestmark = pytest.mark.component

ROOT = Path(__file__).resolve().parents[3]
REPOSITORY = "OpenBankingUK/conformance-suite-v2"
SOURCE_SHA = "1" * 40
AUTOMATIC = "auto-promote.yml"
PROMOTION = "_promote-image.yml"
IDENTITY = "Validate the triggering CI run"
LOCATE = "Locate and verify the successful candidate-image run"
SCOUT_STEP = "Report Docker Scout findings"
VERIFY_STEP = "Verify Docker signatures for DHI bases"
INSTALL_SCOUT = "Install pinned Docker Scout"
HEAD_SHA = "9" * 40

BOUNDARIES = r"""
gh() {
  if [[ "$1 $2" == "run list" ]]; then
    cat "$TEST_DATA/runs.json"
    return
  fi
  [[ "$1" == api && "${TEST_API_FAIL:-}" != true ]] || return 90
  shift
  local endpoint="" filter="" arg
  while (( $# )); do
    arg="$1"; shift
    case "$arg" in
      --paginate) ;;
      --jq) filter="$1"; shift ;;
      repos/*) endpoint="$arg" ;;
      *) return 91 ;;
    esac
  done
  local response=""
  case "$endpoint" in
    "repos/$GITHUB_REPOSITORY/actions/runs/123")
      response="$TEST_DATA/run.json" ;;
    "repos/$GITHUB_REPOSITORY/actions/runs/123/artifacts?per_page=100")
      response="$TEST_DATA/artifacts.json" ;;
    *) echo "Unexpected API request: $endpoint" >&2; return 92 ;;
  esac
  if [[ -n "$filter" ]]; then jq -r "$filter" "$response"; else cat "$response"; fi
}
"""


def _shell(workflow: str, name: str, occurrence: int = 0) -> str:
    content = (ROOT / ".github/workflows" / workflow).read_text()
    step = content.split(f"      - name: {name}\n")[occurrence + 1].split("      - name:", 1)[0]
    block = step.split("        run: |\n", 1)[1]
    return textwrap.dedent("\n".join(line for line in block.splitlines() if line.startswith("          ") or not line))


def _run_script(script: str, env: dict[str, str], cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    bash = shutil.which("bash")
    assert bash is not None, "Workflow shell tests require bash."
    return subprocess.run(  # noqa: S603 - repository-owned shell with external boundaries replaced offline
        [bash, "--noprofile", "--norc", "-c", script],
        env=env,
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )


def _outputs(env: dict[str, str]) -> dict[str, str]:
    path = Path(env["GITHUB_OUTPUT"])
    return dict(line.split("=", 1) for line in path.read_text().splitlines()) if path.exists() else {}


@pytest.fixture
def handoff(tmp_path: Path) -> dict[str, str]:
    boundary = tmp_path / "boundary.sh"
    boundary.write_text(BOUNDARIES)
    run = {
        "workflow_id": 268848247,
        "name": "CI",
        "path": ".github/workflows/ci.yml",
        "head_sha": SOURCE_SHA,
        "head_branch": "main",
        "event": "push",
        "conclusion": "success",
        "run_attempt": 1,
        "head_repository": {"full_name": REPOSITORY},
    }
    (tmp_path / "run.json").write_text(json.dumps(run))
    (tmp_path / "runs.json").write_text(
        json.dumps(
            [
                {
                    "databaseId": 123,
                    "headSha": SOURCE_SHA,
                    "headBranch": "main",
                    "event": "push",
                    "conclusion": "success",
                }
            ]
        )
    )
    return {
        **os.environ,
        "BASH_ENV": str(boundary),
        "TEST_DATA": str(tmp_path),
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "CI_RUN_ID": "123",
        "SOURCE_SHA": SOURCE_SHA,
        "SOURCE_BRANCH": "main",
        "INPUT_CI_RUN_ID": "123",
        "INPUT_SOURCE_SHA": SOURCE_SHA,
        "INPUT_BRANCH": "main",
        "TRUSTED_CI_WORKFLOW_ID": "268848247",
        "TRUSTED_CI_WORKFLOW_PATH": ".github/workflows/ci.yml",
    }


@pytest.mark.parametrize(
    ("workflow", "step", "occurrence"),
    [(AUTOMATIC, IDENTITY, 0), (PROMOTION, LOCATE, 0), (PROMOTION, LOCATE, 1)],
)
@pytest.mark.parametrize("branch", ["main", "preview/new-flow"])
def test_successful_ci_handoff_without_assessment_receipt(
    handoff: dict[str, str], workflow: str, step: str, occurrence: int, branch: str
) -> None:
    path = Path(handoff["TEST_DATA"]) / "run.json"
    run = json.loads(path.read_text())
    run["head_branch"] = branch
    path.write_text(json.dumps(run))
    handoff["SOURCE_BRANCH"] = branch
    handoff["INPUT_BRANCH"] = branch
    result = _run_script(_shell(workflow, step, occurrence), handoff)
    assert result.returncode == 0, result.stderr
    expected = (
        {"ci_run_id": "123", "source_sha": SOURCE_SHA, "source_branch": branch}
        if workflow == AUTOMATIC
        else {"run_id": "123"}
    )
    assert _outputs(handoff) == expected


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("workflow_id", 999),
        ("name", "Other CI"),
        ("path", ".github/workflows/other.yml"),
        ("head_sha", "2" * 40),
        ("head_branch", "preview/other"),
        ("event", "pull_request"),
        ("conclusion", "failure"),
        ("head_repository", {"full_name": "fork/repository"}),
    ],
)
@pytest.mark.parametrize(
    ("workflow", "step", "occurrence"),
    [(AUTOMATIC, IDENTITY, 0), (PROMOTION, LOCATE, 0), (PROMOTION, LOCATE, 1)],
)
def test_untrusted_or_failed_ci_cannot_handoff(
    handoff: dict[str, str], field: str, invalid: object, workflow: str, step: str, occurrence: int
) -> None:
    path = Path(handoff["TEST_DATA"]) / "run.json"
    run = json.loads(path.read_text())
    run[field] = invalid
    path.write_text(json.dumps(run))
    result = _run_script(_shell(workflow, step, occurrence), handoff)
    assert result.returncode != 0
    assert "::error::" in result.stderr
    assert _outputs(handoff) == {}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("CI_RUN_ID", "not-an-id"),
        ("SOURCE_SHA", "invalid"),
        ("SOURCE_BRANCH", "feature/not-a-release"),
        ("SOURCE_BRANCH", "release/2.0.0"),
    ],
)
def test_automatic_handoff_rejects_invalid_event_identity(handoff: dict[str, str], key: str, value: str) -> None:
    handoff[key] = value
    result = _run_script(_shell(AUTOMATIC, IDENTITY), handoff)
    assert result.returncode != 0
    assert _outputs(handoff) == {}


@pytest.mark.parametrize("failure", ["api-error", "malformed", "rerun"])
def test_automatic_handoff_fails_closed(handoff: dict[str, str], failure: str) -> None:
    path = Path(handoff["TEST_DATA"]) / "run.json"
    if failure == "api-error":
        handoff["TEST_API_FAIL"] = "true"
    elif failure == "malformed":
        path.write_text("not json")
    else:
        run = json.loads(path.read_text())
        run["run_attempt"] = 2
        path.write_text(json.dumps(run))
    result = _run_script(_shell(AUTOMATIC, IDENTITY), handoff)
    assert result.returncode != 0
    assert _outputs(handoff) == {}


@pytest.mark.parametrize("available", [True, False])
def test_manual_recovery_locates_ci_without_security_run_input(handoff: dict[str, str], available: bool) -> None:
    handoff["INPUT_CI_RUN_ID"] = ""
    if not available:
        (Path(handoff["TEST_DATA"]) / "runs.json").write_text("[]")
    result = _run_script(_shell(PROMOTION, LOCATE), handoff)
    assert result.returncode == (0 if available else 1)
    assert _outputs(handoff) == ({"run_id": "123"} if available else {})


@pytest.mark.parametrize("state", ["present", "missing", "expired"])
def test_only_an_available_candidate_manifest_enables_resolution(handoff: dict[str, str], state: str) -> None:
    artifacts = [] if state == "missing" else [{"id": 456, "name": "promotion-manifest", "expired": state == "expired"}]
    (Path(handoff["TEST_DATA"]) / "artifacts.json").write_text(json.dumps({"artifacts": artifacts}))
    result = _run_script(_shell(AUTOMATIC, "Check for the CI promotion manifest"), handoff, Path(handoff["TEST_DATA"]))
    assert result.returncode == 0, result.stderr
    assert _outputs(handoff) == {"available": "true" if state == "present" else "false"}
    if state != "present":
        assert "::notice::" in result.stdout


@pytest.mark.parametrize(
    ("event", "branch", "candidate"),
    [
        ("push", "main", "true"),
        ("push", "preview/new-flow", "true"),
        ("push", "release/2.0.0", "false"),
        ("push", "feature/new-flow", "false"),
        ("pull_request", "358/merge", "false"),
    ],
)
def test_ci_only_builds_publishable_candidates_on_active_push_branches(
    tmp_path: Path, event: str, branch: str, candidate: str
) -> None:
    env = {
        **os.environ,
        "TEST_PYTHON": sys.executable,
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "EVENT_NAME": event,
        "PUSH_REF_NAME": branch,
    }
    result = _run_script('python3() { "$TEST_PYTHON" "$@"; }\n' + _shell("ci.yml", "Classify this run"), env)
    assert result.returncode == 0, result.stderr
    assert _outputs(env) == {"target_branch": branch, "is_hardened": "true", "is_candidate": candidate}


@pytest.mark.parametrize(
    ("version", "promote", "channel", "environment"),
    [
        ("2.0.0-beta.27", "true", "beta", "beta-release"),
        ("2.0.0-beta.26", "false", "beta", "beta-release"),
        ("2.0.0", "false", "ga", ""),
    ],
)
def test_main_resolution_handoff_publishes_only_unpublished_betas(
    tmp_path: Path, version: str, promote: str, channel: str, environment: str
) -> None:
    (tmp_path / "candidate-pyproject.toml").write_text(f'[project]\nversion = "{version}"\n')
    (tmp_path / "published-versions.txt").write_text("2.0.0-beta.26\n")
    env = {
        **os.environ,
        "TEST_PYTHON": sys.executable,
        "PYTHONPATH": str(ROOT),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "SOURCE_BRANCH": "main",
        "SOURCE_SHA": SOURCE_SHA,
    }
    result = _run_script(
        'uv() { [[ "$1 $2" == "run python" ]] || return 95; shift 2; "$TEST_PYTHON" "$@"; }\n'
        + _shell(AUTOMATIC, "Resolve promotion policy"),
        env,
        tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert _outputs(env) == {
        "should_promote": promote,
        "channel": channel,
        "environment_name": environment,
        "tag": "",
    }
    if promote == "false":
        assert "::notice::" in result.stdout


@pytest.mark.parametrize("mismatch", [None, "config", "platform", "layers"])
def test_ci_image_import_checks_the_loaded_artifact(tmp_path: Path, mismatch: str | None) -> None:
    layer = "sha256:" + "2" * 64
    config = {"User": "app", "Labels": {"org.opencontainers.image.revision": SOURCE_SHA}}
    evidence = {
        "format": "oci",
        "platform": "linux/amd64",
        "image_config": config,
        "rootfs_layers": [layer],
        "image_digest": "sha256:" + "a" * 64,
    }
    evidence_path = tmp_path / "evidence.json"
    evidence_path.write_text(json.dumps(evidence))
    inspected = {
        "Os": "linux",
        "Architecture": "arm64" if mismatch == "platform" else "amd64",
        "Config": {**config, "User": "untrusted-config-value"} if mismatch == "config" else config,
        "RootFS": {"Layers": ["sha256:" + "3" * 64] if mismatch == "layers" else [layer]},
    }
    inspect_path = tmp_path / "inspect.json"
    inspect_path.write_text(json.dumps(inspected))
    boundary = tmp_path / "boundary.sh"
    boundary.write_text(
        r"""
uv() {
  [[ "$1 $2" == "run python" ]] || return 95
  shift 2
  if [[ "$1 $2" == "-m scripts.verify_build_evidence" ]]; then
    cat "$TEST_EVIDENCE"
  elif [[ "$1 $2" == "-m scripts.validate_docker_base" ]]; then
    printf '%s\n' "$TEST_RUNTIME_BASE"
  else
    "$TEST_PYTHON" "$@"
  fi
}
docker() {
  [[ "$1 $2" == "image inspect" ]] || return 96
  cat "$TEST_INSPECT"
}
skopeo() { [[ "$1" == copy ]]; }
"""
    )
    (tmp_path / "artifacts").mkdir()
    env = {
        **os.environ,
        "BASH_ENV": str(boundary),
        "TEST_PYTHON": sys.executable,
        "TEST_EVIDENCE": str(evidence_path),
        "TEST_INSPECT": str(inspect_path),
        "TEST_RUNTIME_BASE": "dhi.io/python:3.14-debian13@sha256:" + "4" * 64,
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "SLUG": "linux-amd64",
        "LOCAL_TAG": "ob-conformance-candidate:fixture",
        "IS_HARDENED": "true",
        "PYTHONPATH": str(ROOT),
    }
    script = _shell("ci.yml", "Load image for local verification")
    script = (
        script.replace("${{ matrix.platform }}", "linux/amd64")
        .replace("${{ matrix.slug }}", "linux-amd64")
        .replace("${{ github.sha }}", SOURCE_SHA)
    )
    result = _run_script(script, env, tmp_path)
    if mismatch is None:
        assert result.returncode == 0, result.stderr
        assert _outputs(env) == {"local_tag": env["LOCAL_TAG"]}
    else:
        assert result.returncode != 0
        assert _outputs(env) == {}
        assert "Loaded image" in result.stderr
        assert "untrusted-config-value" not in result.stderr


def _scout_environment(
    tmp_path: Path, provenance: Mapping[str, object], failure: str = "", *, platform_metadata: bool = True
) -> dict[str, str]:
    stubs = tmp_path / "bin"
    stubs.mkdir()
    commands = {
        "curl": r"""#!/bin/bash
while (( $# )); do
  if [[ "$1" == -o ]]; then
    mkdir -p "$(dirname "$2")"
    : > "$2"
    exit 0
  fi
  shift
done
exit 1
""",
        "sha256sum": '#!/bin/bash\ncat > "$RUNNER_TEMP/checksum-input"\n[[ "${TEST_BAD_CHECKSUM:-}" != true ]]\n',
        "tar": r"""#!/bin/bash
if [[ "$*" == *docker-scout* ]]; then
  target=""
  while (( $# )); do
    if [[ "$1" == -C ]]; then
      target="$2"
      shift 2
    else
      shift
    fi
  done
  : > "$target/docker-scout"
else
  /usr/bin/tar "$@"
fi
""",
        "skopeo": r"""#!/bin/bash
set -euo pipefail
printf '%s\n' "$*" >> "$RUNNER_TEMP/skopeo-calls"
case "$1" in
  copy)
    [[ "$*" == "copy --all --preserve-digests "* ]]
    source="${@: -2:1}"
    destination="${@: -1}"
    destination="${destination#oci:}"
    destination="${destination%:scan}"
    [[ "${TEST_SCOUT_FAIL:-}" != scan-layout ]] || exit 47
    if [[ "$source" == docker://* ]]; then
      [[ "$source" == *"@sha256:"* && "$*" == *"--src-authfile "* ]]
      [[ "${TEST_SCOUT_FAIL:-}" != published-layout ]] || exit 48
    else
      [[ "$source" == "oci-archive:$ARCHIVE" ]]
    fi
    mkdir -p "$destination"
    /usr/bin/tar -xf "$ARCHIVE" -C "$destination"
    if [[ -n "${TEST_INDEX_METADATA:-}" ]]; then
      jq --argjson metadata "$TEST_INDEX_METADATA" 'del(.mediaType) + $metadata' \
        "$destination/index.json" > "$destination/metadata.json"
      mv "$destination/metadata.json" "$destination/index.json"
    fi
    if [[ "${TEST_SCOUT_FAIL:-}" == ambiguous-layout ]]; then
      jq '.manifests += .manifests' "$destination/index.json" > "$destination/ambiguous.json"
      mv "$destination/ambiguous.json" "$destination/index.json"
    elif [[ "${TEST_SCOUT_FAIL:-}" == attestation-layout ]]; then
      jq '.manifests[0].annotations["vnd.docker.reference.type"] = "attestation-manifest"' \
        "$destination/index.json" > "$destination/attestation.json"
      mv "$destination/attestation.json" "$destination/index.json"
    fi
    ;;
  inspect)
    [[ "$2" == --config ]]
    if [[ "${TEST_SCOUT_FAIL:-}" == wrong-platform ]]; then
      printf '{"os":"linux","architecture":"unverified"}\n'
    else
      printf '{"os":"linux","architecture":"%s"}\n' "${PLATFORM#linux/}"
    fi
    ;;
  login)
    [[ "$*" == *"--authfile $RUNNER_TEMP/scout-impact/registry-auth.json"* ]]
    cat >/dev/null
    printf '{"auths":{}}\n' > "$RUNNER_TEMP/scout-impact/registry-auth.json"
    ;;
  *) exit 49 ;;
esac
""",
        "docker": r"""#!/bin/bash
printf '%s\n' "$*" >> "$RUNNER_TEMP/docker-calls"
output=""
previous=""
for arg in "$@"; do
  if [[ "$previous" == --output ]]; then output="$arg"; fi
  previous="$arg"
done
case "$*" in
  "scout attest list "*)
    [[ "${TEST_VERIFY_FAIL:-}" != listing ]] || exit 49
    cat "$RUNNER_TEMP/attestations.json"
    ;;
  "scout attest get "*)
    cp "$RUNNER_TEMP/provenance.json" "$output"
    [[ "${TEST_VERIFY_FAIL:-}" != signature && "${TEST_VERIFY_FAIL:-}" != provenance-signature ]] || exit 50
    [[ "${TEST_VERIFY_FAIL:-}" != fallback || "$*" == *"--verify --skip-tlog"* ]] || exit 51
    ;;
  "scout vex get "*)
    cp "$RUNNER_TEMP/vex.json" "$output"
    [[ "${TEST_VERIFY_FAIL:-}" != signature && "${TEST_VERIFY_FAIL:-}" != vex-signature ]] || exit 50
    [[ "${TEST_VERIFY_FAIL:-}" != fallback || "$*" == *"--verify --skip-tlog"* ]] || exit 51
    ;;
  "buildx imagetools inspect "*)
    [[ "${TEST_SCOUT_FAIL:-}" != manifest ]] || exit 41
    if [[ "$*" == *"--raw" ]]; then
      cat "$RUNNER_TEMP/index.json"
    elif [[ "$*" == *"{{.Manifest.Digest}}"* ]]; then
      printf 'sha256:%064d\n' 1
    else
      cat "$TEST_PROVENANCE"
    fi
    ;;
  "scout compare "*)
    [[ "$*" == *"scout compare oci-dir://scan --to oci-dir://published"* ]] || exit 45
    cp "$RUNNER_TEMP/scout-impact/published/index.json" "$RUNNER_TEMP/compared-index.json"
    [[ "${TEST_SCOUT_FAIL:-}" != compare ]] || exit 42
    medium=2
    if [[ "$*" == *"--only-vex-affected --vex-location $RUNNER_TEMP/scout-preview/base.vex.json"* ]]; then
      [[ -s "$RUNNER_TEMP/scout-preview/base.vex.json" ]] || exit 45
      medium=0
    else
      [[ "$*" == *"--only-vex-affected=false --vex-author ^$"* ]] || exit 45
    fi
    while (( $# )); do
      if [[ "$1" == --output ]]; then
        printf '<img alt="medium: %s" src="https://example.invalid/badge"/>\nNo changes\n' "$medium" > "$2"
        exit 0
      fi
      shift
    done
    exit 1
    ;;
  "scout cves "*)
    [[ "$*" == "scout cves oci-dir://scan "* && "$PWD" == "$RUNNER_TEMP/scout-impact" ]] || exit 45
    cp "$RUNNER_TEMP/scout-impact/scan/index.json" "$RUNNER_TEMP/scanned-index.json"
    if [[ "$*" == *"--format sarif"* ]]; then
      if [[ "$*" == *"--only-vex-affected=false --vex-author ^$"* ]]; then
        cp "${TEST_RAW_REPORT:-$TEST_REPORT}" "$output" || exit 46
      else
        [[ "$*" == *"--only-vex-affected --vex-location $RUNNER_TEMP/scout-preview/base.vex.json"* ||
           "$*" == *"--vex-author ^$"* ]] || exit 45
        cp "$TEST_REPORT" "$output" || exit 46
      fi
      # Simulate a scanner leaving output on disk before reporting a failure.
      [[ "${TEST_SCOUT_FAIL:-}" != cves && "${TEST_SCOUT_FAIL:-}" != "$(basename "$output")" ]]
      exit
    fi
    [[ "${TEST_SCOUT_FAIL:-}" != cves ]] || exit 43
    [[ "$*" == *"--format markdown"* ]] || exit 45
    if [[ "$*" == *"--only-vex-affected --vex-location $RUNNER_TEMP/scout-preview/base.vex.json"* ]]; then
      [[ -s "$RUNNER_TEMP/scout-preview/base.vex.json" ]] || exit 45
      printf 'Candidate findings: 0\n' > "$output"
    else
      [[ "$*" == *"--only-vex-affected=false --vex-author ^$"* ]] || exit 45
      printf 'Candidate findings: 2\n' > "$output"
    fi
    ;;
  "logout dhi.io")
    rm -f "$HOME/.docker/config.json"
    ;;
  *)
    echo "Unexpected docker invocation: $*" >&2
    exit 44
    ;;
esac
""",
    }
    for name, content in commands.items():
        path = stubs / name
        path.write_text(content)
        path.chmod(0o755)

    provenance_path = tmp_path / "provenance.json"
    provenance_path.write_text(json.dumps(provenance))
    home = tmp_path / "home"
    runner_temp = tmp_path / "runner-temp"
    home.mkdir()
    runner_temp.mkdir()
    work = runner_temp / "scout-impact"
    (work / "cache").mkdir(parents=True)
    docker_scout = home / ".docker" / "scout"
    docker_scout.mkdir(parents=True)
    (work / "cache" / "sentinel").write_text("private cache state")
    (docker_scout / "sentinel").write_text("private Scout state")
    archive_layout = tmp_path / "archive-layout"
    (archive_layout / "blobs" / "sha256").mkdir(parents=True)
    (archive_layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n')
    manifests = []
    for architecture, attestation_char in (("amd64", "b"), ("arm64", "d")):
        config_raw = json.dumps(
            {"os": "linux", "architecture": "unknown" if failure == "config-mismatch" else architecture}
        ).encode()
        config_hash = hashlib.sha256(config_raw).hexdigest()
        (archive_layout / "blobs/sha256" / config_hash).write_bytes(config_raw)
        manifest_raw = json.dumps({"config": {"digest": f"sha256:{config_hash}"}, "layers": []}).encode()
        manifest_hash = hashlib.sha256(manifest_raw).hexdigest()
        (archive_layout / "blobs/sha256" / manifest_hash).write_bytes(manifest_raw)
        image_digest = f"sha256:{manifest_hash}"
        attestation_digest = "sha256:" + attestation_char * 64
        manifests.extend(
            [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": image_digest,
                    "platform": {"os": "linux", "architecture": architecture},
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": attestation_digest,
                    "platform": {"os": "unknown", "architecture": "unknown"},
                    "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
                },
            ]
        )
    if not platform_metadata:
        for descriptor in manifests:
            descriptor.pop("platform", None)
    nested = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": manifests,
    }
    nested_raw = json.dumps(nested, separators=(",", ":")).encode()
    nested_hash = hashlib.sha256(nested_raw).hexdigest()
    (archive_layout / "blobs" / "sha256" / nested_hash).write_bytes(nested_raw)
    root = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.index.v1+json",
                "digest": f"sha256:{nested_hash}",
            }
        ],
    }
    (archive_layout / "index.json").write_text(json.dumps(root))
    archive = tmp_path / "candidate.tar"
    with tarfile.open(archive, "w") as archive_file:
        for path in archive_layout.rglob("*"):
            archive_file.add(path, arcname=path.relative_to(archive_layout))
    report = runner_temp / "scout-preview"
    report.mkdir()
    _verification_report(report, "amd64")
    (report / "base.vex.json").write_text("{}")

    return {
        "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(home),
        "RUNNER_TEMP": str(runner_temp),
        "RUNNER_ARCH": "X64",
        "SCOUT_CLI_VERSION": "1.29.0",
        "SCOUT_CLI_SHA256_AMD64": "0" * 64,
        "SCOUT_CLI_SHA256_ARM64": "1" * 64,
        "PR_SCOUT_PREVIEW": "false",
        "COMPARE_BETA": "true",
        "PUBLISHED_IMAGE": "openbanking/conformance-suite-v2:2.0.0-beta-latest",
        "RUNTIME_BASE": "dhi.io/python:3.14@sha256:" + "a" * 64,
        "PLATFORM": "linux/amd64",
        "ARCHIVE": str(archive),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
        "DOCKER_SCOUT_HUB_USER": "stub",
        "DOCKER_SCOUT_HUB_PASSWORD": "stub",  # pragma: allowlist secret -- fake test stub
        "TEST_PROVENANCE": str(provenance_path),
        "TEST_SCOUT_FAIL": failure,
    }


def _verification_report(directory: Path, arch: str, *, vex: str = "verified", mode: str = "rekor") -> None:
    (directory / "verification.json").write_text(
        json.dumps(
            {
                "status": "verified",
                "platform": f"linux/{arch}",
                "bases": [{"reference": "dhi.io/python@sha256:" + "a" * 64, "provenance": mode}],
                "vex": {
                    "status": vex,
                    "attestations": 1 if vex == "verified" else 0,
                    "statements": 1 if vex == "verified" else 0,
                    "verification": mode if vex == "verified" else "not-applicable",
                },
            }
        )
    )


def _sarif_report(severities: list[str], package: str = "fixture-package") -> dict[str, object]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "docker scout",
                        "rules": [
                            {
                                "id": f"CVE-2026-{1000 + index}",
                                "properties": {
                                    "cvssV3_severity": "UNSPECIFIED" if severity == "Unknown" else severity.upper(),
                                    "purls": [f"pkg:apk/{quote(package, safe='')}@1.0"],
                                },
                            }
                            for index, severity in enumerate(severities)
                        ],
                    }
                },
                "results": [
                    {"ruleId": f"CVE-2026-{1000 + index}", "ruleIndex": index} for index in range(len(severities))
                ],
            }
        ],
    }


@pytest.mark.parametrize(
    ("published_base_digest", "expected_status"),
    [
        ("sha256:" + "a" * 64, "**unchanged** from the published image"),
        ("sha256:" + "b" * 64, "**changed** from the published `sha256:" + "b" * 64 + "`"),
        ("", "not found in the published image's provenance"),
    ],
)
@pytest.mark.parametrize("pull_request", [True, False])
def test_scout_report_summarizes_published_base_provenance_and_cleans_state(
    tmp_path: Path, published_base_digest: str, expected_status: str, pull_request: bool
) -> None:
    materials = (
        [{"uri": "pkg:docker/dhi.io/python@3.14", "digest": {"sha256": published_base_digest.removeprefix("sha256:")}}]
        if published_base_digest
        else []
    )
    env = _scout_environment(tmp_path, {"linux/amd64": {"SLSA": {"materials": materials}}})
    if pull_request:
        filtered = tmp_path / "filtered.json"
        filtered.write_text(json.dumps(_sarif_report([])))
        raw = tmp_path / "raw.json"
        raw.write_text(json.dumps(_sarif_report(["Medium", "Medium"])))
        env.update(PR_SCOUT_PREVIEW="true", TEST_REPORT=str(filtered), TEST_RAW_REPORT=str(raw))
    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)

    assert result.returncode == 0, result.stderr
    summary = Path(env["GITHUB_STEP_SUMMARY"]).read_text()
    assert "## Docker Scout impact (linux/amd64)" in summary
    assert f"**Runtime base:** `{env['RUNTIME_BASE']}` is {expected_status}." in summary
    report = Path(env["RUNNER_TEMP"]) / "scout-preview"
    if pull_request:
        assert "primary VEX-filtered findings" in summary
        assert json.loads((report / "cves.json").read_text()) == _sarif_report([])
        assert json.loads((report / "cves-raw.json").read_text()) == _sarif_report(["Medium", "Medium"])
    else:
        assert "Candidate vulnerabilities (VEX-filtered)" in summary
        assert "Candidate findings: 0" in summary
    comparison = Path(env["RUNNER_TEMP"]) / "scout-preview/comparison.json"
    metadata = json.loads(comparison.read_text())
    assert metadata["platform"] == "linux/amd64"
    assert metadata["published_image"] == "openbanking/conformance-suite-v2@sha256:" + "0" * 63 + "1"
    assert metadata["indexing"] == "Scout indexes both images without attestation manifests"
    if published_base_digest == "sha256:" + "a" * 64:
        assert metadata["mode"] == "vex-filtered"
        assert "same verified, platform-specific VEX" in metadata["assessment"]
        assert "### VEX-filtered image comparison" in summary
        assert "`medium: 0`" in summary
        assert "Raw image comparison" not in summary
    else:
        assert metadata["mode"] == "raw"
        assert "Runtime bases differ or could not be matched" in metadata["assessment"]
        assert "Raw image comparison (audit only; VEX not applied)" in summary
        assert "`medium: 2`" in summary
    assert metadata["assessment"] in summary
    assert metadata["assessment"] in comparison.with_suffix(".md").read_text()
    assert "No changes" in comparison.with_suffix(".md").read_text()
    copied = json.loads((Path(env["RUNNER_TEMP"]) / "compared-index.json").read_text())
    assert len(copied["manifests"]) == 1
    assert "attestation-manifest" not in json.dumps(copied)
    assert not (Path(env["RUNNER_TEMP"]) / "scout-impact").exists()
    assert not (Path(env["HOME"]) / ".docker" / "scout").exists()


def test_failed_scout_command_warns_and_cleans_both_state_directories(tmp_path: Path) -> None:
    provenance = {
        "linux/amd64": {
            "SLSA": {
                "materials": [{"uri": "pkg:docker/dhi.io/python@3.14", "digest": {"sha256": "a" * 64}}],
            }
        }
    }
    env = _scout_environment(tmp_path, provenance, failure="compare")
    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)

    assert result.returncode == 42
    assert "::warning title=Scout impact report incomplete::" in result.stdout
    assert not (Path(env["RUNNER_TEMP"]) / "scout-impact").exists()
    assert not (Path(env["HOME"]) / ".docker" / "scout").exists()


def test_authenticated_scout_preparation_cannot_import_repository_python(tmp_path: Path) -> None:
    env = _scout_environment(tmp_path, {})
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    marker = tmp_path / "repository-imported"
    for module in ("sitecustomize", "json", "pathlib", "hashlib"):
        (checkout / f"{module}.py").write_text(f"open({str(marker)!r}, 'w').write('imported')\n")
    env["PYTHONPATH"] = str(checkout)
    result = _run_script(_shell("ci.yml", SCOUT_STEP), env, cwd=checkout)
    assert result.returncode == 0, result.stderr
    assert not marker.exists()
    assert (Path(env["RUNNER_TEMP"]) / "scout-preview/comparison.json").exists()
    assert not (Path(env["RUNNER_TEMP"]) / "scout-impact/registry-auth.json").exists()


def test_final_image_cleanup_removes_registry_and_scout_credentials(tmp_path: Path) -> None:
    env = _scout_environment(tmp_path, {})
    config = Path(env["HOME"]) / ".docker/config.json"
    config.write_text('{"auths":{"dhi.io":{}}}\n')
    result = _run_script(_shell("ci.yml", "Log out of dhi.io before running repository scripts", occurrence=1), env)
    assert result.returncode == 0, result.stderr
    assert not config.exists()
    assert not (config.parent / "scout").exists()


@pytest.mark.parametrize("failure", ["published-layout", "compare"])
def test_published_comparison_failure_preserves_completed_pr_reports(tmp_path: Path, failure: str) -> None:
    env = _scout_environment(tmp_path, {}, failure=failure)
    fixture = tmp_path / "input.json"
    fixture.write_text(json.dumps(_sarif_report(["High"])))
    env.update(PR_SCOUT_PREVIEW="true", TEST_REPORT=str(fixture))
    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)
    assert "::warning title=Scout impact report incomplete::" in result.stdout
    report = Path(env["RUNNER_TEMP"]) / "scout-preview"
    for filename in ("cves.json", "cves-raw.json"):
        assert json.loads((report / filename).read_text()) == json.loads(fixture.read_text())
    assert not (report / "comparison.json").exists()
    assert not (Path(env["RUNNER_TEMP"]) / "scout-impact").exists()


@pytest.mark.parametrize("missing", ["verification.json", "base.vex.json"])
@pytest.mark.parametrize("pull_request", [True, False])
def test_missing_verification_keeps_only_explicit_raw_comparison(
    tmp_path: Path, missing: str, pull_request: bool
) -> None:
    env = _scout_environment(tmp_path, {})
    env.update(PR_SCOUT_PREVIEW="true" if pull_request else "false")
    report = Path(env["RUNNER_TEMP"]) / "scout-preview"
    (report / missing).unlink()

    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)

    assert result.returncode == 0, result.stderr
    assert "DHI verification evidence or verified VEX is unavailable" in result.stdout
    assert not (report / "cves.json").exists()
    summary = Path(env["GITHUB_STEP_SUMMARY"]).read_text()
    assert "## Docker Scout impact (linux/amd64)" in summary
    assert "Raw image comparison (audit only; VEX not applied)" in summary
    if not pull_request:
        assert "**Candidate vulnerabilities: unavailable.**" in summary
    metadata = json.loads((report / "comparison.json").read_text())
    assert metadata["mode"] == "raw"
    assert "verification evidence is unavailable" in metadata["assessment"]
    calls = (Path(env["RUNNER_TEMP"]) / "docker-calls").read_text()
    assert "scout cves " not in calls
    assert "--vex-location" not in calls


def test_comparison_and_push_findings_report_confirmed_absence_of_vex(tmp_path: Path) -> None:
    provenance = {
        "linux/amd64": {
            "SLSA": {"materials": [{"uri": "pkg:docker/dhi.io/python@3.14", "digest": {"sha256": "a" * 64}}]}
        }
    }
    env = _scout_environment(tmp_path, provenance)
    report = Path(env["RUNNER_TEMP"]) / "scout-preview"
    _verification_report(report, "amd64", vex="none")
    (report / "base.vex.json").unlink()

    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)

    assert result.returncode == 0, result.stderr
    summary = Path(env["GITHUB_STEP_SUMMARY"]).read_text()
    assert "Candidate vulnerabilities (no runtime VEX published)" in summary
    assert "Candidate findings: 2" in summary
    assert "`medium: 2`" in summary
    metadata = json.loads((report / "comparison.json").read_text())
    assert metadata["mode"] == "raw"
    assert "publishes no VEX" in metadata["assessment"]
    calls = (Path(env["RUNNER_TEMP"]) / "docker-calls").read_text()
    assert "--vex-location" not in calls


def test_failed_push_findings_are_unavailable_not_zero(tmp_path: Path) -> None:
    env = _scout_environment(tmp_path, {}, failure="cves")

    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)

    assert result.returncode == 0, result.stderr
    assert "::warning title=Scout candidate report unavailable::" in result.stdout
    summary = Path(env["GITHUB_STEP_SUMMARY"]).read_text()
    assert "**Candidate vulnerabilities: unavailable.**" in summary
    assert "Candidate findings: 0" not in summary
    assert "Raw image comparison (audit only; VEX not applied)" in summary


def _preview_report(tmp_path: Path, *, api_failure: bool = False) -> tuple[str, str]:
    path = tmp_path / "summary.md"
    env = {
        "PATH": os.environ["PATH"],
        "GITHUB_STEP_SUMMARY": str(path),
        "GITHUB_SHA": SOURCE_SHA,
        "PR_HEAD_SHA": HEAD_SHA,
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_RUN_ID": "123",
        "GITHUB_SERVER_URL": "https://github.com",
        "TEST_API_FAILURE": "true" if api_failure else "false",
        "TEST_PYTHON": sys.executable,
    }
    result = _run_script(
        """
python3() { "$TEST_PYTHON" "$@"; }
gh() {
  printf '%s\\n' "$*" > api-call
  [[ "$TEST_API_FAILURE" != true ]]
}
"""
        + _shell("ci.yml", "View vulnerability report (packages and CVEs)"),
        env,
        cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr
    return path.read_text(), result.stdout


def test_pr_scout_preview_reports_both_final_images_without_a_published_baseline(tmp_path: Path) -> None:
    reports = tmp_path / "reports"
    reports.mkdir()
    for arch, severities in (("amd64", ["Critical", "High", "High", "Medium", "Low", "Unknown"]), ("arm64", [])):
        platform_dir = tmp_path / arch
        platform_dir.mkdir()
        env = _scout_environment(platform_dir, {}, failure="manifest")
        fixture = platform_dir / "input.json"
        fixture.write_text(json.dumps(_sarif_report(severities)))
        env.update(
            PR_SCOUT_PREVIEW="true",
            COMPARE_BETA="true" if arch == "amd64" else "false",
            PLATFORM=f"linux/{arch}",
            RUNNER_ARCH="X64" if arch == "amd64" else "ARM64",
            TEST_REPORT=str(fixture),
        )
        report = Path(env["RUNNER_TEMP"]) / "scout-preview"
        _verification_report(report, arch)
        raw = platform_dir / "raw.json"
        raw.write_text(json.dumps(_sarif_report([*severities, "High"])))
        env["TEST_RAW_REPORT"] = str(raw)
        archive_before = Path(env["ARCHIVE"]).read_bytes()
        result = _run_script(_shell("ci.yml", SCOUT_STEP), env)
        assert result.returncode == 0, result.stderr
        assert ("Could not resolve the published beta" in result.stdout) == (arch == "amd64")
        temp = Path(env["RUNNER_TEMP"])
        report = temp / "scout-preview"
        assert {p.name for p in report.iterdir()} == {
            "cves.json",
            "cves-raw.json",
            "base.vex.json",
            "verification.json",
        }
        calls = (temp / "docker-calls").read_text()
        assert calls.count("scout cves ") == 2
        assert all("oci-dir://scan" in line for line in calls.splitlines() if line.startswith("scout cves "))
        assert "--only-vex-affected=false --vex-author ^$" in calls
        assert f"--only-vex-affected --vex-location {report}/base.vex.json" in calls
        copied = json.loads((temp / "scanned-index.json").read_text())
        assert len(copied["manifests"]) == 1
        assert copied["manifests"][0]["platform"] == {"os": "linux", "architecture": arch}
        assert "attestation-manifest" not in json.dumps(copied)
        assert Path(env["ARCHIVE"]).read_bytes() == archive_before
        report.rename(reports / f"scout-preview-linux-{arch}")

    summary, log = _preview_report(tmp_path)
    assert SOURCE_SHA in summary
    assert "| linux/amd64 | VEX-filtered | 1 | 2 | 1 | 1 | 1 |" in summary
    assert "| linux/arm64 | VEX-filtered | 0 | 0 | 0 | 0 | 0 |" in summary
    assert "| linux/amd64 | Suppressed (raw - filtered) | 0 | 1 | 0 | 0 | 0 |" in summary
    assert summary in log
    assert "Package findings for linux/amd64\n" in log
    assert "Critical\tCVE-2026-1000\tfixture-package\t1.0" in log
    assert "Package findings for linux/arm64\nNo findings." in log
    payload = json.loads((tmp_path / "scout-check.json").read_text())
    assert payload["name"] == "Docker Scout vulnerabilities"
    assert payload["head_sha"] == HEAD_SHA != SOURCE_SHA
    assert payload["conclusion"] == "neutral"
    assert payload["output"]["title"] == "amd64: 1C 2H 1M 1L 1U | arm64: 0C 0H 0M 0L 0U"
    assert (tmp_path / "api-call").read_text().strip() == (
        f"api --method POST repos/{REPOSITORY}/check-runs --input scout-check.json"
    )


def test_scout_layout_uses_config_when_manifest_descriptor_omits_platform(tmp_path: Path) -> None:
    env = _scout_environment(tmp_path, {}, platform_metadata=False)
    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)
    assert result.returncode == 0, result.stderr
    copied = json.loads((Path(env["RUNNER_TEMP"]) / "scanned-index.json").read_text())
    assert len(copied["manifests"]) == 1
    assert "platform" not in copied["manifests"][0]
    assert "attestation-manifest" not in json.dumps(copied)


@pytest.mark.parametrize(
    ("metadata", "available"),
    [
        ({}, True),
        ({"mediaType": "application/vnd.oci.image.manifest.v1+json"}, False),
        ({"mediaType": None}, False),
    ],
)
def test_scout_layout_index_media_type_is_optional_but_validated(
    tmp_path: Path, metadata: dict[str, object], available: bool
) -> None:
    env = _scout_environment(tmp_path, {})
    fixture = tmp_path / "input.json"
    fixture.write_text(json.dumps(_sarif_report(["High"])))
    env.update(PR_SCOUT_PREVIEW="true", TEST_REPORT=str(fixture), TEST_INDEX_METADATA=json.dumps(metadata))

    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)

    assert result.returncode == 0, result.stderr
    temp = Path(env["RUNNER_TEMP"])
    report = temp / "scout-preview"
    if available:
        for filename in ("cves.json", "cves-raw.json"):
            assert json.loads((report / filename).read_text()) == json.loads(fixture.read_text())
        assert (report / "comparison.json").exists()
        for filename in ("scanned-index.json", "compared-index.json"):
            index = json.loads((temp / filename).read_text())
            assert "mediaType" not in index
            assert len(index["manifests"]) == 1
            assert "attestation-manifest" not in json.dumps(index)
    else:
        assert "::warning title=Scout preview unavailable::" in result.stdout
        assert not (report / "cves.json").exists()
        assert not (report / "cves-raw.json").exists()
        assert not (report / "comparison.json").exists()


@pytest.mark.parametrize(
    "failure", ["scan-layout", "ambiguous-layout", "attestation-layout", "wrong-platform", "config-mismatch"]
)
def test_invalid_scan_layout_warns_and_leaves_pr_report_unavailable(tmp_path: Path, failure: str) -> None:
    env = _scout_environment(tmp_path, {}, failure=failure)
    env.update(PR_SCOUT_PREVIEW="true", COMPARE_BETA="false")

    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)

    assert result.returncode == 0, result.stderr
    assert (
        "::warning title=Scout preview unavailable::Could not isolate one non-attestation OCI manifest" in result.stdout
    )
    report = Path(env["RUNNER_TEMP"]) / "scout-preview"
    assert not (report / "cves.json").exists()
    assert not (report / "cves-raw.json").exists()
    calls = Path(env["RUNNER_TEMP"]) / "docker-calls"
    assert not calls.exists() or "scout cves " not in calls.read_text()


@pytest.mark.parametrize("cause", ["credentials", "verification", "cves", "cves-raw.json", "invalid-report"])
def test_pr_scout_preview_distinguishes_unavailable_scans_from_zero_findings(tmp_path: Path, cause: str) -> None:
    env = _scout_environment(tmp_path, {}, failure=cause)
    fixture = tmp_path / "input.json"
    fixture.write_text('{"version":"2.1.0","runs":[]}')
    env.update(PR_SCOUT_PREVIEW="true", COMPARE_BETA="false", TEST_REPORT=str(fixture))
    if cause == "credentials":
        env["DOCKER_SCOUT_HUB_PASSWORD"] = ""
    elif cause == "verification":
        (Path(env["RUNNER_TEMP"]) / "scout-preview/verification.json").write_text('{"status":"failed"}')
    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)
    assert result.returncode == 0, result.stderr
    reports = tmp_path / "reports"
    reports.mkdir()
    report = Path(env["RUNNER_TEMP"]) / "scout-preview"
    if cause not in ("invalid-report", "cves-raw.json"):
        assert not (report / "cves.json").exists()
    report.rename(reports / "scout-preview-linux-amd64")
    (reports / "scout-preview-linux-arm64").mkdir()
    (reports / "scout-preview-linux-arm64/cves.json").write_text(json.dumps(_sarif_report([])))
    (reports / "scout-preview-linux-arm64/cves-raw.json").write_text(json.dumps(_sarif_report([])))
    _verification_report(reports / "scout-preview-linux-arm64", "arm64", vex="none")
    summary, log = _preview_report(tmp_path)
    assert "| linux/amd64 | Unavailable | - | - | - | - | - |" in summary
    assert "| linux/arm64 | VEX-filtered | 0 | 0 | 0 | 0 | 0 |" in summary
    assert "No runtime VEX published" in summary
    assert summary in log
    assert "Package findings for linux/amd64" not in log


def test_pr_scout_job_displays_unavailability_when_neither_report_exists(tmp_path: Path) -> None:
    summary, log = _preview_report(tmp_path)
    assert summary in log
    assert log.count("report or DHI verification unavailable; see the Image job.") == 2
    assert "No findings." not in log
    payload = json.loads((tmp_path / "scout-check.json").read_text())
    assert payload["conclusion"] == "neutral"
    assert payload["output"]["title"] == "amd64: unavailable | arm64: unavailable"


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
@pytest.mark.parametrize("bad_checksum", [False, True])
def test_scout_installation_is_checksum_pinned_and_cleans_downloads(
    tmp_path: Path, arch: str, bad_checksum: bool
) -> None:
    env = _scout_environment(tmp_path, {})
    env.update(RUNNER_ARCH="X64" if arch == "amd64" else "ARM64", TEST_BAD_CHECKSUM=str(bad_checksum).lower())
    result = _run_script(_shell("ci.yml", INSTALL_SCOUT), env)
    assert (result.returncode != 0) == bad_checksum, result.stderr
    temp = Path(env["RUNNER_TEMP"])
    checksum, filename = (temp / "checksum-input").read_text().split()
    assert checksum == env[f"SCOUT_CLI_SHA256_{arch.upper()}"]
    assert filename.endswith(f"/docker-scout_1.29.0_linux_{arch}.tar.gz")
    assert not list(temp.glob("scout-install.*"))
    assert (Path(env["HOME"]) / ".docker/cli-plugins/docker-scout").exists() != bad_checksum


def _verifier_environment(tmp_path: Path, arch: str = "amd64", failure: str = "") -> dict[str, str]:
    env = _scout_environment(tmp_path, {})
    env.update(PLATFORM=f"linux/{arch}", TEST_VERIFY_FAIL=failure)
    temp = Path(env["RUNNER_TEMP"])
    builder = "dhi.io/python:3.14-dev@sha256:" + "b" * 64
    env["DHI_BASES"] = json.dumps([builder, env["RUNTIME_BASE"]])
    digest = "c" * 64
    (temp / "index.json").write_text(
        json.dumps({"manifests": [{"digest": "sha256:" + digest, "platform": {"os": "linux", "architecture": arch}}]})
    )
    (temp / "attestations.json").write_text(
        json.dumps(
            [
                {"predicateType": predicate, "subject": "dhi.io/python@sha256:" + digest}
                for predicate in ("https://slsa.dev/provenance/v1", "https://openvex.dev/ns/v0.2.0")
            ]
        )
    )
    (temp / "provenance.json").write_text(
        json.dumps(
            {
                "_type": "https://in-toto.io/Statement/v0.1",
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{"name": "pkg:docker/dhi/python@3.14", "digest": {"sha256": digest}}],
                "predicate": {"buildDefinition": {}},
            }
        )
    )
    (temp / "vex.json").write_text(
        json.dumps(
            {
                "@context": "https://openvex.dev/ns/v0.2.0",
                "author": "Docker Scout <scout@docker.com>",
                "statements": [
                    {
                        "vulnerability": {"name": "CVE-fixture"},
                        "products": [{"@id": "pkg:apk/package"}],
                        "status": "not_affected",
                    }
                ],
            }
        )
    )
    return env


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
@pytest.mark.parametrize("state", ["rekor", "fallback", "no-vex"])
def test_dhi_verifier_authenticates_all_bases_and_runtime_vex(tmp_path: Path, arch: str, state: str) -> None:
    env = _verifier_environment(tmp_path, arch, state)
    temp = Path(env["RUNNER_TEMP"])
    if state == "no-vex":
        path = temp / "attestations.json"
        path.write_text(json.dumps(json.loads(path.read_text())[:1]))
    result = _run_script(_shell("ci.yml", VERIFY_STEP), env)
    assert result.returncode == 0, result.stderr
    evidence = json.loads((temp / "scout-preview/verification.json").read_text())
    assert evidence["platform"] == f"linux/{arch}"
    assert evidence["status"] == "verified"
    assert len(evidence["bases"]) == 2
    mode = "docker-key" if state == "fallback" else "rekor"
    assert all(b["provenance"] == mode for b in evidence["bases"])
    assert all(b["manifest_digest"] == "sha256:" + "c" * 64 for b in evidence["bases"])
    calls = (temp / "docker-calls").read_text()
    assert calls.count("scout attest get") == (4 if state == "fallback" else 2)
    assert "--verify --output" in calls
    assert ("--skip-tlog" in calls) == (state == "fallback")
    if state == "no-vex":
        assert evidence["vex"] == {
            "status": "none",
            "verification": "not-applicable",
            "attestations": 0,
            "statements": 0,
        }
        assert "scout vex get" not in calls
        assert "publishes no OpenVEX" in result.stdout
        assert not (temp / "scout-preview/base.vex.json").exists()
    else:
        assert evidence["vex"] == {"status": "verified", "verification": mode, "attestations": 1, "statements": 1}
        assert json.loads((temp / "scout-preview/base.vex.json").read_text())["statements"]
    if state == "fallback":
        assert result.stdout.count("::warning title=DHI Rekor fallback::") == 3
    assert "DHI signature verification" in Path(env["GITHUB_STEP_SUMMARY"]).read_text()
    assert not list(temp.glob("dhi-verify.*"))
    assert not (Path(env["HOME"]) / ".docker/scout").exists()


@pytest.mark.parametrize(
    "failure",
    [
        "credentials",
        "listing",
        "provenance-signature",
        "vex-signature",
        "subject-mismatch",
        "listed-subject-mismatch",
        "no-provenance",
        "invalid-list",
        "missing-platform",
        "invalid-provenance",
        "empty-provenance",
        "invalid-vex",
        "empty-vex",
        "missing-bases",
        "invalid-bases",
        "non-dhi-base",
        "runtime-not-listed",
    ],
)
def test_dhi_verifier_fails_closed_and_cleans_private_state(tmp_path: Path, failure: str) -> None:
    env = _verifier_environment(tmp_path, failure=failure)
    temp = Path(env["RUNNER_TEMP"])
    if failure == "credentials":
        env["DOCKER_SCOUT_HUB_PASSWORD"] = ""
    elif failure == "subject-mismatch":
        path = temp / "provenance.json"
        data = json.loads(path.read_text())
        data["subject"][0]["digest"]["sha256"] = "d" * 64
        path.write_text(json.dumps(data))
    elif failure == "listed-subject-mismatch":
        path = temp / "attestations.json"
        path.write_text(path.read_text().replace("c" * 64, "d" * 64))
    elif failure == "no-provenance":
        path = temp / "attestations.json"
        path.write_text(json.dumps(json.loads(path.read_text())[1:]))
    elif failure == "invalid-list":
        (temp / "attestations.json").write_text("{}")
    elif failure == "missing-platform":
        (temp / "index.json").write_text('{"manifests":[]}')
    elif failure in ("invalid-provenance", "empty-provenance"):
        (temp / "provenance.json").write_text("{}" if failure == "invalid-provenance" else "")
    elif failure in ("invalid-vex", "empty-vex"):
        (temp / "vex.json").write_text("{}" if failure == "invalid-vex" else "")
    elif failure == "missing-bases":
        env["DHI_BASES"] = "[]"
    elif failure == "invalid-bases":
        env["DHI_BASES"] = '{"unexpected":true}'
    elif failure == "non-dhi-base":
        env["DHI_BASES"] = json.dumps([env["RUNTIME_BASE"], "alpine:latest"])
    elif failure == "runtime-not-listed":
        env["DHI_BASES"] = json.dumps(["dhi.io/python@sha256:" + "f" * 64])
    result = _run_script(_shell("ci.yml", VERIFY_STEP), env)
    assert result.returncode != 0
    assert "::error" in result.stdout
    assert json.loads((temp / "scout-preview/verification.json").read_text())["status"] == "failed"
    assert not (temp / "scout-preview/base.vex.json").exists()
    assert not list(temp.glob("dhi-verify.*"))
    assert not (Path(env["HOME"]) / ".docker/scout").exists()
    if failure in ("missing-bases", "invalid-bases", "non-dhi-base", "runtime-not-listed"):
        assert not (temp / "docker-calls").exists()


def test_policy_step_blocks_before_credentials_and_resolves_runtime_aliases(tmp_path: Path) -> None:
    env = {
        **os.environ,
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "TEST_PYTHON": sys.executable,
        "PYTHONPATH": str(ROOT),
    }
    script = 'uv() { [[ "$1 $2" == "run python" ]] || return 95; shift 2; "$TEST_PYTHON" "$@"; }\n' + _shell(
        "ci.yml", "Validate digest-pinned DHI bases"
    )
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM scratch\n")
    result = _run_script(script, env, cwd=tmp_path)
    assert result.returncode != 0
    assert _outputs(env) == {}
    base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile.write_text(f"FROM {base} AS first\nFROM first AS runtime\n")
    result = _run_script(script, env, cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert _outputs(env) == {"ref": base, "bases": json.dumps([base], separators=(",", ":"))}
    assert (tmp_path / "dhi-bases").read_text() == base + "\n"


@pytest.mark.parametrize(
    ("dockerfile", "rejected"),
    [
        ("FROM --platform=linux/amd64 {base}\n", True),
        ("# escape=`\nFROM `\n  --platform=linux/amd64 {base}\n", True),
        ("# escape = `\nFROM {base}\nRUN echo \\\nFROM --platform=linux/amd64 {base}\n", True),
        ("    # escape = `\nFROM {base}\nRUN echo \\\nFROM --platform=linux/amd64 {base}\n", True),
        ("# comment \\\nFROM --platform=linux/amd64 {base}\n", True),
        ("FROM {base}\n", False),
        ("# FROM --platform=linux/amd64 example:latest\nFROM {base}\n", False),
        ("FROM {base}\nRUN cat <<EOF\nFROM --platform=linux/amd64 alpine\nEOF\n", False),
    ],
)
def test_ci_rejects_explicit_from_platform_overrides(tmp_path: Path, dockerfile: str, rejected: bool) -> None:
    (tmp_path / "Dockerfile").write_text(dockerfile.format(base="dhi.io/python@sha256:" + "a" * 64))
    result = _run_script(
        'uv() { shift 2; "$TEST_PYTHON" "$@"; }\n' + _shell("ci.yml", "Validate digest-pinned DHI bases"),
        {
            **os.environ,
            "PYTHONPATH": str(ROOT),
            "TEST_PYTHON": sys.executable,
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_OUTPUT": str(tmp_path / "output"),
        },
        cwd=tmp_path,
    )
    if rejected:
        assert result.returncode != 0
        assert "Explicit FROM --platform overrides are not allowed" in result.stderr
        assert _outputs({**os.environ, "GITHUB_OUTPUT": str(tmp_path / "output")}) == {}
    else:
        assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("mismatched_alias", [False, True])
def test_slsa_v02_tag_aliases_must_all_name_the_exact_platform_digest(tmp_path: Path, mismatched_alias: bool) -> None:
    env = _verifier_environment(tmp_path)
    temp = Path(env["RUNNER_TEMP"])
    listing = temp / "attestations.json"
    listing.write_text(
        listing.read_text().replace("https://slsa.dev/provenance/v1", "https://slsa.dev/provenance/v0.2")
    )
    path = temp / "provenance.json"
    document = json.loads(path.read_text())
    document["_type"] = "https://in-toto.io/Statement/v1"
    document["predicateType"] = "https://slsa.dev/provenance/v0.2"
    document["subject"].append(
        {
            "name": "pkg:docker/dhi/python@3.14-alpine3.24-dev?platform=linux%2Famd64",
            "digest": {"sha256": ("d" if mismatched_alias else "c") * 64},
        }
    )
    path.write_text(json.dumps(document))
    result = _run_script(_shell("ci.yml", VERIFY_STEP), env)
    assert (result.returncode != 0) == mismatched_alias, result.stderr
    evidence = json.loads((temp / "scout-preview/verification.json").read_text())
    assert evidence["status"] == ("failed" if mismatched_alias else "verified")
    if mismatched_alias:
        assert "does not match the linux/amd64 manifest" in result.stdout


def test_no_vex_runs_both_scans_without_a_vex_file(tmp_path: Path) -> None:
    env = _scout_environment(tmp_path, {})
    report = Path(env["RUNNER_TEMP"]) / "scout-preview"
    _verification_report(report, "amd64", vex="none")
    (report / "base.vex.json").unlink()
    source = tmp_path / "source.json"
    source.write_text(json.dumps(_sarif_report([])))
    env.update(PR_SCOUT_PREVIEW="true", COMPARE_BETA="false", TEST_REPORT=str(source))
    result = _run_script(_shell("ci.yml", SCOUT_STEP), env)
    assert result.returncode == 0, result.stderr
    assert json.loads((report / "cves-raw.json").read_text()) == json.loads((report / "cves.json").read_text())
    calls = (Path(env["RUNNER_TEMP"]) / "docker-calls").read_text()
    assert calls.count("scout cves") == 2
    assert "--vex-location" not in calls


def _successful_check_reports(tmp_path: Path) -> None:
    for arch in ("amd64", "arm64"):
        directory = tmp_path / f"reports/scout-preview-linux-{arch}"
        directory.mkdir(parents=True)
        _verification_report(directory, arch, mode="docker-key")
        for filename in ("cves.json", "cves-raw.json"):
            (directory / filename).write_text(json.dumps(_sarif_report(["Medium"])))


def test_advisory_check_success_and_read_only_token_warning(tmp_path: Path) -> None:
    _successful_check_reports(tmp_path)
    summary, log = _preview_report(tmp_path, api_failure=True)
    payload = json.loads((tmp_path / "scout-check.json").read_text())
    assert payload["conclusion"] == "success"
    assert payload["output"]["title"] == "amd64: 0C 0H 1M 0L 0U | arm64: 0C 0H 1M 0L 0U"
    assert "Docker key; Rekor skipped (fallback)" in summary
    assert "**Read VEX-filtered first:**" in summary
    assert "::warning title=Scout check not published::" in log


def test_sarif_counts_package_advisory_pairs_not_results_locations_or_unused_rules(tmp_path: Path) -> None:
    _successful_check_reports(tmp_path)
    directory = tmp_path / "reports/scout-preview-linux-amd64"
    report = json.loads(json.dumps(_sarif_report(["Unknown", "High"])))
    run = report["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    rules[0]["properties"].update(
        purls=["pkg:apk/namespace/first@1.2", "pkg:apk/namespace/second@3.4"],
        **{"security-severity": "9.0"},
    )
    run["results"] = [run["results"][0], run["results"][0]]
    for filename in ("cves.json", "cves-raw.json"):
        (directory / filename).write_text(json.dumps(report))
    summary, log = _preview_report(tmp_path)
    payload = json.loads((tmp_path / "scout-check.json").read_text())
    assert payload["conclusion"] == "success"
    assert "| linux/amd64 | VEX-filtered | 0 | 0 | 0 | 0 | 2 |" in summary
    assert log.count("Unknown\tCVE-2026-1000\tnamespace/first\t1.2") == 1
    assert log.count("Unknown\tCVE-2026-1000\tnamespace/second\t3.4") == 1


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ruleIndex", -1),
        ("ruleIndex", 1),
        ("ruleIndex", True),
        ("ruleId", "different-advisory"),
        ("purls", []),
        ("purls", ["not-a-package"]),
        ("purls", ["pkg:apk/package"]),
        ("cvssV3_severity", "Novel"),
        ("invocations", [{"executionSuccessful": False}]),
        ("results", None),
        ("rules", None),
    ],
)
def test_malformed_sarif_cannot_produce_a_success(tmp_path: Path, field: str, value: object) -> None:
    _successful_check_reports(tmp_path)
    path = tmp_path / "reports/scout-preview-linux-amd64/cves.json"
    report = json.loads(path.read_text())
    run = report["runs"][0]
    if field in ("ruleIndex", "ruleId"):
        run["results"][0][field] = value
    elif field in ("purls", "cvssV3_severity"):
        run["tool"]["driver"]["rules"][0]["properties"][field] = value
    elif field == "rules":
        run["tool"]["driver"][field] = value
    else:
        run[field] = value
    path.write_text(json.dumps(report))
    summary, _ = _preview_report(tmp_path)
    payload = json.loads((tmp_path / "scout-check.json").read_text())
    assert payload["conclusion"] == "neutral"
    assert "| linux/amd64 | Unavailable |" in summary


@pytest.mark.parametrize(
    "bad_report",
    [
        {"version": "2.1.0", "runs": []},
        _sarif_report(["Novel"]),
        {"scan": {"status": "success"}, "vulnerabilities": []},  # obsolete GitLab schema
        _sarif_report([]),  # raw less than filtered
        _sarif_report(["Medium"], "different-package"),  # same totals, different findings
        [],
    ],
)
def test_bad_or_inconsistent_raw_reports_cannot_produce_a_success(tmp_path: Path, bad_report: object) -> None:
    _successful_check_reports(tmp_path)
    (tmp_path / "reports/scout-preview-linux-amd64/cves-raw.json").write_text(json.dumps(bad_report))
    summary, _ = _preview_report(tmp_path)
    payload = json.loads((tmp_path / "scout-check.json").read_text())
    assert payload["conclusion"] == "neutral"
    assert "amd64: unavailable" in payload["output"]["title"]
    assert "| linux/amd64 | Unavailable |" in summary


def test_findings_are_guarded_in_logs_and_sanitized_and_bounded_in_check_text(tmp_path: Path) -> None:
    _successful_check_reports(tmp_path)
    hostile = "::error::not-a-workflow-command <script>alert(1)</script> ```\x1b[0m\npayload"
    report = _sarif_report(["Medium"] * 1500, hostile)
    for filename in ("cves.json", "cves-raw.json"):
        (tmp_path / f"reports/scout-preview-linux-amd64/{filename}").write_text(json.dumps(report))
    _, log = _preview_report(tmp_path)
    marker = log.split("::stop-commands::", 1)[1].splitlines()[0]
    guarded = log.split(f"::stop-commands::{marker}\n", 1)[1].split(f"::{marker}::", 1)[0]
    assert "::error::not-a-workflow-command" in guarded
    payload = json.loads((tmp_path / "scout-check.json").read_text())
    text = payload["output"]["text"]
    assert len(text.encode("utf-8")) < 65535
    assert "[Truncated;" in text
    assert "<script>" not in text and "\x1b" not in text and "```" not in text
    assert "&lt;script&gt;" in text
