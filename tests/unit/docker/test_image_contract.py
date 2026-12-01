"""Regression coverage for the release's assessed distroless Docker runtime."""

import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.validate_docker_base import get_runtime_base

pytestmark = pytest.mark.unit


def test_release_image_uses_assessed_hardened_contract() -> None:
    """Preserve the non-root entrypoint and static assets; any base that builds and passes CI may supply them."""
    root = Path(__file__).resolve().parents[3]
    dockerfile = (root / "Dockerfile").read_text()
    assert "\nUSER 65532:65532\n" in dockerfile
    assert 'ENTRYPOINT ["python3", "/app/docker/entrypoint.py"]' in dockerfile
    assert 'CMD ["python3", "/app/docker/healthcheck.py"]' in dockerfile
    assert (root / "docker/entrypoint.py").is_file()
    assert "RUN .venv/bin/python manage.py collectstatic --noinput\n" in dockerfile


def test_dockerignore_excludes_local_only_artifacts() -> None:
    """Local configuration and generated artifacts must not enter the image."""
    root = Path(__file__).resolve().parents[3]
    ignored_paths = set((root / ".dockerignore").read_text().splitlines())
    assert {"local-config/", "out/", "ai/"} <= ignored_paths


def test_image_uses_matching_binary_wheel_runtime_without_extra_base_packages() -> None:
    """Keep a builder/runtime pair that installs locked binary wheels, whichever base images supply them."""
    root = Path(__file__).resolve().parents[3]
    dockerfile = (root / "Dockerfile").read_text()
    stages = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    assert [stage.rsplit(" AS ", 1)[1] for stage in stages] == ["builder", "runtime"]
    assert stages[-1] == f"FROM {get_runtime_base(dockerfile)} AS runtime"
    assert "uv sync --frozen --no-dev --no-install-project --no-build\n" in dockerfile
    assert "package-patch" not in dockerfile
    assert not (root / "docker/patch_base_packages.py").exists()
    runtime = dockerfile.split(" AS runtime\n", 1)[1]
    users = [line for line in runtime.splitlines() if line.startswith("USER ")]
    assert users
    assert users[-1] == "USER 65532:65532"


@pytest.mark.parametrize(
    "layout",
    ["expected", "missing-pip", "missing-metadata", "missing-bin", "missing-bin3", "duplicate-metadata", "unexpected"],
)
def test_system_pip_removal_fails_closed_on_layout_drift(tmp_path: Path, layout: str) -> None:
    """Execute the Debian base cleanup when the selected runtime includes system pip."""
    root = Path(__file__).resolve().parents[3]
    dockerfile = (root / "Dockerfile").read_text()
    run = next((line.removeprefix("RUN ") for line in dockerfile.splitlines() if line.startswith("RUN [")), None)
    if run is None:
        pytest.skip("The Alpine runtime ships without system pip.")
    command = json.loads(run)
    packages = tmp_path / "usr/lib/python3/dist-packages"
    packages.mkdir(parents=True)
    (packages / "unrelated").mkdir()
    if layout != "missing-pip":
        (packages / "pip/_vendor").mkdir(parents=True)
        (packages / "pip/_vendor/package.py").write_text("vendored")
    if layout != "missing-metadata":
        (packages / "pip-26.3.dist-info").mkdir()
    if layout == "duplicate-metadata":
        (packages / "pip-26.2.dist-info").mkdir()
    if layout == "unexpected":
        (packages / "pip-extra").mkdir()
    binaries = tmp_path / "usr/bin"
    binaries.mkdir(parents=True)
    for binary, missing in (("pip", "missing-bin"), ("pip3", "missing-bin3")):
        if layout != missing:
            (binaries / binary).write_text("unused pip")
    result = subprocess.run(  # noqa: S603 - repository-owned Dockerfile code, with paths redirected to tmp_path
        [sys.executable, "-c", command[2].replace("/usr/", f"{tmp_path}/usr/")],
        capture_output=True,
        text=True,
        check=False,
    )
    if layout == "expected":
        assert result.returncode == 0, result.stderr
        assert not list(packages.glob("pip*"))
        assert not list(binaries.iterdir())
        assert (packages / "unrelated").is_dir()
    else:
        assert result.returncode != 0
        assert result.stderr


def test_runtime_smoke_check_is_valid_exec_form_python() -> None:
    """The shell must preserve the Python checks passed to the distroless image."""
    root = Path(__file__).resolve().parents[3]
    smoke = (root / "scripts/docker_smoke_test.sh").read_text()
    start = 'echo "==> Checking pip absence and that the locked native wheels load on the runtime libc"\n'
    check = smoke.split(start, 1)[1].split('echo "==> Creating persistent volume', 1)[0]
    tokens = shlex.split(check)
    code = tokens[tokens.index("-c") + 1]
    compile(code, "runtime-smoke-check", "exec")
    # A base-image change must never need a script change, so no check may depend on the distribution.
    for distribution_specific in ("alpine", "debian", "dpkg", "/lib/apk", "VERSION_ID", "manylinux", "musllinux"):
        assert distribution_specific.casefold() not in code.casefold()
