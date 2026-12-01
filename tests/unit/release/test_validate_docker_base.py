"""Unit tests for :mod:`scripts.validate_docker_base`."""

from __future__ import annotations

from io import StringIO
from pathlib import Path

import pytest

from scripts.validate_docker_base import DockerBaseError, get_runtime_base, main

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "runtime_base",
    [
        "dhi.io/python:3.14-alpine@sha256:" + "2" * 64,
        "dhi.io/python:3.14-debian13@sha256:" + "2" * 64,
        "dhi.io/python:3.15-debian14@sha256:" + "2" * 64,
        "python:3.14-slim",
        "registry.example.com/team/base:1.2",
    ],
)
def test_any_runtime_base_reference_is_returned_unchanged(runtime_base: str) -> None:
    """The base image can change: only the build, smoke tests and scans judge it, not its name."""
    dockerfile = f"FROM python:3.14-dev AS builder\nFROM {runtime_base} AS runtime\n"

    assert get_runtime_base(dockerfile) == runtime_base


@pytest.mark.parametrize(
    "dockerfile",
    [
        "FROM a:1 AS builder\nFROM b:2 AS runtime\n",
        "FROM a:1\nFROM b:2\n",
        "FROM a:1 AS builder\nFROM b:2 AS something-else\n",
        "# FROM c:3\nFROM a:1 AS builder\n  from --platform=$BUILDPLATFORM b:2 as final\n",
        "FROM a:1 AS builder\nFROM --platform=linux/amd64 b:2\nRUN python <<EOF\nfrom os import path\nEOF\n",
    ],
)
def test_runtime_base_is_the_final_from_instruction(dockerfile: str) -> None:
    """The last stage is what ``docker build`` produces, whatever it is called or how FROM is written."""
    assert get_runtime_base(dockerfile) == "b:2"


@pytest.mark.parametrize(
    "dockerfile",
    ["", "RUN true\n", "# FROM python:3.14\n", "FROM\nFROM --platform=linux/amd64\n"],
)
def test_dockerfile_without_a_build_stage_is_rejected(dockerfile: str) -> None:
    """With no usable FROM there is no runtime base to report."""
    with pytest.raises(DockerBaseError, match="no FROM instruction"):
        get_runtime_base(dockerfile)


def test_cli_reads_dockerfile_from_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Trusted promotion can read the source commit's Dockerfile via git-show stdin."""
    monkeypatch.setattr("sys.stdin", StringIO("FROM python:3.14-slim AS runtime\n"))

    assert main(["--stdin"]) == 0
    assert capsys.readouterr().out == "Runtime base: python:3.14-slim\n"


def test_cli_prints_only_the_runtime_base_with_platform_qualified_from(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CI captures the bare reference, so Docker FROM options and whitespace must not leak into it."""
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM --platform=$BUILDPLATFORM a:1 AS builder\n  FROM --platform=linux/amd64 b:2 AS runtime\n"
    )

    assert main(["--dockerfile", str(dockerfile), "--print-runtime-base"]) == 0
    assert capsys.readouterr().out == "b:2\n"


def test_cli_reports_a_missing_build_stage_as_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A Dockerfile with no FROM exits non-zero with a message on stderr only."""
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("RUN true\n")

    assert main(["--dockerfile", str(dockerfile)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "error: Dockerfile has no FROM instruction.\n"
