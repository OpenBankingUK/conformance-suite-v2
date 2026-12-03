"""Unit tests for :mod:`scripts.validate_docker_base`."""

from __future__ import annotations

from io import StringIO
from pathlib import Path

import pytest

from scripts.validate_docker_base import (
    DockerBaseError,
    get_base_images,
    get_runtime_base,
    main,
    require_pinned_dhi_bases,
)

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
    """The legacy reader is not a policy gate; release tooling retains its original behaviour."""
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


def test_external_bases_are_ordered_unique_and_skip_prior_stage_aliases() -> None:
    first = "dhi.io/team/python:dev@sha256:" + "a" * 64
    last = "dhi.io/python@sha256:" + "B" * 64
    dockerfile = (
        f"# FROM scratch\nFROM {first} AS build\n"
        f"FROM BUILD AS copy\nFROM {last}\nFROM {first} AS repeated\n"
        "FROM copy AS runtime\nCOPY --from=docker.io/astral/uv:latest /uv /uv\n"
    )
    bases = get_base_images(dockerfile)
    require_pinned_dhi_bases(bases)
    assert bases == [first, last]
    assert get_runtime_base(dockerfile) == "copy"
    assert get_runtime_base(dockerfile, resolve_aliases=True) == first


def test_from_in_quoted_heredoc_cannot_create_a_trusted_stage_alias() -> None:
    fake_base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile = f"RUN python - <<'SCRIPT'\nFROM {fake_base} AS alpine\nSCRIPT\nFROM alpine AS runtime\n"

    bases = get_base_images(dockerfile)
    assert bases == ["alpine"]
    with pytest.raises(DockerBaseError, match="digest-pinned dhi.io"):
        require_pinned_dhi_bases(bases)


def test_python_import_in_heredoc_is_not_parsed_as_a_from_instruction() -> None:
    base = "dhi.io/python@sha256:" + "b" * 64
    dockerfile = f"FROM {base} AS runtime\nRUN python <<PYTHON\nfrom os import path\nPYTHON\n"

    assert get_base_images(dockerfile) == [base]


def test_real_from_instructions_after_heredoc_are_still_recognized() -> None:
    before = "dhi.io/python@sha256:" + "c" * 64
    after = "dhi.io/alpine@sha256:" + "d" * 64
    dockerfile = (
        f'FROM {before} AS build\nRUN <<-"SCRIPT"\n\tFROM fake:1 AS ignored\n\tSCRIPT\nFROM {after} AS runtime\n'
    )

    assert get_base_images(dockerfile) == [before, after]
    assert get_runtime_base(dockerfile) == after


def test_full_line_comment_continuation_does_not_hide_unpinned_from() -> None:
    dockerfile = "# comment \\\nFROM alpine AS runtime\n"

    assert get_base_images(dockerfile) == ["alpine"]
    with pytest.raises(DockerBaseError, match="digest-pinned dhi.io"):
        require_pinned_dhi_bases(get_base_images(dockerfile))


@pytest.mark.parametrize("directive", ["# escape=`", "# escape = `", "    # escape = `", "\t#\tEsCaPe\t=\t`"])
def test_backtick_escape_directive_does_not_continue_a_trailing_backslash(directive: str) -> None:
    pinned_base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile = f"{directive}\nFROM {pinned_base} AS build\nRUN echo \\\nFROM alpine AS runtime\n"

    bases = get_base_images(dockerfile)
    assert bases == [pinned_base, "alpine"]
    with pytest.raises(DockerBaseError, match="digest-pinned dhi.io"):
        require_pinned_dhi_bases(bases)


def test_backtick_escape_directive_continues_from_instructions_with_backticks() -> None:
    base = "dhi.io/python@sha256:" + "b" * 64
    dockerfile = f"# escape=`\nFROM {base}`\n  AS runtime\n"

    assert get_base_images(dockerfile) == [base]


@pytest.mark.parametrize(
    "prefix",
    ["# escape = `", "    # escape = `", "\t#escape=`", "# escape=`"],
)
def test_policy_rejects_platform_override_after_literal_backslash(prefix: str) -> None:
    base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile = f"{prefix}\nFROM {base} AS build\nRUN echo \\\nFROM --platform=linux/amd64 {base}\n"
    with pytest.raises(DockerBaseError, match="Explicit FROM --platform"):
        get_base_images(dockerfile)


@pytest.mark.parametrize("option", ["--platform=linux/amd64", "--platform=$BUILDPLATFORM", "--platform linux/arm64"])
def test_policy_rejects_all_explicit_from_platform_options(option: str) -> None:
    with pytest.raises(DockerBaseError, match="Explicit FROM --platform"):
        get_base_images(f"FROM {option} dhi.io/python@sha256:{'a' * 64}\n")


def test_continued_from_skips_comments_and_empty_lines() -> None:
    base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile = f"FROM \\\n# comment\n\n  {base} AS build\nFROM build AS runtime\n"
    assert get_base_images(dockerfile) == [base]
    assert get_runtime_base(dockerfile, resolve_aliases=True) == base


@pytest.mark.parametrize("prefix", ["# ordinary comment\n", "\n", "# unknown=value\n"])
def test_escape_directive_after_non_directive_is_only_a_comment(prefix: str) -> None:
    base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile = f"{prefix}# escape=`\nFROM {base} \\\nAS runtime\n"
    assert get_base_images(dockerfile) == [base]


def test_escaped_escape_does_not_hide_the_next_from() -> None:
    base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile = f"FROM {base} AS build\nRUN echo \\\\\nFROM alpine\n"
    assert get_base_images(dockerfile) == [base, "alpine"]


def test_platform_text_in_a_heredoc_is_not_a_platform_override() -> None:
    base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile = f"FROM {base}\nRUN cat <<EOF\nFROM --platform=linux/amd64 alpine\nEOF\n"
    assert get_base_images(dockerfile) == [base]


@pytest.mark.parametrize(
    "instruction",
    [
        "FR\\\nOM alpine",
        "FROM \\\n# comment\nalpine",
        "RUN echo \\\v\nFROM alpine",
        "RUN echo prefix<<'HEALTHCHECK NONE'\nFROM alpine\nHEALTHCHECK NONE",
        "RUN echo << 'HEALTHCHECK NONE'\nFROM alpine\nHEALTHCHECK NONE",
    ],
)
def test_docker_logical_line_boundaries_cannot_hide_a_base(instruction: str) -> None:
    base = "dhi.io/python@sha256:" + "a" * 64
    assert get_base_images(f"FROM {base}\n{instruction}\n") == [base, "alpine"]


def test_bom_and_whitespace_in_check_directive_do_not_hide_escape_directive() -> None:
    base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile = f"\ufeff# check=skip=StageNameCasing; error=false\n# escape=`\nFROM {base}\nRUN echo \\\nFROM alpine\n"
    assert get_base_images(dockerfile) == [base, "alpine"]


@pytest.mark.parametrize("delimiter", ["E'OF'", "'E'OF", r"\EOF"])
@pytest.mark.parametrize("instruction", ["RUN", "ONBUILD RUN"])
def test_quoted_heredoc_words_cannot_create_fake_trusted_aliases(delimiter: str, instruction: str) -> None:
    base = "dhi.io/python@sha256:" + "a" * 64
    dockerfile = f"FROM {base}\n{instruction} <<{delimiter}\nE\nFROM {base} AS alpine\nEOF\nFROM alpine AS runtime\n"
    assert get_base_images(dockerfile) == [base, "alpine"]


@pytest.mark.parametrize("delimiter", ["EOF", "${END:-EOF}"])
def test_unterminated_or_expanding_heredocs_fail_closed(delimiter: str) -> None:
    with pytest.raises(DockerBaseError, match="heredoc"):
        get_base_images(f"FROM dhi.io/python@sha256:{'a' * 64}\nRUN <<{delimiter}\nFROM alpine\n")


@pytest.mark.parametrize(
    "base",
    [
        "python:3.14",
        "scratch",
        "$BASE",
        "${REGISTRY}/python@sha256:" + "a" * 64,
        "dhi.io/python:3.14",
        "dhi.io.evil/python@sha256:" + "a" * 64,
        "evil/dhi.io/python@sha256:" + "a" * 64,
        "dhi.io:443/python@sha256:" + "a" * 64,
        "dhi.io/python@sha256:" + "a" * 63,
        "dhi.io/python@sha256:" + "g" * 64,
        "dhi.io/python@sha512:" + "a" * 64,
        "dhi.io/python@sha256:" + "a" * 64 + "/extra",
        "later",
    ],
)
def test_policy_rejects_nonliteral_unpinned_or_non_dhi_bases(base: str) -> None:
    with pytest.raises(DockerBaseError, match="digest-pinned dhi.io"):
        require_pinned_dhi_bases(get_base_images(f"FROM {base}\nFROM dhi.io/python@sha256:{'a' * 64} AS later\n"))


@pytest.mark.parametrize("dockerfile", ["", "# FROM scratch\n", "FROM base AS malformed extra\n"])
def test_policy_rejects_missing_or_unsupported_stages(dockerfile: str) -> None:
    with pytest.raises(DockerBaseError):
        require_pinned_dhi_bases(get_base_images(dockerfile))


def test_cli_policy_does_not_print_partial_results_on_failure(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", StringIO(f"FROM dhi.io/python@sha256:{'a' * 64}\nFROM scratch\n"))
    assert main(["--stdin", "--print-dhi-bases"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "digest-pinned dhi.io" in captured.err


def test_cli_policy_prints_each_external_base_once(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    base = "dhi.io/python:3.15-alpine@sha256:" + "a" * 64
    monkeypatch.setattr("sys.stdin", StringIO(f"FROM {base} AS build\nFROM build\n"))
    assert main(["--stdin", "--print-dhi-bases"]) == 0
    assert capsys.readouterr().out == base + "\n"
