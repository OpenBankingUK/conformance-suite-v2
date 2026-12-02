"""Read Dockerfile bases and enforce CI's digest-pinned Docker Hardened Image policy.

The default and ``--print-runtime-base`` modes remain permissive readers for
release tooling. ``--print-dhi-bases`` validates every external FROM base, not
COPY --from images, without restricting DHI tags, distributions or digests.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterator
from pathlib import Path

_FROM_PATTERN = re.compile(r"^\s*FROM\s+(.+?)\s*$", re.IGNORECASE)
_INSTRUCTION_PATTERN = re.compile(r"^\s*(RUN|COPY|ADD)\b", re.IGNORECASE)
_PARSER_DIRECTIVE_PATTERN = re.compile(r"^#\s*[a-zA-Z][a-zA-Z0-9]*\s*=\s*[^\s]+\s*$")
_ESCAPE_DIRECTIVE_PATTERN = re.compile(r"^#\s*escape\s*=\s*([^\s]+)\s*$", re.IGNORECASE)
_DHI_PATTERN = re.compile(
    r"dhi\.io/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
    r"(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"
    r"(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127})?@sha256:[a-fA-F0-9]{64}"
)


def _heredoc_markers(instruction: str) -> list[tuple[str, bool]]:
    """Return Dockerfile heredoc delimiters declared by an instruction."""
    markers: list[tuple[str, bool]] = []
    quote: str | None = None
    escaped = False
    index = 0
    while index < len(instruction):
        char = instruction[index]
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote is not None:
            if char == quote:
                quote = None
        elif char in {"'", '"'}:
            quote = char
        elif char == "#" and (index == 0 or instruction[index - 1].isspace()):
            break
        elif instruction.startswith("<<", index) and not instruction.startswith("<<<", index):
            index += 2
            strip_tabs = index < len(instruction) and instruction[index] == "-"
            if strip_tabs:
                index += 1
            while index < len(instruction) and instruction[index].isspace():
                index += 1
            if index >= len(instruction):
                break
            delimiter_quote = instruction[index] if instruction[index] in {"'", '"'} else None
            if delimiter_quote is not None:
                index += 1
                end = instruction.find(delimiter_quote, index)
                if end < 0:
                    break
                delimiter = instruction[index:end]
                index = end + 1
            else:
                start = index
                while index < len(instruction) and not instruction[index].isspace():
                    index += 1
                delimiter = instruction[start:index]
            if delimiter:
                markers.append((delimiter, strip_tabs))
            continue
        index += 1
    return markers


def _instruction_lines(dockerfile: str) -> Iterator[str]:
    """Yield Dockerfile instructions while omitting heredoc bodies."""
    lines = dockerfile.splitlines()
    escape_character = "\\"
    for line in lines:
        if _PARSER_DIRECTIVE_PATTERN.fullmatch(line) is not None:
            escape_directive = _ESCAPE_DIRECTIVE_PATTERN.fullmatch(line)
            if escape_directive is not None and escape_directive.group(1) in {"\\", "`"}:
                escape_character = escape_directive.group(1)
            continue
        break

    index = 0
    while index < len(lines):
        if not lines[index].strip() or lines[index].lstrip().startswith("#"):
            yield lines[index]
            index += 1
            continue
        parts = [lines[index]]
        index += 1
        while parts[-1].rstrip().endswith(escape_character) and index < len(lines):
            parts[-1] = parts[-1].rstrip()[:-1]
            parts.append(lines[index])
            index += 1
        instruction = " ".join(parts)
        yield instruction

        if _INSTRUCTION_PATTERN.match(instruction) is None:
            continue
        for delimiter, strip_tabs in _heredoc_markers(instruction):
            while index < len(lines):
                body_line = lines[index]
                index += 1
                terminator = body_line.lstrip("\t") if strip_tabs else body_line
                if terminator == delimiter:
                    break


class DockerBaseError(ValueError):
    """Raised when Dockerfile bases cannot be read or violate the DHI policy."""


def _stages(dockerfile: str, *, strict: bool = False) -> Iterator[tuple[str, str | None]]:
    for line in _instruction_lines(dockerfile):
        if line.lstrip().startswith("#"):
            continue
        match = _FROM_PATTERN.match(line)
        if match is None:
            continue
        tokens = match.group(1).split()
        if tokens and tokens[0].casefold().startswith("--platform="):
            tokens.pop(0)
        if len(tokens) == 1:
            yield tokens[0], None
        elif len(tokens) == 3 and tokens[1].casefold() == "as":
            yield tokens[0], tokens[2]
        elif strict:
            raise DockerBaseError("Unsupported FROM instruction.")


def _external_stages(dockerfile: str) -> list[str]:
    aliases: dict[str, str] = {}
    bases = []
    for base, alias in _stages(dockerfile, strict=True):
        base = aliases.get(base.casefold(), base)
        bases.append(base)
        if alias is not None:
            aliases[alias.casefold()] = base
    if not bases:
        raise DockerBaseError("Dockerfile has no FROM instruction.")
    return bases


def get_base_images(dockerfile: str) -> list[str]:
    """Return unique external FROM bases in stage order, resolving prior aliases."""
    return list(dict.fromkeys(_external_stages(dockerfile)))


def require_pinned_dhi_bases(bases: list[str]) -> None:
    """Require literal dhi.io references pinned to SHA-256, with an optional tag."""
    if not bases:
        raise DockerBaseError("Dockerfile has no FROM instruction.")
    for base in bases:
        if _DHI_PATTERN.fullmatch(base) is None:
            raise DockerBaseError(f"Every FROM base must be a digest-pinned dhi.io image: {base!r}.")


def get_runtime_base(dockerfile: str, *, resolve_aliases: bool = False) -> str:
    """Return the base image reference of the final ``FROM`` instruction.

    The reference is returned exactly as written, so it may be an unpinned tag,
    a digest-pinned reference or an unexpanded build argument.

    Args:
        dockerfile: Complete Dockerfile contents.
        resolve_aliases: Resolve prior stage aliases for CI attestation verification.

    Returns:
        The base image reference of the final build stage.

    Raises:
        DockerBaseError: If the Dockerfile has no ``FROM`` instruction.
    """
    if resolve_aliases:
        return _external_stages(dockerfile)[-1]
    runtime_base: str | None = None
    for base, _ in _stages(dockerfile):
        runtime_base = base
    if runtime_base is None:
        raise DockerBaseError("Dockerfile has no FROM instruction.")
    return runtime_base


def _parse_args(argv: list[str]) -> argparse.Namespace:
    """Parse command-line arguments for the runtime base reader.

    Args:
        argv: Argument vector excluding the program name.

    Returns:
        Parsed arguments.
    """
    parser = argparse.ArgumentParser(description="Print the base image of a Dockerfile's final build stage.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--dockerfile", type=Path, default=Path("Dockerfile"))
    source.add_argument("--stdin", action="store_true", help="Read Dockerfile contents from standard input.")
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--print-runtime-base",
        action="store_true",
        help="Print only the final runtime image reference.",
    )
    output.add_argument(
        "--print-dhi-bases",
        action="store_true",
        help="Require digest-pinned dhi.io FROM bases and print each external base once.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Read the runtime base and print a useful failure message.

    Args:
        argv: Argument vector excluding the program name. Defaults to
            ``sys.argv[1:]``.

    Returns:
        Process exit code: ``0`` on success, ``1`` if no base can be read.
    """
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    try:
        contents = sys.stdin.read() if args.stdin else args.dockerfile.read_text(encoding="utf-8")
        if args.print_dhi_bases:
            bases = get_base_images(contents)
            require_pinned_dhi_bases(bases)
            sys.stdout.write("\n".join(bases) + "\n")
            return 0
        runtime_base = get_runtime_base(contents)
    except (DockerBaseError, OSError) as error:
        sys.stderr.write(f"error: {error}\n")
        return 1

    if args.print_runtime_base:
        sys.stdout.write(f"{runtime_base}\n")
    else:
        sys.stdout.write(f"Runtime base: {runtime_base}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
