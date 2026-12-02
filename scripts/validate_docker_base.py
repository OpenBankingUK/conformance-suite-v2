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
_DHI_PATTERN = re.compile(
    r"dhi\.io/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
    r"(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*"
    r"(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127})?@sha256:[a-fA-F0-9]{64}"
)


class DockerBaseError(ValueError):
    """Raised when Dockerfile bases cannot be read or violate the DHI policy."""


def _stages(dockerfile: str, *, strict: bool = False) -> Iterator[tuple[str, str | None]]:
    for line in dockerfile.splitlines():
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
