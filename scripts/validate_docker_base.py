"""Read the runtime base image from a Dockerfile.

The runtime base is the image named by the final ``FROM`` instruction, which is
the image ``docker build`` produces. CI reads it to report it and to compare it
with the published image. It is deliberately not checked against an allow-list:
a base image is accepted because the image builds, starts, passes the smoke
tests and clears the external security scans, so its registry, repository, tag,
distribution or digest can change without editing this module.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_FROM_PATTERN = re.compile(r"^\s*FROM\s+(.+?)\s*$", re.IGNORECASE)


class DockerBaseError(ValueError):
    """Raised when no runtime base image can be read from a Dockerfile."""


def get_runtime_base(dockerfile: str) -> str:
    """Return the base image reference of the final ``FROM`` instruction.

    The reference is returned exactly as written, so it may be an unpinned tag,
    a digest-pinned reference or an unexpanded build argument.

    Args:
        dockerfile: Complete Dockerfile contents.

    Returns:
        The base image reference of the final build stage.

    Raises:
        DockerBaseError: If the Dockerfile has no ``FROM`` instruction.
    """
    runtime_base: str | None = None
    for line in dockerfile.splitlines():
        if line.lstrip().startswith("#"):
            continue
        match = _FROM_PATTERN.match(line)
        if match is None:
            continue
        tokens = match.group(1).split()
        if tokens and tokens[0].casefold().startswith("--platform="):
            tokens.pop(0)
        # Only ``FROM image`` and ``FROM image AS name`` start a stage. Other
        # shapes, such as a lower-case ``from x import y`` inside a heredoc, do not.
        if len(tokens) == 1 or (len(tokens) == 3 and tokens[1].casefold() == "as"):
            runtime_base = tokens[0]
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
    parser.add_argument(
        "--print-runtime-base",
        action="store_true",
        help="Print only the final runtime image reference.",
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
