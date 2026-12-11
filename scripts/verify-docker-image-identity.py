#!/usr/bin/env python3
"""Verify Docker inspect RepoDigests against one reviewed immutable identity."""

from __future__ import annotations

import json
import re
import sys

_COMPONENT = r"[a-z0-9]+(?:[._-][a-z0-9]+)*"
_REPOSITORY = rf"{_COMPONENT}(?:/{_COMPONENT})*"
_TAG = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"
_DIGEST = r"sha256:[0-9a-f]{64}"
_EXPECTED = re.compile(rf"^(?P<repository>{_REPOSITORY}):(?P<tag>{_TAG})@(?P<digest>{_DIGEST})$")
_REPO_DIGEST = re.compile(rf"^(?P<repository>{_REPOSITORY})@(?P<digest>{_DIGEST})$")


def _docker_hub_equivalent(expected: str, observed: str) -> bool:
    """Accept only Docker Hub's documented fully-qualified/short spelling pairs."""
    if expected == observed:
        return True
    for qualified, short in ((expected, observed), (observed, expected)):
        if not qualified.startswith("docker.io/"):
            continue
        remainder = qualified.removeprefix("docker.io/")
        if remainder.startswith("library/") and remainder.count("/") == 1:
            if short == remainder.removeprefix("library/"):
                return True
        elif remainder.count("/") == 1 and short == remainder:
            namespace = remainder.split("/", 1)[0]
            if namespace != "localhost" and "." not in namespace and ":" not in namespace:
                return True
    return False


def verify(expected: str, values: object) -> bool:
    """Return whether strict RepoDigests contain the reviewed repository and digest."""
    expected_match = _EXPECTED.fullmatch(expected)
    if expected_match is None or not isinstance(values, list) or not values:
        return False
    parsed: list[re.Match[str]] = []
    for value in values:
        if not isinstance(value, str) or (match := _REPO_DIGEST.fullmatch(value)) is None:
            return False
        parsed.append(match)
    return any(
        match["digest"] == expected_match["digest"]
        and _docker_hub_equivalent(expected_match["repository"], match["repository"])
        for match in parsed
    )


def main() -> int:
    """Read Docker inspect output from stdin and verify the requested identity."""
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} REVIEWED_TAG_AT_DIGEST", file=sys.stderr)
        return 2
    try:
        values = json.load(sys.stdin)
    except (UnicodeDecodeError, json.JSONDecodeError):
        print("Docker RepoDigests are malformed", file=sys.stderr)
        return 1
    if not verify(sys.argv[1], values):
        print("pulled image does not retain its exact digest identity", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
