#!/usr/bin/env python3
"""Verify that one Docker save archive contains a reviewed amd64 config."""

from __future__ import annotations

import hashlib
import json
import re
import sys
import tarfile

_DIGEST = re.compile(r"^sha256:([0-9a-f]{64})$")
_CLASSIC_CONFIG = re.compile(r"^([0-9a-f]{64})\.json$")
_BLOB_CONFIG = re.compile(r"^blobs/sha256/([0-9a-f]{64})$")
_MANIFEST_LIMIT = 1024 * 1024
_CONFIG_LIMIT = 16 * 1024 * 1024


class InvalidArchive(ValueError):
    """Raised when an archive cannot prove the reviewed image config."""


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise InvalidArchive(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> object:
    raise InvalidArchive(f"non-finite JSON value: {value}")


def _read_json(data: bytes, description: str) -> object:
    try:
        return json.loads(
            data,
            object_pairs_hook=_json_object,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InvalidArchive(f"malformed {description} JSON") from error


def _canonical_path(name: str, *, directory: bool = False) -> str | None:
    """Validate raw components before returning one canonical archive key."""
    if not name or name.startswith("/") or "\\" in name:
        return None
    if name.endswith("/"):
        if not directory or name.endswith("//"):
            return None
        name = name[:-1]
    components = name.split("/")
    if any(component in ("", ".", "..") for component in components):
        return None
    return "/".join(components)


def _regular_bytes(archive: tarfile.TarFile, member: tarfile.TarInfo, limit: int) -> bytes:
    if not member.isfile() or member.size < 0 or member.size > limit:
        raise InvalidArchive(f"invalid archive member: {member.name}")
    stream = archive.extractfile(member)
    if stream is None:
        raise InvalidArchive(f"unreadable archive member: {member.name}")
    data = stream.read(limit + 1)
    if len(data) != member.size or len(data) > limit:
        raise InvalidArchive(f"invalid archive member size: {member.name}")
    return data


def verify(path: str, expected: str) -> None:
    """Require the archive's sole config reference and bytes to match expected."""
    match = _DIGEST.fullmatch(expected)
    if match is None:
        raise InvalidArchive("reviewed config ID must be a canonical sha256 digest")
    expected_hex = match.group(1)
    try:
        with tarfile.open(path, mode="r:*") as archive:
            members: dict[str, tarfile.TarInfo] = {}
            for member in archive.getmembers():
                canonical_name = _canonical_path(member.name, directory=member.isdir())
                if canonical_name is None or canonical_name in members:
                    raise InvalidArchive("archive contains duplicate or unsafe member names")
                if not (member.isfile() or member.isdir()):
                    raise InvalidArchive(f"unsupported archive member: {member.name}")
                members[canonical_name] = member

            manifest_member = members.get("manifest.json")
            if manifest_member is None:
                raise InvalidArchive("archive must contain exactly one manifest.json")
            manifest = _read_json(
                _regular_bytes(archive, manifest_member, _MANIFEST_LIMIT), "manifest"
            )
            if not isinstance(manifest, list) or len(manifest) != 1:
                raise InvalidArchive("manifest must contain exactly one image entry")
            entry = manifest[0]
            if not isinstance(entry, dict) or set(entry) != {
                "Config",
                "RepoTags",
                "Layers",
            }:
                raise InvalidArchive("manifest image entry is malformed")
            config_name = entry["Config"]
            if not isinstance(config_name, str):
                raise InvalidArchive("manifest Config reference is malformed")
            config_match = _CLASSIC_CONFIG.fullmatch(config_name)
            if config_match is None:
                config_match = _BLOB_CONFIG.fullmatch(config_name)
            if config_match is None or config_match.group(1) != expected_hex:
                raise InvalidArchive("manifest Config does not match reviewed config ID")
            repo_tags = entry["RepoTags"]
            if repo_tags is not None and (
                not isinstance(repo_tags, list)
                or not all(isinstance(tag, str) for tag in repo_tags)
            ):
                raise InvalidArchive("manifest RepoTags are malformed")
            if (
                not isinstance(entry["Layers"], list)
                or not entry["Layers"]
                or not all(
                    isinstance(layer, str) and _canonical_path(layer) is not None
                    for layer in entry["Layers"]
                )
            ):
                raise InvalidArchive("manifest Layers are malformed")

            config_member = members.get(config_name)
            if config_member is None:
                raise InvalidArchive("referenced config is missing from archive")
            config_bytes = _regular_bytes(archive, config_member, _CONFIG_LIMIT)
            if hashlib.sha256(config_bytes).hexdigest() != expected_hex:
                raise InvalidArchive("config bytes do not match reviewed config ID")
            config = _read_json(config_bytes, "config")
            if (
                not isinstance(config, dict)
                or config.get("architecture") != "amd64"
                or config.get("os") != "linux"
            ):
                raise InvalidArchive("image config platform is not linux/amd64")
    except (OSError, tarfile.TarError) as error:
        raise InvalidArchive("Docker image archive is malformed") from error


def main() -> int:
    """Verify one archive path against one reviewed config ID."""
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} ARCHIVE REVIEWED_CONFIG_ID", file=sys.stderr)
        return 2
    try:
        verify(sys.argv[1], sys.argv[2])
    except InvalidArchive as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
