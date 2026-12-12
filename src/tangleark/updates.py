"""Bounded update discovery against the official Kiwix OPDS catalog."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import urlencode, urlsplit
from urllib.request import Request
from xml.etree import ElementTree

from tangleark.library import LibraryError, inventory
from tangleark.network import (
    KIWIX_OPDS_ORIGINS,
    NetworkPolicyError,
    open_reviewed_url,
)
from tangleark.registry import (
    RegistryError,
    load_and_validate_registry,
    normalize_collection_identity,
    structured_version,
)

_ATOM = "{http://www.w3.org/2005/Atom}"
_MAX_CATALOG_BYTES = 1_048_576
_VERSION = re.compile(r"^[0-9]{4}-(?:0[1-9]|1[0-2])(?:[a-z])?$")
_FORBIDDEN_XML_MARKERS = ("<!DOCTYPE", "<!ENTITY")


class UpdateDiscoveryError(RuntimeError):
    """Raised when a remote catalog cannot safely prove an update candidate."""


@dataclass(frozen=True)
class UpdateCandidate:
    """A newer archive identity and size proven by a bounded official catalog entry."""

    collection_id: str
    version: str
    size_bytes: int
    issued_at: str


def discover_updates(
    registry_path: Path,
    *,
    archive_root: Path | None = None,
    timeout: float = 15.0,
    opener: Callable[..., Any] | None = None,
) -> list[UpdateCandidate]:
    """Return candidates strictly newer than each newest verified local snapshot."""
    try:
        registry = load_and_validate_registry(registry_path)
    except RegistryError as error:
        raise UpdateDiscoveryError(str(error)) from error
    installed_by_identity: dict[str, list[str]] = {}
    if archive_root is not None:
        try:
            for snapshot in inventory(archive_root):
                identity = normalize_collection_identity(snapshot.collection_id)
                installed_by_identity.setdefault(identity, []).append(snapshot.version)
        except LibraryError as error:
            raise UpdateDiscoveryError(str(error)) from error
    candidates: list[UpdateCandidate] = []
    for collection in registry["collections"]:
        if not collection["enabled"]:
            continue
        identities = {
            normalize_collection_identity(collection["id"]),
            normalize_collection_identity(collection["identity"]),
        }
        installed_versions = [
            version
            for identity in identities
            for version in installed_by_identity.get(identity, [])
        ]
        current_version = (
            max(installed_versions, key=structured_version)
            if installed_versions
            else collection["version"]
        )
        candidate = discover_collection_update(
            collection,
            current_version=current_version,
            timeout=timeout,
            opener=opener,
        )
        if candidate is not None:
            candidates.append(candidate)
    return candidates


def discover_collection_update(
    collection: dict[str, Any],
    *,
    current_version: str | None = None,
    timeout: float = 15.0,
    opener: Callable[..., Any] | None = None,
) -> UpdateCandidate | None:
    """Query one exact OPDS book name and accept only its matching flavour and filename."""
    if timeout <= 0:
        raise UpdateDiscoveryError("update discovery timeout must be positive")
    discovery = collection["source"]["discovery"]
    endpoint = discovery["endpoint"]
    query = urlencode({"name": discovery["name"], "count": -1})
    request_url = f"{endpoint}?{query}"
    request = Request(
        request_url,
        headers={"Accept": "application/atom+xml", "User-Agent": "TangleArk/0.1"},
    )
    try:
        with open_reviewed_url(
            request,
            timeout=timeout,
            allowed_origins=KIWIX_OPDS_ORIGINS,
            opener=opener,
        ) as response:
            final_url = response.geturl()
            if _origin_and_path(final_url) != _origin_and_path(endpoint):
                raise UpdateDiscoveryError("Kiwix catalog redirected outside its pinned endpoint")
            body = _read_bounded(response)
    except UpdateDiscoveryError:
        raise
    except (NetworkPolicyError, OSError) as error:
        raise UpdateDiscoveryError(f"cannot query Kiwix update catalog: {error}") from error

    text = _decode_xml(body)
    try:
        root = ElementTree.fromstring(text)
    except (ElementTree.ParseError, ValueError) as error:
        raise UpdateDiscoveryError("Kiwix update catalog returned malformed XML") from error

    matches: list[UpdateCandidate] = []
    expected_filename_prefix = f"{collection['identity']}_"
    for entry in root.findall(f"{_ATOM}entry"):
        name = entry.findtext(f"{_ATOM}name")
        flavour = entry.findtext(f"{_ATOM}flavour")
        if name != discovery["name"] or flavour != discovery["flavour"]:
            continue
        issued = entry.findtext("{http://purl.org/dc/terms/}issued") or ""
        for link in entry.findall(f"{_ATOM}link"):
            if link.get("rel") != "http://opds-spec.org/acquisition/open-access":
                continue
            if link.get("type") != "application/x-zim":
                continue
            href = link.get("href", "")
            filename = Path(urlsplit(href).path).name
            suffix = ".zim.meta4"
            if not filename.startswith(expected_filename_prefix) or not filename.endswith(suffix):
                continue
            version = filename[len(expected_filename_prefix) : -len(suffix)]
            try:
                size_bytes = int(link.get("length", ""))
            except ValueError:
                continue
            if not _VERSION.fullmatch(version) or size_bytes <= 0:
                continue
            matches.append(
                UpdateCandidate(
                    collection_id=collection["id"],
                    version=version,
                    size_bytes=size_bytes,
                    issued_at=issued,
                )
            )

    if not matches:
        raise UpdateDiscoveryError(
            f"Kiwix catalog did not contain the exact {collection['id']!r} archive"
        )
    newest = max(matches, key=lambda item: structured_version(item.version))
    baseline = current_version or collection["version"]
    return newest if structured_version(newest.version) > structured_version(baseline) else None


def _read_bounded(response: BinaryIO) -> bytes:
    """Read at most the catalog limit plus one sentinel byte."""
    content_length = getattr(response, "headers", {}).get("Content-Length")
    if content_length:
        try:
            if int(content_length) > _MAX_CATALOG_BYTES:
                raise UpdateDiscoveryError("Kiwix update catalog response is too large")
        except ValueError as error:
            raise UpdateDiscoveryError(
                "Kiwix update catalog has an invalid Content-Length"
            ) from error
    body = response.read(_MAX_CATALOG_BYTES + 1)
    if len(body) > _MAX_CATALOG_BYTES:
        raise UpdateDiscoveryError("Kiwix update catalog response is too large")
    return body


def _decode_xml(body: bytes) -> str:
    """Decode only UTF-8/UTF-16 XML and reject DTD syntax before parsing."""
    if body.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    elif body.startswith(b"\x00<"):
        encoding = "utf-16-be"
    elif body.startswith(b"<\x00"):
        encoding = "utf-16-le"
    else:
        encoding = "utf-8-sig"
    try:
        text = body.decode(encoding)
    except UnicodeDecodeError as error:
        raise UpdateDiscoveryError("Kiwix update catalog has an unsupported encoding") from error
    upper = text.upper()
    if any(marker in upper for marker in _FORBIDDEN_XML_MARKERS):
        raise UpdateDiscoveryError("Kiwix update catalog must not contain DTD or entities")
    return text


def _origin_and_path(url: str) -> tuple[str, str | None, int | None, str]:
    """Normalize a URL to the fields that are pinned across redirects."""
    parsed = urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise UpdateDiscoveryError("Kiwix catalog returned an invalid redirect URL") from error
    return parsed.scheme, parsed.hostname, port, parsed.path
