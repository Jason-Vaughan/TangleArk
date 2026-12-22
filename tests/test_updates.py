"""Tests for bounded official-catalog update discovery."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

import tangleark.updates as updates_module
from tangleark.registry import load_and_validate_registry
from tangleark.updates import UpdateDiscoveryError, discover_collection_update, discover_updates

ROOT = Path(__file__).parents[1]


class _Response(BytesIO):
    """Small context-managed urllib response double."""

    def __init__(self, body: bytes, url: str, *, content_length: str | None = None) -> None:
        super().__init__(body)
        self._url = url
        self.headers = {} if content_length is None else {"Content-Length": content_length}

    def geturl(self) -> str:
        """Return the final response URL."""
        return self._url

    def __enter__(self) -> _Response:
        """Enter without closing before the caller reads."""
        return self

    def __exit__(self, *args: object) -> None:
        """Close the response buffer."""
        self.close()


def _feed(
    *,
    version: str = "2026-11",
    flavour: str = "maxi",
    size: int = 128_000,
    name: str = "wikipedia_en_all",
    identity: str | None = None,
) -> bytes:
    artifact_identity = identity or f"{name}_{flavour}".rstrip("_")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:dc="http://purl.org/dc/terms/">
  <entry><id>urn:uuid:test</id><name>{name}</name><flavour>{flavour}</flavour>
    <dc:issued>{version}-01T00:00:00Z</dc:issued>
    <link rel="http://opds-spec.org/acquisition/open-access" type="application/x-zim"
      href="https://lb.download.kiwix.org/zim/other/{artifact_identity}_{version}.zim.meta4"
      length="{size}" />
  </entry>
</feed>""".encode()


def _collection() -> dict:
    return load_and_validate_registry(ROOT / "collections.yaml")["collections"][0]


def test_discovers_newer_exact_archive_without_trusting_its_download_host() -> None:
    observed: list[str] = []

    def opener(request, **kwargs):
        del kwargs
        observed.append(request.full_url)
        return _Response(_feed(), request.full_url)

    candidate = discover_collection_update(_collection(), opener=opener)

    assert candidate is not None
    assert candidate.collection_id == "wikipedia_en_all_maxi"
    assert candidate.version == "2026-11"
    assert candidate.size_bytes == 128_000
    assert observed == [
        "https://opds.library.kiwix.org/catalog/v2/entries?name=wikipedia_en_all&count=-1"
    ]


def test_current_catalog_version_is_not_reported_as_an_update() -> None:
    collection = _collection()
    candidate = discover_collection_update(
        collection,
        opener=lambda request, **kwargs: _Response(_feed(version="2026-08"), request.full_url),
    )

    assert candidate is None


@pytest.mark.parametrize(
    ("installed", "offered", "expected"),
    [
        ("2026-11", "2026-11", None),
        ("2026-11", "2026-10", None),
        ("2026-11", "2026-11a", "2026-11a"),
        ("2026-11a", "2026-12", "2026-12"),
        ("2026-11a", "2026-11", None),
    ],
)
def test_discovery_requires_structurally_newer_than_installed(
    installed: str, offered: str, expected: str | None
) -> None:
    candidate = discover_collection_update(
        _collection(),
        current_version=installed,
        opener=lambda request, **kwargs: _Response(_feed(version=offered), request.full_url),
    )

    assert (candidate.version if candidate else None) == expected


def test_discover_updates_reconciles_newest_verified_installed_manifest(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    collection = _collection()
    monkeypatch.setattr(
        updates_module,
        "load_and_validate_registry",
        lambda path: {"collections": [collection]},
    )
    monkeypatch.setattr(
        updates_module,
        "inventory",
        lambda root: [
            SimpleNamespace(collection_id=collection["id"], version="2026-11"),
            SimpleNamespace(collection_id=collection["identity"], version="2026-11a"),
        ],
    )

    candidates = discover_updates(
        tmp_path / "registry.yaml",
        archive_root=tmp_path / "archive",
        opener=lambda request, **kwargs: _Response(_feed(version="2026-11a"), request.full_url),
    )

    assert candidates == []


def test_discovery_rejects_wrong_flavour_and_cross_origin_redirect() -> None:
    collection = _collection()
    with pytest.raises(UpdateDiscoveryError, match=r"exact .* archive"):
        discover_collection_update(
            collection,
            opener=lambda request, **kwargs: _Response(_feed(flavour="nopic"), request.full_url),
        )
    with pytest.raises(UpdateDiscoveryError, match="origin is not reviewed"):
        discover_collection_update(
            collection,
            opener=lambda request, **kwargs: _Response(_feed(), "https://evil.example/catalog"),
        )


def test_discovery_bounds_catalog_response_and_processes_enabled_registry() -> None:
    with pytest.raises(UpdateDiscoveryError, match="too large"):
        discover_collection_update(
            _collection(),
            opener=lambda request, **kwargs: _Response(
                b"<feed/>", request.full_url, content_length="1048577"
            ),
        )

    def opener(request, **kwargs):
        del kwargs
        query = request.full_url
        if "name=based.cooking_en_all" in query:
            body = _feed(
                name="based.cooking_en_all",
                flavour="",
                identity="based.cooking_en_all",
                version="2026-11",
            )
        elif "name=beready.campaign.gov.uk_en_all" in query:
            body = _feed(
                name="beready.campaign.gov.uk_en_all",
                flavour="",
                identity="beready.campaign.gov.uk_en_all",
                version="2026-11a",
            )
        elif "name=wikivoyage_en_all" in query or "name=wikibooks_en_all" in query:
            name = "wikivoyage_en_all" if "name=wikivoyage_en_all" in query else "wikibooks_en_all"
            body = _feed(name=name, flavour="nopic", identity=f"{name}_nopic", version="2027-01")
        else:
            body = _feed()
        return _Response(body, request.full_url)

    candidates = discover_updates(ROOT / "collections.yaml", opener=opener)
    assert [(item.collection_id, item.version) for item in candidates] == [
        ("wikipedia_en_all_maxi", "2026-11"),
        ("wikivoyage_en_all_nopic", "2027-01"),
        ("wikibooks_en_all_nopic", "2027-01"),
    ]


def test_discovery_rejects_dtd_and_entity_expansion() -> None:
    collection = _collection()
    body = b'<!DOCTYPE feed [<!ENTITY x "expanded">]><feed>&x;</feed>'

    with pytest.raises(UpdateDiscoveryError, match="DTD or entities"):
        discover_collection_update(
            collection,
            opener=lambda request, **kwargs: _Response(body, request.full_url),
        )


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_discovery_rejects_utf16_dtd_and_bounded_entity_amplification(encoding: str) -> None:
    collection = _collection()
    xml = """<!DOCTYPE feed [
<!ENTITY a "0123456789"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><feed>&c;</feed>"""
    body = xml.encode(encoding)

    with pytest.raises(UpdateDiscoveryError, match="DTD or entities"):
        discover_collection_update(
            collection,
            opener=lambda request, **kwargs: _Response(body, request.full_url),
        )
