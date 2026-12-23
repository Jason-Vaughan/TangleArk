"""Tests for the TangleArk collection registry validator."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from tangleark.registry import (
    RegistryError,
    load_registry,
    structured_version,
    validate_registry,
)

ROOT = Path(__file__).parents[1]


@pytest.fixture
def valid_registry() -> dict:
    """Return a fresh copy of the repository registry."""
    return deepcopy(load_registry(ROOT / "collections.yaml"))


def test_repository_registry_is_valid(valid_registry: dict) -> None:
    """The checked-in registry satisfies its public contract."""
    validate_registry(valid_registry)


def test_catalog_categories_and_review_gates_are_metadata_driven(valid_registry: dict) -> None:
    categories = {category["id"] for category in valid_registry["categories"]}
    assert categories == {"emergency_preparedness", "knowledge_archival"}
    pending = [
        collection
        for collection in valid_registry["collections"]
        if collection["install_status"] == "review_pending"
    ]
    assert len(pending) == 3
    assert all(not collection["enabled"] for collection in pending)
    assert all("review pending" in collection["review_note"].lower() for collection in pending)
    cleared = {
        collection["id"]
        for collection in valid_registry["collections"]
        if collection["install_status"] == "cleared"
    }
    assert cleared == {
        "wikipedia_en_all_maxi",
        "practical_cooking",
        "emergency_preparedness_uk",
        "wikivoyage_en_all_nopic",
        "wikibooks_en_all_nopic",
    }
    for collection in valid_registry["collections"]:
        if collection["install_status"] != "cleared":
            continue
        assert collection["enabled"] is True
        source = collection["source"]
        assert urlsplit(source["url_pattern"]).hostname == "download.kiwix.org"
        assert "tangleark" not in source["url_pattern"].lower()
        assert source["checksum_url_pattern"] == source["url_pattern"] + ".sha256"


def test_review_pending_collection_cannot_be_enabled(valid_registry: dict) -> None:
    pending = next(
        collection
        for collection in valid_registry["collections"]
        if collection["install_status"] == "review_pending"
    )
    pending["enabled"] = True
    with pytest.raises(RegistryError, match="cannot be enabled while review is pending"):
        validate_registry(valid_registry)


def test_normalized_collection_identities_are_unique(valid_registry: dict) -> None:
    duplicate = deepcopy(valid_registry["collections"][0])
    duplicate["id"] = "wikipedia_alias"
    duplicate["identity"] = "Wikipedia-En-All-Maxi"
    valid_registry["collections"].append(duplicate)
    with pytest.raises(RegistryError, match="duplicate normalized collection identity"):
        validate_registry(valid_registry)


def test_structured_versions_order_revision_suffixes() -> None:
    assert structured_version("2026-11a") > structured_version("2026-11")
    assert structured_version("2027-01") > structured_version("2026-12z")


@pytest.mark.parametrize(
    ("mutation", "expected"),
    [
        (lambda data: data.update({"unexpected": True}), "Additional properties"),
        (
            lambda data: data["collections"][0].update({"language": "fr"}),
            "'en' was expected",
        ),
        (
            lambda data: data["collections"][0].update({"size_bytes": 0}),
            "less than the minimum of 1",
        ),
        (
            lambda data: data["collections"][0].update({"priority": 0}),
            "less than the minimum of 1",
        ),
        (
            lambda data: data["collections"][0].update({"version": "2026-13"}),
            "does not match",
        ),
        (
            lambda data: data["collections"][0].pop("license"),
            "'license' is a required property",
        ),
        (
            lambda data: data["collections"][0].pop("source"),
            "'source' is a required property",
        ),
    ],
)
def test_schema_rejects_invalid_registry(valid_registry: dict, mutation, expected: str) -> None:
    """Schema failures identify invalid collection metadata."""
    mutation(valid_registry)
    with pytest.raises(RegistryError, match=expected):
        validate_registry(valid_registry)


def test_duplicate_collection_ids_are_rejected(valid_registry: dict) -> None:
    """Collection identifiers are unique across the registry."""
    valid_registry["collections"].append(deepcopy(valid_registry["collections"][0]))
    with pytest.raises(RegistryError, match="duplicate collection id"):
        validate_registry(valid_registry)


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        (
            "http://download.example/wikipedia_en_all_maxi_{version}.zim",
            "absolute HTTPS URL",
        ),
        ("relative/wikipedia_en_all_maxi_{version}.zim", "absolute HTTPS URL"),
        (
            "https://user:secret@example.test/wikipedia_en_all_maxi_{version}.zim",
            "credentials",
        ),
        (
            "https://example.test/wikipedia_en_all_maxi_{language}.zim",
            r"exactly one plain \{version\}",
        ),
        (
            "https://example.test/wikipedia_en_all_maxi_{}.zim",
            r"exactly one plain \{version\}",
        ),
        (
            "https://example.test/wikipedia_en_all_maxi_{version!r}.zim",
            r"exactly one plain \{version\}",
        ),
        (
            "https://example.test/wikipedia_en_all_maxi_{version:>20}.zim",
            r"exactly one plain \{version\}",
        ),
        (
            "https://example.test/wikipedia_en_all_maxi_2026-08.zim",
            r"exactly one plain \{version\}",
        ),
        (
            "https://example.test/wikipedia_en_all_maxi_{version}.zim bad",
            "whitespace",
        ),
        (
            "https://example.test/wikipedia_en_all_maxi_{version}.zim#fragment",
            "fragment",
        ),
        (
            "https://example.test/wikipedia_en_all_maxi_{version}.zim?download=1",
            "query string",
        ),
        (
            "https://example.test/a/../wikipedia_en_all_maxi_{version}.zim",
            "dot path segments",
        ),
        (
            "https://example.test:99999/wikipedia_en_all_maxi_{version}.zim",
            "valid URL and port",
        ),
        (
            "https://example.test:0/wikipedia_en_all_maxi_{version}.zim",
            "valid non-zero port",
        ),
        (
            "https://example.test/\x00/wikipedia_en_all_maxi_{version}.zim",
            "control characters",
        ),
        (
            "https://example.test/a%5Cb/wikipedia_en_all_maxi_{version}.zim",
            "URL path separators",
        ),
    ],
)
def test_unsafe_or_unsupported_source_patterns_are_rejected(
    valid_registry: dict,
    pattern: str,
    expected: str,
) -> None:
    """Source templates must be credential-free HTTPS URLs with one supported placeholder."""
    source = valid_registry["collections"][0]["source"]
    source["url_pattern"] = pattern
    source["checksum_url_pattern"] = pattern + ".sha256"
    with pytest.raises(RegistryError, match=expected):
        validate_registry(valid_registry)


def test_source_filename_must_match_collection_identity(valid_registry: dict) -> None:
    """A collection cannot silently point at another collection's valid archive."""
    wrong_pattern = "https://download.kiwix.org/zim/wikipedia/wikipedia_es_all_maxi_{version}.zim"
    source = valid_registry["collections"][0]["source"]
    source["url_pattern"] = wrong_pattern
    source["checksum_url_pattern"] = wrong_pattern + ".sha256"
    with pytest.raises(RegistryError, match="filename must be"):
        validate_registry(valid_registry)


def test_checksum_pattern_must_be_sibling_sha256(valid_registry: dict) -> None:
    """Checksums come from the official sibling URL for the exact archive."""
    valid_registry["collections"][0]["source"]["checksum_url_pattern"] = (
        "https://example.test/checksums/{version}.sha256"
    )
    with pytest.raises(RegistryError, match=r"url_pattern plus '\.sha256'"):
        validate_registry(valid_registry)


def test_installable_archive_source_must_use_official_kiwix_host(valid_registry: dict) -> None:
    collection = valid_registry["collections"][0]
    filename = f"{collection['identity']}_{{version}}.zim"
    collection["source"]["url_pattern"] = f"https://archives.tangleark.example/{filename}"
    collection["source"]["checksum_url_pattern"] = collection["source"]["url_pattern"] + ".sha256"
    with pytest.raises(RegistryError, match="official Kiwix download host"):
        validate_registry(valid_registry)


def test_discovery_identity_must_match_collection(valid_registry: dict) -> None:
    """Update discovery cannot silently select another OPDS archive family."""
    valid_registry["collections"][0]["source"]["discovery"]["name"] = "wikipedia_en_top"
    with pytest.raises(RegistryError, match="name/flavour must reproduce its id"):
        validate_registry(valid_registry)


def test_duplicate_yaml_keys_are_rejected(tmp_path: Path) -> None:
    """Duplicate YAML keys fail rather than silently replacing earlier values."""
    registry_path = tmp_path / "collections.yaml"
    registry_path.write_text("schema_version: 1\nschema_version: 1\n", encoding="utf-8")
    with pytest.raises(RegistryError, match="duplicate key"):
        load_registry(registry_path)


def test_non_hashable_yaml_key_is_rejected_cleanly(tmp_path: Path) -> None:
    """Malformed compound YAML keys produce a registry error rather than a traceback."""
    registry_path = tmp_path / "collections.yaml"
    registry_path.write_text("? [a]\n: b\n", encoding="utf-8")
    with pytest.raises(RegistryError, match="non-hashable key"):
        load_registry(registry_path)


@pytest.mark.parametrize("field", ["size_bytes", "priority"])
def test_numeric_fields_require_integer_literals(valid_registry: dict, field: str) -> None:
    """YAML floats that happen to be whole numbers do not satisfy integer fields."""
    valid_registry["collections"][0][field] = 1.0
    with pytest.raises(RegistryError, match=f"{field} must be an integer literal"):
        validate_registry(valid_registry)


def test_non_mapping_registry_is_rejected(tmp_path: Path) -> None:
    """The registry root must be a mapping."""
    registry_path = tmp_path / "collections.yaml"
    registry_path.write_text("- not\n- a\n- mapping\n", encoding="utf-8")
    with pytest.raises(RegistryError, match="root must be a mapping"):
        load_registry(registry_path)
