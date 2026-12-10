"""Load and validate the TangleArk collection registry."""

from __future__ import annotations

import json
import string
from collections.abc import Hashable
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

import yaml
from jsonschema import Draft202012Validator


class RegistryError(ValueError):
    """Raised when a collection registry cannot be loaded or is invalid."""


class _UniqueKeyLoader(yaml.SafeLoader):
    """YAML loader that rejects duplicate mapping keys."""


def _construct_unique_mapping(
    loader: _UniqueKeyLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    """Construct a mapping while rejecting duplicate YAML keys."""
    loader.flatten_mapping(node)
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, Hashable):
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found non-hashable key {key!r}",
                key_node.start_mark,
            )
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"found duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def load_registry(path: Path) -> dict[str, Any]:
    """Load a YAML collection registry from *path* with duplicate-key protection."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise RegistryError(f"cannot read registry {path}: {error}") from error

    try:
        registry = yaml.load(text, Loader=_UniqueKeyLoader)
    except yaml.YAMLError as error:
        raise RegistryError(f"cannot parse registry {path}: {error}") from error

    if not isinstance(registry, dict):
        raise RegistryError("registry root must be a mapping")
    return registry


def validate_registry(registry: dict[str, Any]) -> None:
    """Validate a loaded registry against its schema and semantic constraints."""
    validator = Draft202012Validator(_load_schema())
    errors = sorted(validator.iter_errors(registry), key=lambda error: list(error.absolute_path))
    if errors:
        messages = [_format_schema_error(error) for error in errors]
        raise RegistryError("registry schema validation failed:\n- " + "\n- ".join(messages))

    collections = registry["collections"]
    identifiers = [collection["id"] for collection in collections]
    duplicate_ids = sorted(
        {identifier for identifier in identifiers if identifiers.count(identifier) > 1}
    )
    if duplicate_ids:
        raise RegistryError(f"duplicate collection id(s): {', '.join(duplicate_ids)}")

    for collection in collections:
        collection_id = collection["id"]
        version = collection["version"]
        for field in ("size_bytes", "priority"):
            if type(collection[field]) is not int:
                raise RegistryError(
                    f"collection {collection_id!r} {field} must be an integer literal"
                )

        source = collection["source"]
        discovery = source["discovery"]
        if f"{discovery['name']}_{discovery['flavour']}" != collection_id:
            raise RegistryError(
                f"collection {collection_id!r} discovery name/flavour must reproduce its id"
            )
        _validate_url_pattern(
            collection_id,
            version,
            "url_pattern",
            source["url_pattern"],
            expected_filename=f"{collection_id}_{version}.zim",
        )
        if source["checksum_url_pattern"] != source["url_pattern"] + ".sha256":
            raise RegistryError(
                f"collection {collection_id!r} checksum_url_pattern must be "
                "url_pattern plus '.sha256'"
            )
        _validate_url_pattern(
            collection_id,
            version,
            "checksum_url_pattern",
            source["checksum_url_pattern"],
            expected_filename=f"{collection_id}_{version}.zim.sha256",
        )


def load_and_validate_registry(path: Path) -> dict[str, Any]:
    """Load and validate *path*, returning the validated registry."""
    registry = load_registry(path)
    validate_registry(registry)
    return registry


def _load_schema() -> dict[str, Any]:
    """Load the bundled collection registry JSON Schema."""
    schema_resource = resources.files("tangleark").joinpath("schemas", "collections.schema.json")
    return json.loads(schema_resource.read_text(encoding="utf-8"))


def _format_schema_error(error: Any) -> str:
    """Format a jsonschema error with a readable data path."""
    path = ".".join(str(part) for part in error.absolute_path) or "<root>"
    return f"{path}: {error.message}"


def _validate_url_pattern(
    collection_id: str,
    version: str,
    field: str,
    pattern: str,
    *,
    expected_filename: str,
) -> None:
    """Reject unsafe or unsupported collection URL templates."""
    try:
        template_parts = list(string.Formatter().parse(pattern))
    except ValueError as error:
        raise RegistryError(
            f"collection {collection_id!r} {field} is not a valid URL template: {error}"
        ) from error

    placeholders = [
        (name, format_spec, conversion)
        for _, name, format_spec, conversion in template_parts
        if name is not None
    ]
    if placeholders != [("version", "", None)]:
        raise RegistryError(
            f"collection {collection_id!r} {field} must contain exactly one plain "
            "{version} placeholder"
        )

    try:
        rendered = pattern.format(version=version)
    except (AttributeError, IndexError, KeyError, ValueError) as error:
        raise RegistryError(
            f"collection {collection_id!r} {field} is not a valid URL template: {error}"
        ) from error

    if any(character.isspace() for character in rendered):
        raise RegistryError(f"collection {collection_id!r} {field} must not contain whitespace")
    if any(ord(character) < 32 or ord(character) == 127 for character in unquote(rendered)):
        raise RegistryError(
            f"collection {collection_id!r} {field} must not contain control characters"
        )

    try:
        parsed = urlsplit(rendered)
        port = parsed.port
    except ValueError as error:
        raise RegistryError(
            f"collection {collection_id!r} {field} must contain a valid URL and port: {error}"
        ) from error
    if parsed.scheme != "https" or not parsed.hostname:
        raise RegistryError(f"collection {collection_id!r} {field} must be an absolute HTTPS URL")
    if port == 0:
        raise RegistryError(f"collection {collection_id!r} {field} must use a valid non-zero port")
    if parsed.username or parsed.password:
        raise RegistryError(f"collection {collection_id!r} {field} must not contain credentials")
    if parsed.query:
        raise RegistryError(f"collection {collection_id!r} {field} must not contain a query string")
    if parsed.fragment:
        raise RegistryError(f"collection {collection_id!r} {field} must not contain a fragment")

    decoded_path = unquote(parsed.path)
    if "\\" in decoded_path:
        raise RegistryError(f"collection {collection_id!r} {field} must use URL path separators")
    path_segments = decoded_path.split("/")
    if any(segment in {".", ".."} for segment in path_segments):
        raise RegistryError(
            f"collection {collection_id!r} {field} must not contain dot path segments"
        )
    if not path_segments or path_segments[-1] != expected_filename:
        raise RegistryError(
            f"collection {collection_id!r} {field} filename must be {expected_filename!r}"
        )
