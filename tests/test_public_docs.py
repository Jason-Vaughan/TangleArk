"""Public documentation, package metadata and fixture-provenance parity."""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_PUBLIC_DOCS = {
    "README.md",
    "LICENSE",
    "CHANGELOG.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "THIRD_PARTY_NOTICES.md",
}
FIXTURE_SHA256 = "a36bd6cbca9227b8f2428aa542b0c3f5e5c919d797d0bdcd346287a4bbe70b4c"
MARKDOWN_LINK = re.compile(r"\[[^]]+\]\(([^)]+)\)")
MARKDOWN_LINK_SYNTAX = re.compile(r"\[[^]]+\]\([^)]+\)")
CANONICAL_NUMBERED_ISSUE = re.compile(r"https://github\.com/Jason-Vaughan/TangleArk/issues/\d+")
BARE_NUMBERED_REFERENCE = re.compile(r"#\d+\b")


def test_public_documents_exist_and_ship_in_source_distribution() -> None:
    """Governance and licence documents must exist and ship in the sdist."""
    assert all((ROOT / relative).is_file() for relative in REQUIRED_PUBLIC_DOCS)
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    included = {
        item.removeprefix("/")
        for item in metadata["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    }
    assert included >= REQUIRED_PUBLIC_DOCS
    assert included >= {"docs", "deploy", "scripts"}
    fixture = "tests/fixtures/tangleark_fixture.zim"
    assert metadata["tool"]["hatch"]["build"]["targets"]["sdist"]["force-include"] == {
        fixture: fixture
    }


def test_public_docs_do_not_depend_on_private_numbered_issue_history() -> None:
    """Clean exports use durable local or explicit upstream links, never bare issue refs."""
    public_docs = [*ROOT.glob("*.md"), *(ROOT / "docs").rglob("*.md")]
    for document in public_docs:
        content = document.read_text(encoding="utf-8")
        assert not CANONICAL_NUMBERED_ISSUE.search(content), document.relative_to(ROOT)
        prose_without_links = MARKDOWN_LINK_SYNTAX.sub("", content)
        assert not BARE_NUMBERED_REFERENCE.search(prose_without_links), document.relative_to(ROOT)


def test_capability_matrix_matches_current_registry_and_schema() -> None:
    """Public language and support claims must match the implemented registry contract."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8").lower()
    changelog = " ".join((ROOT / "CHANGELOG.md").read_text(encoding="utf-8").lower().split())
    registry_adr = " ".join(
        (ROOT / "docs/decisions/0001-collection-registry-validation.md")
        .read_text(encoding="utf-8")
        .lower()
        .split()
    )
    for tier in (
        "implemented and tested",
        "optional external prerequisites",
        "release validated",
        "planned/configurable",
    ):
        assert tier in readme
    registry = yaml.safe_load((ROOT / "collections.yaml").read_text(encoding="utf-8"))
    schema = json.loads(
        (ROOT / "src/tangleark/schemas/collections.schema.json").read_text(encoding="utf-8")
    )
    assert {collection["language"] for collection in registry["collections"]} == {"en"}
    assert schema["$defs"]["collection"]["properties"]["language"]["const"] == "en"
    assert "spanish is not offered" in readme
    assert "initial supported language is english (`en`) only" in registry_adr
    assert "spanish is planned, not part of the current registry or schema" in registry_adr
    assert "wave 1 collection registry for the english wikipedia maxi archive" in changelog
    assert "spanish remains planned" in changelog
    assert "english and spanish" not in registry_adr
    assert "registry for english and spanish" not in changelog
    assert "## [0.1.2] - 2026-12-10" in changelog
    assert "## [0.1.1] - 2026-12-10" in changelog
    assert "release candidate" not in readme
    assert "acceptance pending" not in readme
    assert "./scripts/build-release-bundle.sh v0.1.2" in readme
    assert "supported release artifact is this git archive bundle" in readme
    assert "not a python sdist or pypi package" in readme
    assert "gh attestation verify tangleark-v0.1.2.tar.gz" in readme
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8").lower()
    assert "| v0.1.2 | yes |" in security
    assert "| v0.1.1 | no |" in security
    assert "has not published a stable release" not in security
    assert "active release candidate" not in security


def test_security_docs_keep_integrity_and_hostile_corpus_boundaries_explicit() -> None:
    """Checksum and future RAG claims must not overstate their security properties."""
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8").lower()
    design = (ROOT / "docs/design.md").read_text(encoding="utf-8").lower()
    assert "does not authenticate" in security
    assert "does not authenticate" in design
    assert "hostile" in security and "retrieved corpus text" in security
    assert "hostile corpus" in design and "side-effecting tools" in design


def test_fixture_provenance_matches_the_reviewed_artifact() -> None:
    """The only admitted ZIM must match its public source and licence record."""
    fixture = ROOT / "tests/fixtures/tangleark_fixture.zim"
    provenance = (ROOT / "tests/fixtures/README.md").read_text(encoding="utf-8")
    digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
    assert digest == FIXTURE_SHA256
    assert fixture.stat().st_size == 60703
    assert FIXTURE_SHA256 in provenance
    assert "scripts/generate-serve-fixture.py" in provenance
    assert "zim-tools` 3.8.0" in provenance
    assert "TangleArk MIT License" in provenance
    assert "Third-party content | None" in provenance


def test_ignore_rules_exclude_local_lifecycle_and_sensitive_files() -> None:
    """Local agent state and common credential containers must stay out of release trees."""
    rules = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for expected in (
        ".codex.yaml",
        "CLAUDE.md",
        ".tangleclaw/**",
        ".tangleclaw/project.json",
        "*.key",
        "*.pem",
        "*.p12",
        "*.pfx",
        "credentials*.json",
    ):
        assert expected in rules


def test_third_party_notices_cover_runtime_dependencies() -> None:
    """Every direct Python runtime dependency must appear in the verified notice."""
    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    dependencies = {
        re.split(r"[<>=!~]", requirement, maxsplit=1)[0].strip().lower()
        for requirement in metadata["project"]["dependencies"]
    }
    notices = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8").lower()
    assert dependencies == {"jsonschema", "pyyaml"}
    assert all(dependency in notices for dependency in dependencies)


def test_relative_markdown_links_resolve() -> None:
    """Local links in public Markdown must resolve inside the checkout."""
    documents = list(ROOT.glob("*.md"))
    documents.extend((ROOT / "docs").rglob("*.md"))
    documents.extend((ROOT / "tests/fixtures").glob("*.md"))
    missing: list[str] = []
    for document in documents:
        for raw_target in MARKDOWN_LINK.findall(document.read_text(encoding="utf-8")):
            target = raw_target.strip().split("#", maxsplit=1)[0]
            if not target or "://" in target or target.startswith("mailto:"):
                continue
            resolved = (document.parent / target).resolve()
            if not resolved.exists() or not resolved.is_relative_to(ROOT):
                missing.append(f"{document.relative_to(ROOT)} -> {raw_target}")
    assert missing == []
