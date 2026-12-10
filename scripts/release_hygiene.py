#!/usr/bin/env python3
"""Release integrity, authentication, and public-content hygiene.

Checksum equality is integrity only. A publishable release still needs an
annotated tag whose signature verifies to an explicitly trusted fingerprint
and whose peeled commit equals the expected full SHA.

``scan-changed`` is the CI gate: it scans tracked files changed since a base
and fails on any new leak. The base commit must already be in the checkout.
``scan-tree`` is the strict full-tree and extracted bundle mode. It has no
baseline. On the current G0 HEAD it is expected to fail until issue #42
removes existing private-content markers; after that sanitization it is the
S2/S3 gate.

Provenance JSON is not authentication. ``provenance-verify
--require-authentication`` reruns signed-tag verification from independent
repository, tag, full commit, and trusted-fingerprint inputs, then rebuilds
the release archive of that commit. The tag supplies only the archive prefix.
A signed tag does not authenticate an unrelated bundle, even when the unsigned
metadata digest matches that bundle.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import posixpath
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

CANONICAL_REPOSITORY = "Jason-Vaughan/TangleArk"
PROVENANCE_SCHEMA = "tangleark.release-provenance/1"
RELEASE_EVIDENCE_SCHEMA = "tangleark.release-evidence/1"
OSV_URL = "https://api.osv.dev/v1/querybatch"
_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_STABLE_RELEASE_TAG = re.compile(r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$")
_IDENTITY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_IMMUTABLE_EVIDENCE_PATHS = (
    re.compile(r"^/Jason-Vaughan/TangleArk/actions/runs/[1-9][0-9]*/attempts/[1-9][0-9]*$"),
    re.compile(r"^/Jason-Vaughan/TangleArk/attestations/[1-9][0-9]*$"),
    re.compile(
        r"^/Jason-Vaughan/TangleArk/raw/[0-9a-f]{40}/"
        r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.json$"
    ),
)
_MISSING_BASE = "base is missing or is not a commit; fetch the exact base before scanning"
_ORIGIN_PATTERNS = (
    re.compile(r"^https://github\.com/Jason-Vaughan/TangleArk(?:\.git)?$"),
    re.compile(r"^git@github\.com:Jason-Vaughan/TangleArk(?:\.git)?$"),
    re.compile(r"^ssh://git@github\.com/Jason-Vaughan/TangleArk(?:\.git)?$"),
)
_SECRET_RULES = (
    ("private-key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
)
_MARKER_RULES = (
    ("tailscale", re.compile("(?i)" + r"\b" + "tail" + r"scale\b")),
    ("magicdns", re.compile("(?i)" + r"\b" + "ts" + r"\.net\b")),
    ("monad-host", re.compile("(?i)" + r"\b" + "mon" + r"ad(?:-[a-z0-9]+)?\b")),
    ("cgnat", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b")),
    ("lan-address", re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")),
    (
        "lan-address",
        re.compile(
            r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b|\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
        ),
    ),
    ("internal-host", re.compile(r"(?i)\b(?!localhost\b)[a-z0-9-]+\.(?:local|internal|lan)\b")),
)
_RC_TAG = re.compile(r"^v\d+\.\d+\.\d+-rc\.\d+$")
_RELEASE_TAG = re.compile(r"^v\d+\.\d+\.\d+(?:-rc\.\d+)?$")


@dataclass(frozen=True)
class Finding:
    """One hygiene finding that names a rule and a location, never a secret value."""

    rule: str
    location: str

    def format(self) -> str:
        """Return the redacted finding line."""
        return f"{self.rule} {self.location}"


@dataclass(frozen=True)
class SignatureStatus:
    """What git can prove about a tag signature."""

    annotated: bool
    verified: bool
    fingerprint: str | None
    peeled_commit: str
    detail: str


@dataclass(frozen=True)
class AuthResult:
    """Publisher-authentication result. Integrity is a separate fact."""

    ok: bool
    reason: str
    fingerprint: str | None = None


@dataclass(frozen=True)
class EvidenceResult:
    """Machine-readable verdict for one exact release evidence envelope."""

    accepted: bool
    errors: tuple[str, ...]

    def as_json(self, *, tag: str, commit: str) -> dict[str, object]:
        """Return a stable result without echoing untrusted evidence values."""
        return {
            "schema": RELEASE_EVIDENCE_SCHEMA,
            "accepted": self.accepted,
            "tag": tag,
            "commit": commit,
            "errors": list(self.errors),
        }


def canonical_origin(url: str) -> str | None:
    """Return the canonical repository id, or None when the origin is not ours."""
    raw = url.strip()
    if raw.endswith("/"):
        raw = raw[:-1]
    if any(pattern.fullmatch(raw) for pattern in _ORIGIN_PATTERNS):
        return CANONICAL_REPOSITORY
    return None


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run git in a repository and capture text output."""
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=False)


def _signature_status(blob: str, peeled_commit: str, returncode: int) -> SignatureStatus:
    """Build a signature result from verify-tag output for one already pinned object."""
    fingerprint = None
    for line in blob.splitlines():
        parts = line.split()
        if "VALIDSIG" not in parts:
            continue
        index = parts.index("VALIDSIG")
        if index + 1 < len(parts):
            fingerprint = parts[index + 1]
            break
    return SignatureStatus(
        True,
        returncode == 0 and bool(fingerprint),
        fingerprint,
        peeled_commit,
        "annotated",
    )


def read_git_signature(repo: Path, tag: str) -> SignatureStatus:
    """Verify one annotated tag object without reading its ref again.

    ``refs/tags/<tag>^{tag}`` is resolved once. Type, peel, and ``verify-tag``
    then use that object id, so a later retarget of the ref cannot change which
    object is authenticated. A same-named branch is never consulted.
    """
    ref = f"refs/tags/{tag}"
    pinned = _git(repo, "rev-parse", "--verify", f"{ref}^{{tag}}")
    object_id = pinned.stdout.strip()
    if pinned.returncode != 0 or not _FULL_SHA.fullmatch(object_id):
        resolved = _git(repo, "rev-parse", "--verify", ref)
        resolved_id = resolved.stdout.strip()
        if resolved.returncode != 0 or not _FULL_SHA.fullmatch(resolved_id):
            return SignatureStatus(False, False, None, "", "missing-tag")
        object_type = _git(repo, "cat-file", "-t", resolved_id)
        if object_type.returncode == 0 and object_type.stdout.strip() == "commit":
            return SignatureStatus(False, False, None, resolved_id, "lightweight")
        return SignatureStatus(False, False, None, "", "missing-tag")
    object_type = _git(repo, "cat-file", "-t", object_id)
    peeled = _git(repo, "rev-parse", "--verify", f"{object_id}^{{commit}}")
    peeled_commit = peeled.stdout.strip()
    if (
        object_type.returncode != 0
        or object_type.stdout.strip() != "tag"
        or peeled.returncode != 0
        or not _FULL_SHA.fullmatch(peeled_commit)
    ):
        return SignatureStatus(False, False, None, "", "missing-tag")
    verified = _git(repo, "verify-tag", "--raw", object_id)
    return _signature_status(
        f"{verified.stdout}\n{verified.stderr}",
        peeled_commit,
        verified.returncode,
    )


def authenticate_release(
    repo: Path,
    tag: str,
    expected_commit: str,
    trusted_fingerprints: set[str],
    reader: Callable[[Path, str], SignatureStatus] = read_git_signature,
) -> AuthResult:
    """Require a signed annotated tag, a trusted fingerprint, and the expected commit."""
    if not _FULL_SHA.fullmatch(expected_commit):
        return AuthResult(False, "expected commit must be a full 40-character SHA")
    status = reader(repo, tag)
    if not status.annotated:
        return AuthResult(False, "tag is lightweight or missing; refusing unsigned release")
    if status.peeled_commit != expected_commit:
        return AuthResult(False, "tag commit does not equal the expected full SHA")
    if not status.verified or not status.fingerprint:
        return AuthResult(False, "tag signature did not verify")
    if status.fingerprint not in trusted_fingerprints:
        return AuthResult(False, "signer fingerprint is not trusted")
    return AuthResult(True, "signed tag verified", status.fingerprint)


def sha256_file(path: Path) -> str:
    """Return the SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def release_archive_sha256(repo: Path, tag: str, commit: str) -> str | None:
    """Rebuild the published archive of one commit and return its SHA-256.

    ``tag`` selects only the archive prefix. The archived object is ``commit``,
    the full SHA already authenticated, not the movable tag ref. The prefix
    and the ``.tangleclaw`` exclusion match the release bundler.
    """
    if not _RELEASE_TAG.fullmatch(tag) or not _FULL_SHA.fullmatch(commit):
        return None
    prefix = f"tangleark-{tag}/"
    with tempfile.TemporaryDirectory(prefix="tangleark-release-") as temporary:
        destination = Path(temporary) / "archive.tar.gz"
        completed = subprocess.run(
            [
                "git",
                "archive",
                "--format=tar.gz",
                f"--prefix={prefix}",
                f"--output={destination}",
                commit,
                "--",
                ".",
                ":(exclude).tangleclaw",
            ],
            cwd=repo,
            capture_output=True,
            check=False,
        )
        if completed.returncode != 0 or not destination.is_file():
            return None
        return sha256_file(destination)


def build_provenance(
    *,
    commit: str,
    tree: str,
    bundle_sha256: str,
    tag: str | None,
    authentication: AuthResult | None,
) -> dict[str, object]:
    """Bind tag, commit, tree, and bundle digest without calling that authentication."""
    if authentication and authentication.ok:
        auth: dict[str, object] = {
            "status": "verified",
            "fingerprint": authentication.fingerprint,
            "reason": authentication.reason,
        }
    else:
        auth = {
            "status": "absent",
            "fingerprint": None,
            "reason": "checksum equality is not publisher authentication",
        }
    return {
        "schema": PROVENANCE_SCHEMA,
        "repository": CANONICAL_REPOSITORY,
        "tag": tag,
        "commit": commit,
        "tree": tree,
        "bundle_sha256": bundle_sha256,
        "excluded_from_bundle": [".tangleclaw"],
        "integrity": {"algorithm": "sha256", "verified": False},
        "authentication": auth,
    }


def verify_provenance(
    metadata: dict[str, object],
    bundle: Path,
    *,
    require_authentication: bool,
    authentication: AuthResult | None = None,
    expected_commit: str | None = None,
    expected_tree: str | None = None,
    tag: str | None = None,
    release_sha256: str | None = None,
) -> tuple[bool, bool, str]:
    """Check the bundle digest. Never read authentication from provenance JSON.

    A passing result needs a fresh signed-tag check whose tag, commit, and tree
    match the metadata, plus the archive rebuilt from that tag. Editing
    ``authentication.status`` or the recorded digest cannot satisfy the check.
    """
    bundle_sha = sha256_file(bundle)
    recorded = str(metadata.get("bundle_sha256", ""))
    integrity_ok = bool(recorded) and bundle_sha == recorded
    if not integrity_ok:
        return False, False, "bundle SHA-256 does not match provenance"
    if not require_authentication:
        return True, False, "integrity matches; publisher authentication is absent"
    if authentication is None or not authentication.ok:
        if authentication is not None and authentication.reason:
            return True, False, authentication.reason
        return True, False, "checksum equality is not publisher authentication"
    if metadata.get("repository") != CANONICAL_REPOSITORY:
        return True, False, "provenance repository is not canonical"
    if not tag or metadata.get("tag") != tag:
        return True, False, "provenance tag does not match the signed tag"
    if not expected_commit or metadata.get("commit") != expected_commit:
        return True, False, "provenance commit does not match the signed tag"
    if not expected_tree or metadata.get("tree") != expected_tree:
        return True, False, "provenance tree does not match the signed commit"
    if not release_sha256:
        return True, False, "release archive of the authenticated tag could not be built"
    if release_sha256 != bundle_sha:
        return True, False, "bundle is not the release archive of the authenticated tag"
    return True, True, "integrity matches the release archive of the signed tag"


def stable_release_tag(tag: str) -> bool:
    """Return whether tag is a canonical stable semver release tag."""
    return bool(_STABLE_RELEASE_TAG.fullmatch(tag))


def _object(value: object, path: str, expected: set[str], errors: list[str]) -> dict[str, object]:
    """Require one JSON object with an exact, ambiguity-free field set."""
    if not isinstance(value, dict):
        errors.append(f"{path}: must be an object")
        return {}
    document = {str(key): item for key, item in value.items()}
    missing = sorted(expected - document.keys())
    unexpected = sorted(document.keys() - expected)
    errors.extend(f"{path}.{key}: missing" for key in missing)
    errors.extend(f"{path}.{key}: unexpected" for key in unexpected)
    return document


def _exact(value: object, expected: object, path: str, errors: list[str]) -> None:
    """Require an exact scalar value."""
    if value != expected or type(value) is not type(expected):
        errors.append(f"{path}: mismatch")


def _full_sha(value: object, path: str, errors: list[str]) -> str | None:
    """Require one lowercase full Git object id."""
    if not isinstance(value, str) or not _FULL_SHA.fullmatch(value):
        errors.append(f"{path}: must be a full lowercase SHA")
        return None
    return value


def _sha256(value: object, path: str, errors: list[str]) -> str | None:
    """Require one lowercase SHA-256 digest."""
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        errors.append(f"{path}: must be a lowercase SHA-256")
        return None
    return value


def _identity(value: object, path: str, errors: list[str]) -> str | None:
    """Require a bounded machine or human identity without display-name ambiguity."""
    if not isinstance(value, str) or not _IDENTITY.fullmatch(value):
        errors.append(f"{path}: invalid identity")
        return None
    return value


def normalize_evidence_url(value: object) -> str | None:
    """Return one strict immutable public evidence URL, or ``None``.

    Reject all URL syntax that could be interpreted differently by the
    validator and the downloader. Accepted paths identify immutable GitHub
    run attempts, attestations, or JSON pinned to a full commit.
    """
    if (
        not isinstance(value, str)
        or not value.isascii()
        or any(ord(character) <= 32 or ord(character) == 127 for character in value)
        or "%" in value
        or "\\" in value
    ):
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    if (
        parsed.scheme != "https"
        or parsed.netloc != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or posixpath.normpath(parsed.path) != parsed.path
        or not any(pattern.fullmatch(parsed.path) for pattern in _IMMUTABLE_EVIDENCE_PATHS)
    ):
        return None
    return f"https://github.com{parsed.path}"


def _evidence_url(value: object, path: str, errors: list[str]) -> str | None:
    """Require an unambiguous immutable public TangleArk evidence URL."""
    normalized = normalize_evidence_url(value)
    if normalized is None:
        errors.append(f"{path}: invalid canonical evidence URL")
        return None
    return normalized


def validate_release_evidence(
    metadata: object,
    *,
    expected_tag: str,
    expected_commit: str,
    bundle_sha256: str,
) -> EvidenceResult:
    """Validate one fail-closed exact-release evidence envelope.

    The envelope is deliberately redundant: every phase repeats the exact
    candidate commit, so a receipt from another candidate cannot be spliced
    into an otherwise valid release. The caller independently pins the JSON
    file digest and computes ``bundle_sha256`` from the final bundle.
    """
    errors: list[str] = []
    if not stable_release_tag(expected_tag):
        errors.append("expected_tag: must be stable semver")
    _full_sha(expected_commit, "expected_commit", errors)
    _sha256(bundle_sha256, "bundle_sha256", errors)
    root = _object(
        metadata,
        "evidence",
        {
            "schema",
            "repository",
            "tag",
            "commit",
            "author_identity",
            "producer",
            "artifact",
            "ci",
            "reviews",
            "clean_host",
            "rollback",
        },
        errors,
    )
    _exact(root.get("schema"), RELEASE_EVIDENCE_SCHEMA, "evidence.schema", errors)
    _exact(root.get("repository"), CANONICAL_REPOSITORY, "evidence.repository", errors)
    _exact(root.get("tag"), expected_tag, "evidence.tag", errors)
    _exact(root.get("commit"), expected_commit, "evidence.commit", errors)
    author = _identity(root.get("author_identity"), "evidence.author_identity", errors)

    producer = _object(
        root.get("producer"),
        "evidence.producer",
        {"identity", "run_id", "commit", "evidence_url"},
        errors,
    )
    _identity(producer.get("identity"), "evidence.producer.identity", errors)
    _identity(producer.get("run_id"), "evidence.producer.run_id", errors)
    _exact(producer.get("commit"), expected_commit, "evidence.producer.commit", errors)
    _evidence_url(producer.get("evidence_url"), "evidence.producer.evidence_url", errors)

    artifact = _object(
        root.get("artifact"),
        "evidence.artifact",
        {"name", "commit", "sha256", "attestation"},
        errors,
    )
    _exact(
        artifact.get("name"),
        f"tangleark-{expected_tag}.tar.gz",
        "evidence.artifact.name",
        errors,
    )
    _exact(artifact.get("commit"), expected_commit, "evidence.artifact.commit", errors)
    artifact_sha = _sha256(artifact.get("sha256"), "evidence.artifact.sha256", errors)
    if artifact_sha is not None and artifact_sha != bundle_sha256:
        errors.append("evidence.artifact.sha256: does not match bundle")
    attestation = _object(
        artifact.get("attestation"),
        "evidence.artifact.attestation",
        {"identity", "repository", "commit", "status", "subject_sha256", "url"},
        errors,
    )
    _identity(attestation.get("identity"), "evidence.artifact.attestation.identity", errors)
    _exact(
        attestation.get("repository"),
        CANONICAL_REPOSITORY,
        "evidence.artifact.attestation.repository",
        errors,
    )
    _exact(
        attestation.get("commit"),
        expected_commit,
        "evidence.artifact.attestation.commit",
        errors,
    )
    _exact(attestation.get("status"), "verified", "evidence.artifact.attestation.status", errors)
    attested_sha = _sha256(
        attestation.get("subject_sha256"),
        "evidence.artifact.attestation.subject_sha256",
        errors,
    )
    if artifact_sha is not None and attested_sha is not None and artifact_sha != attested_sha:
        errors.append("evidence.artifact.attestation.subject_sha256: does not match artifact")
    _evidence_url(attestation.get("url"), "evidence.artifact.attestation.url", errors)

    ci = _object(
        root.get("ci"),
        "evidence.ci",
        {"identity", "commit", "conclusion", "url"},
        errors,
    )
    _identity(ci.get("identity"), "evidence.ci.identity", errors)
    _exact(ci.get("commit"), expected_commit, "evidence.ci.commit", errors)
    _exact(ci.get("conclusion"), "success", "evidence.ci.conclusion", errors)
    _evidence_url(ci.get("url"), "evidence.ci.url", errors)

    reviews_value = root.get("reviews")
    reviews = reviews_value if isinstance(reviews_value, list) else []
    if not isinstance(reviews_value, list):
        errors.append("evidence.reviews: must be an array")
    elif len(reviews) != 2:
        errors.append("evidence.reviews: exactly two reviews required")
    reviewer_identities: list[str] = []
    review_urls: list[str] = []
    for index, value in enumerate(reviews):
        path = f"evidence.reviews[{index}]"
        review = _object(value, path, {"identity", "commit", "decision", "url"}, errors)
        identity = _identity(review.get("identity"), f"{path}.identity", errors)
        if identity is not None:
            reviewer_identities.append(identity.casefold())
            if author is not None and identity.casefold() == author.casefold():
                errors.append(f"{path}.identity: self-review is not independent")
        _exact(review.get("commit"), expected_commit, f"{path}.commit", errors)
        _exact(review.get("decision"), "approved", f"{path}.decision", errors)
        review_url = _evidence_url(review.get("url"), f"{path}.url", errors)
        if review_url is not None:
            review_urls.append(review_url)
    if len(reviewer_identities) != len(set(reviewer_identities)):
        errors.append("evidence.reviews: duplicate reviewer identity")
    if len(review_urls) != len(set(review_urls)):
        errors.append("evidence.reviews: duplicate review receipt URL")

    clean_host = _object(
        root.get("clean_host"),
        "evidence.clean_host",
        {
            "host_id",
            "run_id",
            "commit",
            "status",
            "install_source",
            "wan_disconnected",
            "rebooted",
            "second_lan_client",
            "evidence_url",
        },
        errors,
    )
    _identity(clean_host.get("host_id"), "evidence.clean_host.host_id", errors)
    _identity(clean_host.get("run_id"), "evidence.clean_host.run_id", errors)
    _exact(clean_host.get("commit"), expected_commit, "evidence.clean_host.commit", errors)
    _exact(clean_host.get("status"), "passed", "evidence.clean_host.status", errors)
    _exact(
        clean_host.get("install_source"),
        "release-artifact",
        "evidence.clean_host.install_source",
        errors,
    )
    _exact(clean_host.get("wan_disconnected"), True, "evidence.clean_host.wan_disconnected", errors)
    _exact(clean_host.get("rebooted"), True, "evidence.clean_host.rebooted", errors)
    lan = _object(
        clean_host.get("second_lan_client"),
        "evidence.clean_host.second_lan_client",
        {"browse", "search"},
        errors,
    )
    _exact(lan.get("browse"), True, "evidence.clean_host.second_lan_client.browse", errors)
    _exact(lan.get("search"), True, "evidence.clean_host.second_lan_client.search", errors)
    _evidence_url(clean_host.get("evidence_url"), "evidence.clean_host.evidence_url", errors)

    rollback = _object(
        root.get("rollback"),
        "evidence.rollback",
        {
            "run_id",
            "target_commit",
            "restored_commit",
            "forced_failure",
            "status",
            "health",
            "evidence_url",
        },
        errors,
    )
    _identity(rollback.get("run_id"), "evidence.rollback.run_id", errors)
    _exact(
        rollback.get("target_commit"), expected_commit, "evidence.rollback.target_commit", errors
    )
    restored = _full_sha(
        rollback.get("restored_commit"), "evidence.rollback.restored_commit", errors
    )
    if restored is not None and restored == expected_commit:
        errors.append("evidence.rollback.restored_commit: must differ from target")
    _exact(rollback.get("forced_failure"), True, "evidence.rollback.forced_failure", errors)
    _exact(rollback.get("status"), "passed", "evidence.rollback.status", errors)
    _exact(rollback.get("health"), "healthy", "evidence.rollback.health", errors)
    _evidence_url(rollback.get("evidence_url"), "evidence.rollback.evidence_url", errors)

    return EvidenceResult(not errors, tuple(sorted(set(errors))))


def _shannon(value: str) -> float:
    """Return the Shannon entropy of a string, in bits per character."""
    counts = Counter(value)
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def high_entropy_secret(value: str) -> bool:
    """Return whether a configuration value looks like a generated secret."""
    if len(value) < 24:
        return False
    if re.fullmatch(r"[a-z0-9./_-]+", value) and _shannon(value) < 4.2:
        return False
    classes = sum(
        (
            any(char.islower() for char in value),
            any(char.isupper() for char in value),
            any(char.isdigit() for char in value),
            any(not char.isalnum() for char in value),
        )
    )
    return _shannon(value) >= 4.5 and classes >= 3


def _tracked_files(root: Path) -> list[Path] | None:
    """Return tracked files when root is a git checkout, else None."""
    if not (root / ".git").exists():
        return None
    completed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return None
    return [root / relative for relative in completed.stdout.split("\0") if relative]


def _scan_files(root: Path) -> list[Path]:
    """List files that belong in a release scan.

    A git checkout contributes its tracked files only, so local environments and
    untracked session files are not treated as release content. An extracted
    bundle has no .git directory and contributes every file in the tree.
    """
    tracked = _tracked_files(root)
    if tracked is not None:
        return sorted(path for path in tracked if path.is_file())
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        parts = path.relative_to(root).parts
        if {"__pycache__", ".git", ".venv"} & set(parts):
            continue
        files.append(path)
    return files


def _skip_marker_rules(relative: Path) -> bool:
    """Keep the detector source from matching its own rule names.

    Secret rules still apply to this file. Marker rules do not, because the
    rule identifiers are the words the marker scan looks for.
    """
    return relative.parts == ("scripts", "release_hygiene.py")


def _iter_text_lines(files: list[Path]) -> list[tuple[Path, int, str]]:
    """Yield text lines, skipping undecodable files."""
    rows: list[tuple[Path, int, str]] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            rows.append((path, number, line))
    return rows


def scan_paths(root: Path, files: list[Path]) -> list[Finding]:
    """Scan an explicit file list for secrets, markers, and TangleClaw paths."""
    findings: list[Finding] = []
    for path in files:
        relative = path.relative_to(root)
        if ".tangleclaw" in relative.parts:
            findings.append(Finding("tracked-tangleclaw", relative.as_posix()))
    for path, number, line in _iter_text_lines(files):
        relative = path.relative_to(root)
        location = f"{relative.as_posix()}:{number}"
        rules = _SECRET_RULES if _skip_marker_rules(relative) else _SECRET_RULES + _MARKER_RULES
        for rule, pattern in rules:
            if pattern.search(line):
                findings.append(Finding(rule, location))
        if path.name == ".env.example":
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            _key, value = stripped.split("=", 1)
            if high_entropy_secret(value):
                findings.append(Finding("high-entropy-env", location))
    return findings


def scan_tree(root: Path) -> list[Finding]:
    """Scan a whole checkout or extracted bundle with no baseline.

    This strict mode is expected to fail on the current G0 HEAD until the
    existing private-content markers are removed. It does not accept a baseline.
    """
    return scan_paths(root, _scan_files(root))


def changed_files(repo: Path, base: str) -> list[Path]:
    """Return tracked files changed between base and HEAD, using the merge base.

    The base must be a full commit already present in the repository. A shallow
    checkout that lacks it fails closed instead of scanning an unknown range.
    """
    if not _FULL_SHA.fullmatch(base) or set(base) == {"0"}:
        raise OSError(_MISSING_BASE)
    present = _git(repo, "cat-file", "-e", f"{base}^{{commit}}")
    if present.returncode != 0:
        raise OSError(_MISSING_BASE)
    completed = _git(repo, "diff", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD")
    if completed.returncode != 0:
        detail = completed.stderr.strip() or "cannot list changed files"
        raise OSError(detail)
    files: list[Path] = []
    for relative in completed.stdout.splitlines():
        if not relative:
            continue
        path = repo / relative
        if path.is_file():
            files.append(path)
    return files


def rc_prerelease_violation(tag: str, prerelease: bool) -> Finding | None:
    """Reject a release-candidate tag that GitHub would present as a stable release."""
    if _RC_TAG.fullmatch(tag) and not prerelease:
        return Finding("rc-marked-stable", tag)
    return None


def parse_uv_lock(path: Path) -> list[tuple[str, str]]:
    """Return third-party name/version pairs from a uv lockfile."""
    packages: list[tuple[str, str]] = []
    name: str | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("name = "):
            name = line.split("=", 1)[1].strip().strip('"')
        elif line.startswith("version = ") and name:
            version = line.split("=", 1)[1].strip().strip('"')
            if name != "tangleark":
                packages.append((name, version))
            name = None
    return packages


def audit_packages(
    packages: list[tuple[str, str]],
    advisories: dict[str, list[str]],
) -> list[Finding]:
    """Return findings for packages named by an advisory map."""
    findings: list[Finding] = []
    for name, version in packages:
        identifiers = advisories.get(f"{name}@{version}", [])
        for identifier in identifiers:
            findings.append(Finding("dependency-vulnerability", f"{name}@{version} {identifier}"))
    return findings


def query_osv(packages: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Ask OSV for PyPI advisories. A transport failure raises OSError."""
    advisories: dict[str, list[str]] = {}
    for start in range(0, len(packages), 32):
        batch = packages[start : start + 32]
        payload = {
            "queries": [
                {"version": version, "package": {"name": name, "ecosystem": "PyPI"}}
                for name, version in batch
            ]
        }
        request = urllib.request.Request(
            OSV_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                body = json.load(response)
        except urllib.error.URLError as error:
            raise OSError(f"OSV query failed: {error}") from error
        for (name, version), result in zip(batch, body.get("results", []), strict=True):
            identifiers = [
                item.get("id", "") for item in result.get("vulns") or [] if item.get("id")
            ]
            if identifiers:
                advisories[f"{name}@{version}"] = identifiers
    return advisories


def _print_findings(findings: list[Finding]) -> int:
    """Print redacted findings and return the process status."""
    for finding in findings:
        print(finding.format())
    return 1 if findings else 0


def _repo_identity(repo: Path) -> tuple[str, str]:
    """Return one HEAD commit and the tree of that same commit object.

    HEAD is resolved once. The tree is read from that full SHA, so a later
    move of HEAD cannot pair this commit with a different tree.
    """
    resolved = _git(repo, "rev-parse", "--verify", "HEAD")
    commit = resolved.stdout.strip()
    if resolved.returncode != 0 or not _FULL_SHA.fullmatch(commit):
        raise OSError("repository has no HEAD")
    tree = _commit_tree(repo, commit)
    if tree is None:
        raise OSError("repository has no HEAD")
    return commit, tree


def _command_origin(args: argparse.Namespace) -> int:
    """Fail closed unless origin is an accepted form of the canonical repository."""
    result = _git(args.repo, "remote", "get-url", "origin")
    if result.returncode != 0:
        print("origin missing")
        return 1
    if canonical_origin(result.stdout.strip()) != CANONICAL_REPOSITORY:
        print("origin rejected")
        return 1
    print(CANONICAL_REPOSITORY)
    return 0


def _command_authenticate(args: argparse.Namespace) -> int:
    """Authenticate one tag. The command prints a reason, never a signature blob."""
    result = authenticate_release(
        args.repo,
        args.tag,
        args.expected_commit,
        set(args.trust or []),
    )
    print(result.reason)
    return 0 if result.ok else 1


def _tag_commit(repo: Path, tag: str) -> str | None:
    """Return the commit a release tag peels to, or None when it is absent."""
    if not _RELEASE_TAG.fullmatch(tag):
        return None
    peeled = _git(repo, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    if peeled.returncode != 0:
        return None
    value = peeled.stdout.strip()
    if not _FULL_SHA.fullmatch(value):
        return None
    return value


def _authenticated_projection(
    repo: Path,
    bundle: Path,
    tag: str,
    expected_commit: str,
    *,
    require_head: bool,
    pinned_commit: str | None = None,
    pinned_tree: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Return the commit tree and the digest that matched the bundle, or an error.

    Emit compares the commit and tree already pinned by the caller. This does
    not read HEAD again. The returned digest is the rebuilt archive digest
    after it matched the bundle, and the caller must record that value.
    """
    if _tag_commit(repo, tag) != expected_commit:
        return None, None, "tag commit does not equal the expected full SHA"
    commit_tree = _commit_tree(repo, expected_commit)
    if commit_tree is None:
        return None, None, "authenticated commit is not in this repository"
    if require_head:
        if pinned_commit != expected_commit:
            return None, None, "HEAD does not equal the authenticated commit"
        if pinned_tree != commit_tree:
            return None, None, "HEAD tree does not equal the authenticated commit"
    archive = release_archive_sha256(repo, tag, expected_commit)
    if archive is None:
        return None, None, "release archive of the authenticated tag could not be built"
    if archive != sha256_file(bundle):
        return None, None, "bundle is not the release archive of the authenticated tag"
    return commit_tree, archive, None


def compose_provenance(
    repo: Path,
    bundle: Path,
    *,
    tag: str | None,
    expected_commit: str | None,
    trusted_fingerprints: set[str],
    require_authentication: bool,
    reader: Callable[[Path, str], SignatureStatus] = read_git_signature,
) -> tuple[dict[str, object] | None, str | None]:
    """Build a provenance document, or an error that rejects the emit.

    Verified authentication is recorded only when the pinned HEAD is the signed
    commit and the supplied bundle matched that commit's release archive.
    The recorded digest is the digest that matched, not a later reread of the
    bundle. Requiring authentication with a missing tag, commit, or trust
    fingerprint fails closed instead of writing an unauthenticated document.
    """
    commit, tree = _repo_identity(repo)
    trusted = {item for item in trusted_fingerprints if item}
    if require_authentication and not (tag and expected_commit and trusted):
        return (
            None,
            "authenticated provenance requires a tag, expected full commit, "
            "and trusted fingerprint",
        )
    authentication = None
    bundle_sha256 = None
    if tag and expected_commit and trusted:
        authentication = authenticate_release(repo, tag, expected_commit, trusted, reader=reader)
        if authentication.ok:
            _commit_tree, bundle_sha256, error = _authenticated_projection(
                repo,
                bundle,
                tag,
                expected_commit,
                require_head=True,
                pinned_commit=commit,
                pinned_tree=tree,
            )
            if error or bundle_sha256 is None:
                return None, error or "provenance was not written"
        elif require_authentication:
            return None, authentication.reason
    if bundle_sha256 is None:
        bundle_sha256 = sha256_file(bundle)
    document = build_provenance(
        commit=commit,
        tree=tree,
        bundle_sha256=bundle_sha256,
        tag=tag,
        authentication=authentication,
    )
    return document, None


def _command_provenance_emit(args: argparse.Namespace) -> int:
    """Write provenance that keeps integrity and authentication apart."""
    document, error = compose_provenance(
        args.repo,
        args.bundle,
        tag=args.tag,
        expected_commit=args.expected_commit,
        trusted_fingerprints=set(args.trust or []),
        require_authentication=args.require_authentication,
    )
    if error or document is None:
        print(error or "provenance was not written")
        return 1
    args.output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(args.output)
    return 0


def _commit_tree(repo: Path, commit: str) -> str | None:
    """Return the tree of a full commit, or None when that commit is absent."""
    if not _FULL_SHA.fullmatch(commit):
        return None
    tree = _git(repo, "rev-parse", f"{commit}^{{tree}}")
    if tree.returncode != 0:
        return None
    value = tree.stdout.strip()
    if not _FULL_SHA.fullmatch(value):
        return None
    return value


def assess_provenance(
    repo: Path,
    bundle: Path,
    metadata: dict[str, object],
    *,
    tag: str | None,
    expected_commit: str | None,
    trusted_fingerprints: set[str],
    require_authentication: bool,
    reader: Callable[[Path, str], SignatureStatus] = read_git_signature,
) -> tuple[bool, bool, str]:
    """Verify integrity. Authentication also rebuilds the tag's release archive."""
    authentication = None
    expected_tree = None
    release_sha = None
    if require_authentication and tag and expected_commit and trusted_fingerprints:
        authentication = authenticate_release(
            repo, tag, expected_commit, trusted_fingerprints, reader=reader
        )
        if authentication.ok:
            expected_tree, release_sha, error = _authenticated_projection(
                repo, bundle, tag, expected_commit, require_head=False
            )
            if error:
                authentication = AuthResult(False, error)
                expected_tree = None
                release_sha = None
    return verify_provenance(
        metadata,
        bundle,
        require_authentication=require_authentication,
        authentication=authentication,
        expected_commit=expected_commit,
        expected_tree=expected_tree,
        tag=tag,
        release_sha256=release_sha,
    )


def _command_provenance_verify(args: argparse.Namespace) -> int:
    """Verify a bundle digest. Authentication rebuilds the signed tag's archive."""
    metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    integrity, authenticated, reason = assess_provenance(
        args.repo,
        args.bundle,
        metadata,
        tag=args.tag,
        expected_commit=args.expected_commit,
        trusted_fingerprints=set(args.trust or []),
        require_authentication=args.require_authentication,
    )
    print(reason)
    if not integrity:
        return 1
    if args.require_authentication and not authenticated:
        return 1
    return 0


def _command_evidence_verify(args: argparse.Namespace) -> int:
    """Validate a digest-pinned evidence envelope against the exact bundle."""
    errors: list[str] = []
    metadata: object = None
    if not _SHA256.fullmatch(args.evidence_sha256):
        errors.append("evidence_sha256: must be a lowercase SHA-256")
    try:
        actual_evidence_sha = sha256_file(args.evidence)
    except OSError:
        errors.append("evidence: unreadable")
    else:
        if actual_evidence_sha != args.evidence_sha256:
            errors.append("evidence: digest mismatch")
        try:
            metadata = json.loads(args.evidence.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            errors.append("evidence: invalid JSON")
    try:
        bundle_sha = sha256_file(args.bundle)
    except OSError:
        bundle_sha = ""
        errors.append("bundle: unreadable")
    result = validate_release_evidence(
        metadata,
        expected_tag=args.tag,
        expected_commit=args.expected_commit,
        bundle_sha256=bundle_sha,
    )
    combined = EvidenceResult(False, tuple(sorted(set([*errors, *result.errors]))))
    if not errors and result.accepted:
        combined = result
    print(json.dumps(combined.as_json(tag=args.tag, commit=args.expected_commit), sort_keys=True))
    return 0 if combined.accepted else 1


def _command_evidence_url_check(args: argparse.Namespace) -> int:
    """Fail unless a URL is one strict immutable public evidence location."""
    normalized = normalize_evidence_url(args.url)
    if normalized is None:
        print("evidence URL rejected")
        return 1
    print(normalized)
    return 0


def _command_scan(args: argparse.Namespace) -> int:
    """Scan a whole tree with no baseline and print rule locations only."""
    return _print_findings(scan_tree(args.root))


def _command_scan_changed(args: argparse.Namespace) -> int:
    """Scan tracked files changed since base. Any finding fails the command."""
    try:
        files = changed_files(args.repo, args.base)
    except OSError as error:
        print(f"scan-changed {error}")
        return 1
    return _print_findings(scan_paths(args.repo, files))


def _command_rc(args: argparse.Namespace) -> int:
    """Reject release-candidate metadata that is not marked prerelease."""
    finding = rc_prerelease_violation(args.tag, args.prerelease)
    if finding is None:
        return 0
    print(finding.format())
    return 1


def _command_audit(args: argparse.Namespace) -> int:
    """Audit a lockfile against a fixture map or the live OSV database."""
    packages = parse_uv_lock(args.lock)
    if args.fixture:
        advisories = json.loads(args.fixture.read_text(encoding="utf-8"))
    else:
        try:
            advisories = query_osv(packages)
        except OSError as error:
            print(f"dependency-audit {error}")
            return 1
    return _print_findings(audit_packages(packages, advisories))


def build_parser() -> argparse.ArgumentParser:
    """Return the hygiene command parser."""
    parser = argparse.ArgumentParser(description="TangleArk release hygiene")
    subparsers = parser.add_subparsers(dest="command", required=True)

    origin = subparsers.add_parser("origin-check")
    origin.add_argument("--repo", type=Path, default=Path())
    origin.set_defaults(func=_command_origin)

    authenticate = subparsers.add_parser("authenticate")
    authenticate.add_argument("--repo", type=Path, default=Path())
    authenticate.add_argument("--tag", required=True)
    authenticate.add_argument("--expected-commit", required=True)
    authenticate.add_argument("--trust", action="append")
    authenticate.set_defaults(func=_command_authenticate)

    emit = subparsers.add_parser("provenance-emit")
    emit.add_argument("--repo", type=Path, default=Path())
    emit.add_argument("--bundle", type=Path, required=True)
    emit.add_argument("--output", type=Path, required=True)
    emit.add_argument("--tag")
    emit.add_argument("--expected-commit")
    emit.add_argument("--trust", action="append")
    emit.add_argument("--require-authentication", action="store_true")
    emit.set_defaults(func=_command_provenance_emit)

    verify = subparsers.add_parser("provenance-verify")
    verify.add_argument("--bundle", type=Path, required=True)
    verify.add_argument("--metadata", type=Path, required=True)
    verify.add_argument("--repo", type=Path, default=Path())
    verify.add_argument("--tag")
    verify.add_argument("--expected-commit")
    verify.add_argument("--trust", action="append")
    verify.add_argument("--require-authentication", action="store_true")
    verify.set_defaults(func=_command_provenance_verify)

    evidence = subparsers.add_parser("evidence-verify")
    evidence.add_argument("--evidence", type=Path, required=True)
    evidence.add_argument("--evidence-sha256", required=True)
    evidence.add_argument("--bundle", type=Path, required=True)
    evidence.add_argument("--tag", required=True)
    evidence.add_argument("--expected-commit", required=True)
    evidence.set_defaults(func=_command_evidence_verify)

    evidence_url = subparsers.add_parser("evidence-url-check")
    evidence_url.add_argument("--url", required=True)
    evidence_url.set_defaults(func=_command_evidence_url_check)

    scan = subparsers.add_parser("scan-tree")
    scan.add_argument("--root", type=Path, required=True)
    scan.set_defaults(func=_command_scan)

    changed = subparsers.add_parser("scan-changed")
    changed.add_argument("--repo", type=Path, default=Path())
    changed.add_argument("--base", required=True)
    changed.set_defaults(func=_command_scan_changed)

    rc_metadata = subparsers.add_parser("rc-metadata")
    rc_metadata.add_argument("--tag", required=True)
    rc_metadata.add_argument("--prerelease", action="store_true")
    rc_metadata.set_defaults(func=_command_rc)

    audit = subparsers.add_parser("audit-lock")
    audit.add_argument("--lock", type=Path, required=True)
    audit.add_argument("--fixture", type=Path)
    audit.set_defaults(func=_command_audit)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one hygiene command."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
