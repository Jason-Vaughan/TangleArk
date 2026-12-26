"""Release authentication, provenance, and public-content hygiene."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "release_hygiene.py"
BUNDLE = ROOT / "scripts" / "build-release-bundle.sh"
IMAGE_IDENTITY = ROOT / "scripts" / "verify-docker-image-identity.py"
IMAGE_ARCHIVE = ROOT / "scripts" / "verify-docker-image-archive.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_ATTESTATION = ROOT / ".github" / "workflows" / "release-attestation.yml"
PRE_TAG_ARTIFACT = ROOT / ".github" / "workflows" / "pre-tag-artifact.yml"
RELEASE_KEY = ROOT / ".github" / "release-signing-key.asc"
RELEASE_FINGERPRINT = "FEA22F2ABAB00E7DB017556F139A02DEA33E9491"
EVIDENCE_TAG = "v0.1.2"
EVIDENCE_COMMIT = "b" * 40
RESTORED_COMMIT = "a" * 40
SYNTHETIC_HIGH_ENTROPY_VALUE = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY"
_SPEC = importlib.util.spec_from_file_location("release_hygiene", SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
hygiene = importlib.util.module_from_spec(_SPEC)
sys.modules["release_hygiene"] = hygiene
_SPEC.loader.exec_module(hygiene)


def _git(repo: Path, *args: str) -> str:
    """Run git in a temporary repository and return stripped stdout."""
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _workflow_step_script(workflow_path: Path, step_name: str) -> str:
    """Return the shell body of one named workflow step."""
    marker = f"      - name: {step_name}\n"
    section = workflow_path.read_text(encoding="utf-8").split(marker, 1)[1]
    lines = section.splitlines()
    run_index = lines.index("        run: |")
    body = []
    for line in lines[run_index + 1 :]:
        if not line.startswith("          "):
            break
        body.append(line[10:])
    return "\n".join(body)


def _repo(tmp_path: Path) -> Path:
    """Create a temporary repository with signing disabled."""
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    _git(repo, "config", "user.email", "release@example.com")
    _git(repo, "config", "user.name", "Release Hygiene")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "README").write_text("exact\n", encoding="utf-8")
    _git(repo, "add", "README")
    _git(repo, "commit", "-m", "initial")
    return repo


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    """Run the hygiene command and capture both streams."""
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _verify_image_identity(expected: str, repo_digests: object) -> subprocess.CompletedProcess[str]:
    """Run the same strict RepoDigests verifier used by the offline bundle builder."""
    return subprocess.run(
        [sys.executable, str(IMAGE_IDENTITY), expected],
        input=json.dumps(repo_digests),
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _docker_archive(
    path: Path,
    config: bytes,
    *,
    config_name: str | None = None,
    manifest: object | None = None,
) -> str:
    """Create one minimal Docker save archive and return its config ID."""
    config_id = hashlib.sha256(config).hexdigest()
    config_name = config_name or f"{config_id}.json"
    if manifest is None:
        manifest = [{"Config": config_name, "RepoTags": [], "Layers": ["layer.tar"]}]
    with tarfile.open(path, "w") as archive:
        for name, data in (
            ("manifest.json", json.dumps(manifest).encode()),
            (config_name, config),
            ("layer.tar", b"layer"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return f"sha256:{config_id}"


def _verify_image_archive(path: Path, expected: str) -> subprocess.CompletedProcess[str]:
    """Run the strict Docker save archive verifier."""
    return subprocess.run(
        [sys.executable, str(IMAGE_ARCHIVE), str(path), expected],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _release_evidence(bundle_sha256: str) -> dict[str, object]:
    """Return one complete exact-head evidence envelope."""
    return {
        "schema": "tangleark.release-evidence/1",
        "repository": "Jason-Vaughan/TangleArk",
        "tag": EVIDENCE_TAG,
        "commit": EVIDENCE_COMMIT,
        "author_identity": "candidate-author",
        "producer": {
            "identity": "release-producer",
            "run_id": "producer-100",
            "commit": EVIDENCE_COMMIT,
            "evidence_url": "https://github.com/Jason-Vaughan/TangleArk/actions/runs/100/attempts/1",
        },
        "artifact": {
            "name": f"tangleark-{EVIDENCE_TAG}.tar.gz",
            "commit": EVIDENCE_COMMIT,
            "sha256": bundle_sha256,
            "attestation": {
                "identity": "github-attestations-200",
                "repository": "Jason-Vaughan/TangleArk",
                "commit": EVIDENCE_COMMIT,
                "status": "verified",
                "subject_sha256": bundle_sha256,
                "url": "https://github.com/Jason-Vaughan/TangleArk/attestations/200",
            },
        },
        "ci": {
            "identity": "github-actions-101",
            "commit": EVIDENCE_COMMIT,
            "conclusion": "success",
            "url": "https://github.com/Jason-Vaughan/TangleArk/actions/runs/101/attempts/1",
        },
        "reviews": [
            {
                "identity": "reviewer-one",
                "commit": EVIDENCE_COMMIT,
                "decision": "approved",
                "url": "https://github.com/Jason-Vaughan/TangleArk/actions/runs/104/attempts/1",
            },
            {
                "identity": "reviewer-two",
                "commit": EVIDENCE_COMMIT,
                "decision": "approved",
                "url": "https://github.com/Jason-Vaughan/TangleArk/actions/runs/105/attempts/1",
            },
        ],
        "clean_host": {
            "host_id": "clean-host-01",
            "run_id": "clean-host-102",
            "commit": EVIDENCE_COMMIT,
            "status": "passed",
            "install_source": "release-artifact",
            "wan_disconnected": True,
            "rebooted": True,
            "second_lan_client": {"browse": True, "search": True},
            "evidence_url": "https://github.com/Jason-Vaughan/TangleArk/actions/runs/102/attempts/1",
        },
        "rollback": {
            "run_id": "rollback-103",
            "target_commit": EVIDENCE_COMMIT,
            "restored_commit": RESTORED_COMMIT,
            "forced_failure": True,
            "status": "passed",
            "health": "healthy",
            "evidence_url": "https://github.com/Jason-Vaughan/TangleArk/actions/runs/103/attempts/1",
        },
    }


def test_origin_accepts_only_the_canonical_repository_forms() -> None:
    """Accept the three canonical origin spellings and fail closed otherwise."""
    accepted = (
        "https://github.com/Jason-Vaughan/TangleArk",
        "https://github.com/Jason-Vaughan/TangleArk.git",
        "https://github.com/Jason-Vaughan/TangleArk/",
        "git@github.com:Jason-Vaughan/TangleArk",
        "git@github.com:Jason-Vaughan/TangleArk.git",
        "ssh://git@github.com/Jason-Vaughan/TangleArk",
        "ssh://git@github.com/Jason-Vaughan/TangleArk.git",
    )
    rejected = (
        "https://user:secret@github.com/Jason-Vaughan/TangleArk.git",
        "https://github.com/Jason-Vaughan/TangleArk.evil",
        "https://github.com/Jason-Vaughan/TangleArk.git.attacker",
        "https://www.github.com/Jason-Vaughan/TangleArk",
        "git://github.com/Jason-Vaughan/TangleArk.git",
        "file:///tmp/TangleArk",
        "ssh://git@github.com/Jason-Vaughan/TangleArk.git.attacker",
        "https://example.com/Jason-Vaughan/TangleArk",
        "HTTPS://github.com/Jason-Vaughan/TangleArk",
    )
    for url in accepted:
        assert hygiene.canonical_origin(url) == "Jason-Vaughan/TangleArk"
    for url in rejected:
        assert hygiene.canonical_origin(url) is None


@pytest.mark.requires_checkout
def test_origin_check_accepts_the_repo_flag_after_the_subcommand() -> None:
    """CI invokes origin-check with --repo following the subcommand."""
    completed = _run("origin-check", "--repo", str(ROOT))
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "Jason-Vaughan/TangleArk"


@pytest.mark.requires_checkout
def test_local_origin_matches_the_canonical_ssh_form() -> None:
    """The fleet checkout's origin is one of the accepted forms."""
    completed = subprocess.run(
        ["git", "remote", "get-url", "origin"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    assert hygiene.canonical_origin(completed.stdout.strip()) == "Jason-Vaughan/TangleArk"


@pytest.mark.parametrize(
    ("tag", "accepted"),
    [
        ("v0.1.1", True),
        ("v10.20.30", True),
        ("v01.2.3", False),
        ("v1.02.3", False),
        ("v1.2.03", False),
        ("v1.2.3-rc.1", False),
        ("1.2.3", False),
        ("v1.2", False),
        ("v1.2.3.4", False),
        ("v1.2.3\u0661", False),
    ],
)
def test_stable_release_tag_is_strict_semver(tag: str, accepted: bool) -> None:
    assert hygiene.stable_release_tag(tag) is accepted


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/100/attempts/1",
        "https://github.com/Jason-Vaughan/TangleArk/attestations/200",
        f"https://github.com/Jason-Vaughan/TangleArk/raw/{EVIDENCE_COMMIT}/evidence/release.json",
    ],
)
def test_evidence_url_validator_accepts_only_immutable_public_locations(url: str) -> None:
    assert hygiene.normalize_evidence_url(url) == url
    completed = _run("evidence-url-check", "--url", url)
    assert completed.returncode == 0
    assert completed.stdout.strip() == url


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/Jason-Vaughan/TangleArk/../OtherRepo/actions/runs/100",
        "https://github.com/Jason-Vaughan/TangleArk/%2e%2e/OtherRepo/actions/runs/100",
        "https://github.com/Jason-Vaughan/TangleArk/%2E%2E/OtherRepo/actions/runs/100",
        "https://github.com/Jason-Vaughan/TangleArk/%252e%252e/OtherRepo/actions/runs/100",
        "https://github.com/Jason-Vaughan/TangleArk/actions%2fruns/100",
        "https://github.com/Jason-Vaughan/TangleArk/actions%5Cruns/100",
        "https://github.com/Jason-Vaughan/TangleArk//actions/runs/100",
        "https://github.com/Jason-Vaughan/TangleArk/actions/./runs/100",
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/100/..",
        "https://github.com/Jason-Vaughan/TangleArk.evil/actions/runs/100",
        "https://github.com/Jason-Vaughan/TangleArkish/actions/runs/100",
        "https://github.com/Jason-Vaughan/OtherRepo/actions/runs/100",
        "https://github.com.evil/Jason-Vaughan/TangleArk/actions/runs/100",
        "https://user@github.com/Jason-Vaughan/TangleArk/actions/runs/100",
        "https://user:token@github.com/Jason-Vaughan/TangleArk/actions/runs/100",
        "https://github.com:443/Jason-Vaughan/TangleArk/actions/runs/100",
        "https://GITHUB.com/Jason-Vaughan/TangleArk/actions/runs/100",
        "http://github.com/Jason-Vaughan/TangleArk/actions/runs/100",
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/100?download=1",
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/100#receipt",
        "https://github.com/Jason-Vaughan/TangleArk/pull/1/reviews/2",
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/0/attempts/1",
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/0100/attempts/1",
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/100",
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/100/attempts/0",
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/100/attempts/01",
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/100/attempts/1/extra",
        f"https://github.com/Jason-Vaughan/TangleArk/raw/{EVIDENCE_COMMIT}/release.txt",
        f"https://github.com/Jason-Vaughan/TangleArk/raw/{EVIDENCE_COMMIT.upper()}/release.json",
    ],
)
def test_evidence_url_validator_rejects_ambiguous_and_near_match_locations(url: str) -> None:
    assert hygiene.normalize_evidence_url(url) is None
    completed = _run("evidence-url-check", "--url", url)
    assert completed.returncode == 1
    assert completed.stdout.strip() == "evidence URL rejected"


def test_release_evidence_accepts_one_exact_complete_envelope(tmp_path: Path) -> None:
    bundle = tmp_path / "tangleark-v0.1.2.tar.gz"
    bundle.write_bytes(b"exact release bundle")
    digest = hygiene.sha256_file(bundle)

    result = hygiene.validate_release_evidence(
        _release_evidence(digest),
        expected_tag=EVIDENCE_TAG,
        expected_commit=EVIDENCE_COMMIT,
        bundle_sha256=digest,
    )

    assert result.accepted is True
    assert result.errors == ()
    assert result.as_json(tag=EVIDENCE_TAG, commit=EVIDENCE_COMMIT)["accepted"] is True


def test_release_evidence_rejects_missing_and_unexpected_fields(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"bundle")
    digest = hygiene.sha256_file(bundle)
    cases: list[dict[str, object]] = []

    missing_root = copy.deepcopy(_release_evidence(digest))
    del missing_root["clean_host"]
    cases.append(missing_root)
    missing_nested = copy.deepcopy(_release_evidence(digest))
    del missing_nested["artifact"]["attestation"]["subject_sha256"]
    cases.append(missing_nested)
    unexpected = copy.deepcopy(_release_evidence(digest))
    unexpected["ci"]["unreviewed_override"] = True
    cases.append(unexpected)

    for document in cases:
        result = hygiene.validate_release_evidence(
            document,
            expected_tag=EVIDENCE_TAG,
            expected_commit=EVIDENCE_COMMIT,
            bundle_sha256=digest,
        )
        assert result.accepted is False
        assert any("missing" in error or "unexpected" in error for error in result.errors)


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("commit",), "c" * 40),
        (("producer", "commit"), "c" * 40),
        (("artifact", "commit"), "c" * 40),
        (("artifact", "attestation", "commit"), "c" * 40),
        (("ci", "commit"), "c" * 40),
        (("reviews", 0, "commit"), "c" * 40),
        (("clean_host", "commit"), "c" * 40),
        (("rollback", "target_commit"), "c" * 40),
    ],
)
def test_release_evidence_rejects_mismatched_phase_shas(
    tmp_path: Path, path: tuple[str | int, ...], value: str
) -> None:
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"bundle")
    digest = hygiene.sha256_file(bundle)
    document = _release_evidence(digest)
    target: object = document
    for part in path[:-1]:
        target = target[part]
    target[path[-1]] = value

    result = hygiene.validate_release_evidence(
        document,
        expected_tag=EVIDENCE_TAG,
        expected_commit=EVIDENCE_COMMIT,
        bundle_sha256=digest,
    )

    assert result.accepted is False
    assert any("mismatch" in error for error in result.errors)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("ci.conclusion", "failure"),
        ("artifact.attestation.status", "unverified"),
        ("clean_host.status", "failed"),
        ("clean_host.wan_disconnected", False),
        ("clean_host.rebooted", False),
        ("clean_host.second_lan_client.browse", False),
        ("clean_host.second_lan_client.search", False),
        ("rollback.forced_failure", False),
        ("rollback.status", "failed"),
        ("rollback.health", "unhealthy"),
    ],
)
def test_release_evidence_rejects_failed_results(tmp_path: Path, field: str, value: object) -> None:
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"bundle")
    digest = hygiene.sha256_file(bundle)
    document = _release_evidence(digest)
    target: object = document
    parts = field.split(".")
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = value

    result = hygiene.validate_release_evidence(
        document,
        expected_tag=EVIDENCE_TAG,
        expected_commit=EVIDENCE_COMMIT,
        bundle_sha256=digest,
    )

    assert result.accepted is False


def test_release_evidence_requires_two_independent_reviews(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"bundle")
    digest = hygiene.sha256_file(bundle)
    duplicate = _release_evidence(digest)
    duplicate["reviews"][1]["identity"] = "REVIEWER-ONE"
    self_review = _release_evidence(digest)
    self_review["reviews"][0]["identity"] = "candidate-author"
    single = _release_evidence(digest)
    single["reviews"] = single["reviews"][:1]

    for document, expected in (
        (duplicate, "duplicate reviewer"),
        (self_review, "self-review"),
        (single, "exactly two"),
    ):
        result = hygiene.validate_release_evidence(
            document,
            expected_tag=EVIDENCE_TAG,
            expected_commit=EVIDENCE_COMMIT,
            bundle_sha256=digest,
        )
        assert result.accepted is False
        assert any(expected in error for error in result.errors)


def test_release_evidence_requires_distinct_review_receipts(tmp_path: Path) -> None:
    """Two identities cannot present the same or an ambiguous receipt URL."""
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"bundle")
    digest = hygiene.sha256_file(bundle)
    duplicate = _release_evidence(digest)
    duplicate["reviews"][1]["url"] = duplicate["reviews"][0]["url"]
    normalized_equivalent = _release_evidence(digest)
    normalized_equivalent["reviews"][1]["url"] = (
        "https://github.com/Jason-Vaughan/TangleArk/actions/runs/104/attempts/2/../1"
    )

    duplicate_result = hygiene.validate_release_evidence(
        duplicate,
        expected_tag=EVIDENCE_TAG,
        expected_commit=EVIDENCE_COMMIT,
        bundle_sha256=digest,
    )
    assert duplicate_result.accepted is False
    assert "evidence.reviews: duplicate review receipt URL" in duplicate_result.errors

    equivalent_result = hygiene.validate_release_evidence(
        normalized_equivalent,
        expected_tag=EVIDENCE_TAG,
        expected_commit=EVIDENCE_COMMIT,
        bundle_sha256=digest,
    )
    assert equivalent_result.accepted is False
    assert any("invalid canonical evidence URL" in error for error in equivalent_result.errors)


def test_release_evidence_rejects_repository_path_escape(tmp_path: Path) -> None:
    """Share's traversal probe cannot escape the canonical repository path."""
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"bundle")
    digest = hygiene.sha256_file(bundle)
    document = _release_evidence(digest)
    document["producer"]["evidence_url"] = (
        "https://github.com/Jason-Vaughan/TangleArk/../OtherRepo/actions/runs/100"
    )

    result = hygiene.validate_release_evidence(
        document,
        expected_tag=EVIDENCE_TAG,
        expected_commit=EVIDENCE_COMMIT,
        bundle_sha256=digest,
    )
    assert result.accepted is False
    assert "evidence.producer.evidence_url: invalid canonical evidence URL" in result.errors


def test_release_evidence_binds_bundle_attestation_and_rollback(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"bundle")
    digest = hygiene.sha256_file(bundle)
    wrong_bundle = _release_evidence("c" * 64)
    wrong_attestation = _release_evidence(digest)
    wrong_attestation["artifact"]["attestation"]["subject_sha256"] = "d" * 64
    same_rollback = _release_evidence(digest)
    same_rollback["rollback"]["restored_commit"] = EVIDENCE_COMMIT

    for document in (wrong_bundle, wrong_attestation, same_rollback):
        result = hygiene.validate_release_evidence(
            document,
            expected_tag=EVIDENCE_TAG,
            expected_commit=EVIDENCE_COMMIT,
            bundle_sha256=digest,
        )
        assert result.accepted is False


def test_evidence_verify_cli_rejects_a_forged_digest(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"bundle")
    evidence = tmp_path / "evidence.json"
    evidence.write_text(
        json.dumps(_release_evidence(hygiene.sha256_file(bundle))), encoding="utf-8"
    )
    pinned_digest = hygiene.sha256_file(evidence)
    accepted = _run(
        "evidence-verify",
        "--evidence",
        str(evidence),
        "--evidence-sha256",
        pinned_digest,
        "--bundle",
        str(bundle),
        "--tag",
        EVIDENCE_TAG,
        "--expected-commit",
        EVIDENCE_COMMIT,
    )
    assert accepted.returncode == 0, accepted.stdout
    assert json.loads(accepted.stdout)["accepted"] is True

    forged = _release_evidence(hygiene.sha256_file(bundle))
    forged["reviews"][0]["identity"] = "candidate-author"
    evidence.write_text(json.dumps(forged), encoding="utf-8")
    rejected = _run(
        "evidence-verify",
        "--evidence",
        str(evidence),
        "--evidence-sha256",
        pinned_digest,
        "--bundle",
        str(bundle),
        "--tag",
        EVIDENCE_TAG,
        "--expected-commit",
        EVIDENCE_COMMIT,
    )
    result = json.loads(rejected.stdout)
    assert rejected.returncode == 1
    assert result["accepted"] is False
    assert "evidence: digest mismatch" in result["errors"]


def test_signature_checks_stay_on_the_pinned_tag_object() -> None:
    """Type, peel, and verify keep using the resolved object after the ref moves."""
    tag_object = "a" * 40
    commit = "b" * 40
    moved = "c" * 40
    calls: list[tuple[str, ...]] = []
    original = hygiene._git

    def fake(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
        del repo
        calls.append(args)
        if args == ("rev-parse", "--verify", "refs/tags/v0.1.0^{tag}"):
            return subprocess.CompletedProcess(args, 0, tag_object + "\n", "")
        if any("refs/tags/" in arg for arg in args):
            return subprocess.CompletedProcess(args, 0, moved + "\n", "")
        if args == ("cat-file", "-t", tag_object):
            return subprocess.CompletedProcess(args, 0, "tag\n", "")
        if args == ("rev-parse", "--verify", f"{tag_object}^{{commit}}"):
            return subprocess.CompletedProcess(args, 0, commit + "\n", "")
        if args == ("verify-tag", "--raw", tag_object):
            return subprocess.CompletedProcess(args, 0, "[GNUPG:] VALIDSIG ABCDEF\n", "")
        return subprocess.CompletedProcess(args, 1, "", "unexpected")

    hygiene._git = fake
    try:
        status = hygiene.read_git_signature(Path("."), "v0.1.0")
    finally:
        hygiene._git = original

    assert status.annotated is True
    assert status.verified is True
    assert status.fingerprint == "ABCDEF"
    assert status.peeled_commit == commit
    assert calls[0] == ("rev-parse", "--verify", "refs/tags/v0.1.0^{tag}")
    assert all(all("refs/tags/" not in arg for arg in call) for call in calls[1:])
    assert ("verify-tag", "--raw", tag_object) in calls


def test_repo_identity_derives_the_tree_from_the_pinned_head(tmp_path: Path) -> None:
    """A moved HEAD cannot supply the tree for the commit already resolved."""
    commit = "a" * 40
    tree = "b" * 40
    moved = "c" * 40
    calls: list[tuple[str, ...]] = []
    original = hygiene._git

    def fake(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
        del repo
        calls.append(args)
        if args == ("rev-parse", "--verify", "HEAD"):
            return subprocess.CompletedProcess(args, 0, commit + "\n", "")
        if any("HEAD" in arg for arg in args):
            return subprocess.CompletedProcess(args, 0, moved + "\n", "")
        if args == ("rev-parse", f"{commit}^{{tree}}"):
            return subprocess.CompletedProcess(args, 0, tree + "\n", "")
        return subprocess.CompletedProcess(args, 1, "", "unexpected")

    hygiene._git = fake
    try:
        got_commit, got_tree = hygiene._repo_identity(Path("."))
    finally:
        hygiene._git = original

    assert (got_commit, got_tree) == (commit, tree)
    assert calls[0] == ("rev-parse", "--verify", "HEAD")
    assert all("HEAD" not in arg for call in calls[1:] for arg in call)
    repo = _repo(tmp_path)
    real_commit = _git(repo, "rev-parse", "HEAD")
    real_tree = _git(repo, "rev-parse", "HEAD^{tree}")
    assert hygiene._repo_identity(repo) == (real_commit, real_tree)


def test_lightweight_and_unsigned_tags_are_rejected(tmp_path: Path) -> None:
    """A publishable tag is annotated; an unsigned annotated tag still fails."""
    repo = _repo(tmp_path)
    commit = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "v0.1.0")
    lightweight = hygiene.authenticate_release(repo, "v0.1.0", commit, {"ABC"})
    assert lightweight.ok is False
    assert "lightweight" in lightweight.reason

    _git(repo, "tag", "-d", "v0.1.0")
    _git(repo, "tag", "-a", "v0.1.0", "-m", "release")
    unsigned = hygiene.authenticate_release(repo, "v0.1.0", commit, {"ABC"})
    assert unsigned.ok is False
    assert "did not verify" in unsigned.reason


def test_tag_commit_mismatch_and_untrusted_signer_fail(tmp_path: Path) -> None:
    """The peeled commit and the trusted fingerprint are both mandatory."""
    repo = _repo(tmp_path)
    commit = _git(repo, "rev-parse", "HEAD")
    other = "a" * 40

    def trusted(repo_path: Path, tag: str) -> hygiene.SignatureStatus:
        assert repo_path == repo
        assert tag == "v0.1.0"
        return hygiene.SignatureStatus(True, True, "ABC", commit, "annotated")

    mismatch = hygiene.authenticate_release(repo, "v0.1.0", other, {"ABC"}, reader=trusted)
    assert mismatch.ok is False
    assert "does not equal" in mismatch.reason

    untrusted = hygiene.authenticate_release(repo, "v0.1.0", commit, set(), reader=trusted)
    assert untrusted.ok is False
    assert "not trusted" in untrusted.reason

    accepted = hygiene.authenticate_release(repo, "v0.1.0", commit, {"ABC"}, reader=trusted)
    assert accepted.ok is True
    assert accepted.fingerprint == "ABC"

    short = hygiene.authenticate_release(repo, "v0.1.0", "abc", {"ABC"}, reader=trusted)
    assert short.ok is False
    assert "full" in short.reason


def test_checksum_equality_is_not_publisher_authentication(tmp_path: Path) -> None:
    """A matching bundle digest stays integrity and fails closed when auth is required."""
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"archive-bytes")
    digest = hygiene.sha256_file(bundle)
    document = hygiene.build_provenance(
        commit="b" * 40,
        tree="c" * 40,
        bundle_sha256=digest,
        tag="v0.1.0-rc.1",
        authentication=None,
    )
    assert document["excluded_from_bundle"] == [".tangleclaw"]
    assert document["authentication"]["status"] == "absent"
    assert "not publisher authentication" in document["authentication"]["reason"]

    integrity, authenticated, reason = hygiene.verify_provenance(
        document, bundle, require_authentication=False
    )
    assert integrity is True
    assert authenticated is False
    assert "authentication is absent" in reason

    integrity, authenticated, reason = hygiene.verify_provenance(
        document, bundle, require_authentication=True
    )
    assert integrity is True
    assert authenticated is False
    assert "not publisher authentication" in reason

    document["bundle_sha256"] = "d" * 64
    integrity, _authenticated, reason = hygiene.verify_provenance(
        document, bundle, require_authentication=False
    )
    assert integrity is False
    assert "does not match" in reason


def test_hand_edited_provenance_cannot_authenticate(tmp_path: Path) -> None:
    """Forged status and fingerprint fields do not authenticate a bundle."""
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"archive-bytes")
    digest = hygiene.sha256_file(bundle)
    commit = "b" * 40
    tree = "c" * 40
    tag = "v0.1.0-rc.1"
    document = hygiene.build_provenance(
        commit=commit,
        tree=tree,
        bundle_sha256=digest,
        tag=tag,
        authentication=None,
    )
    assert document["authentication"]["status"] == "absent"
    document["authentication"] = {
        "status": "verified",
        "fingerprint": "FORGED",
        "reason": "edited",
    }
    forged = hygiene.verify_provenance(document, bundle, require_authentication=True)
    assert forged[0] is True
    assert forged[1] is False
    assert "not publisher authentication" in forged[2]
    assert "FORGED" not in forged[2]

    ignored = hygiene.verify_provenance(document, bundle, require_authentication=False)
    assert ignored[1] is False
    assert "authentication is absent" in ignored[2]

    accepted = hygiene.verify_provenance(
        document,
        bundle,
        require_authentication=True,
        authentication=hygiene.AuthResult(True, "signed tag verified", "ABC"),
        expected_commit=commit,
        expected_tree=tree,
        tag=tag,
    )
    assert accepted[1] is False
    assert "could not be built" in accepted[2]

    for field, value, needle in (
        ("commit", "d" * 40, "commit"),
        ("tree", "e" * 40, "tree"),
        ("tag", "v9.9.9", "tag"),
        ("repository", "other/repo", "repository"),
    ):
        edited = dict(document)
        edited[field] = value
        mismatch = hygiene.verify_provenance(
            edited,
            bundle,
            require_authentication=True,
            authentication=hygiene.AuthResult(True, "signed tag verified", "ABC"),
            expected_commit=commit,
            expected_tree=tree,
            tag=tag,
        )
        assert mismatch[1] is False
        assert needle in mismatch[2]

    metadata_path = tmp_path / "provenance.json"
    metadata_path.write_text(json.dumps(document), encoding="utf-8")
    command = _run(
        "provenance-verify",
        "--bundle",
        str(bundle),
        "--metadata",
        str(metadata_path),
        "--require-authentication",
    )
    assert command.returncode == 1
    assert "FORGED" not in command.stdout
    assert "not publisher authentication" in command.stdout

    repo = _repo(tmp_path)
    head = _git(repo, "rev-parse", "HEAD")
    real_tree = _git(repo, "rev-parse", "HEAD^{tree}")
    _git(repo, "tag", "-a", "v0.1.0", "-m", "release")
    bound = hygiene.build_provenance(
        commit=head,
        tree=real_tree,
        bundle_sha256=digest,
        tag="v0.1.0",
        authentication=None,
    )
    bound["authentication"] = {
        "status": "verified",
        "fingerprint": "FORGED",
        "reason": "edited",
    }
    bound_path = tmp_path / "bound.json"
    bound_path.write_text(json.dumps(bound), encoding="utf-8")
    rejected = _run_in(
        repo,
        "provenance-verify",
        "--repo",
        str(repo),
        "--bundle",
        str(bundle),
        "--metadata",
        str(bound_path),
        "--tag",
        "v0.1.0",
        "--expected-commit",
        head,
        "--trust",
        "FORGED",
        "--require-authentication",
    )
    assert rejected.returncode == 1
    assert "did not verify" in rejected.stdout
    assert "FORGED" not in rejected.stdout


def _verified_reader(commit: str):
    """Return a signature reader that stands in for one trusted signed tag."""

    def reader(repo: Path, tag: str) -> hygiene.SignatureStatus:
        del repo, tag
        return hygiene.SignatureStatus(True, True, "ABC", commit, "annotated")

    return reader


def test_signed_tag_does_not_authenticate_an_unrelated_bundle(tmp_path: Path) -> None:
    """A valid tag cannot bless another bundle whose metadata digest was edited to match."""
    repo = _repo(tmp_path)
    private = repo / ".tangleclaw"
    private.mkdir()
    (private / "plan.md").write_text("internal\n", encoding="utf-8")
    _git(repo, "add", ".tangleclaw")
    _git(repo, "commit", "-m", "metadata")
    _git(repo, "tag", "-a", "v0.1.0", "-m", "release")
    commit = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", "HEAD^{tree}")
    built = subprocess.run(
        [str(BUNDLE), "v0.1.0"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    bundle = repo / "dist" / "tangleark-v0.1.0.tar.gz"
    assert hygiene.release_archive_sha256(repo, "v0.1.0", commit) == hygiene.sha256_file(bundle)
    listed = subprocess.run(
        ["tar", "-tzf", str(bundle)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert all(".tangleclaw" not in name for name in listed.stdout.splitlines())

    alternate = tmp_path / "alternate.tar.gz"
    alternate.write_bytes(bundle.read_bytes() + b"extra")
    forged = hygiene.build_provenance(
        commit=commit,
        tree=tree,
        bundle_sha256=hygiene.sha256_file(alternate),
        tag="v0.1.0",
        authentication=None,
    )
    forged["authentication"] = {"status": "verified", "fingerprint": "ABC", "reason": "edited"}
    integrity, authenticated, reason = hygiene.assess_provenance(
        repo,
        alternate,
        forged,
        tag="v0.1.0",
        expected_commit=commit,
        trusted_fingerprints={"ABC"},
        require_authentication=True,
        reader=_verified_reader(commit),
    )
    assert integrity is True
    assert authenticated is False
    assert "not the release archive" in reason
    assert "ABC" not in reason

    honest = hygiene.build_provenance(
        commit=commit,
        tree=tree,
        bundle_sha256=hygiene.sha256_file(bundle),
        tag="v0.1.0",
        authentication=None,
    )
    honest["authentication"] = forged["authentication"]
    confirmed = hygiene.assess_provenance(
        repo,
        bundle,
        honest,
        tag="v0.1.0",
        expected_commit=commit,
        trusted_fingerprints={"ABC"},
        require_authentication=True,
        reader=_verified_reader(commit),
    )
    assert confirmed[0] is True
    assert confirmed[1] is True
    assert "release archive" in confirmed[2]


def test_authenticated_emit_rejects_a_different_head(tmp_path: Path) -> None:
    """A signed tag at commit A does not authenticate provenance emitted at HEAD B."""
    repo = _repo(tmp_path)
    _git(repo, "tag", "-a", "v0.1.0", "-m", "release")
    commit_a = _git(repo, "rev-parse", "HEAD")
    (repo / "README").write_text("later\n", encoding="utf-8")
    _git(repo, "add", "README")
    _git(repo, "commit", "-m", "later")
    assert _git(repo, "rev-parse", "HEAD") != commit_a
    decoy = tmp_path / "decoy.tar.gz"
    decoy.write_bytes(b"not-the-archive")
    document, error = hygiene.compose_provenance(
        repo,
        decoy,
        tag="v0.1.0",
        expected_commit=commit_a,
        trusted_fingerprints={"ABC"},
        require_authentication=True,
        reader=_verified_reader(commit_a),
    )
    assert document is None
    assert error is not None
    assert "HEAD does not equal" in error

    _git(repo, "switch", "--detach", commit_a)
    document, error = hygiene.compose_provenance(
        repo,
        decoy,
        tag="v0.1.0",
        expected_commit=commit_a,
        trusted_fingerprints={"ABC"},
        require_authentication=True,
        reader=_verified_reader(commit_a),
    )
    assert document is None
    assert error is not None
    assert "not the release archive" in error

    built = subprocess.run(
        [str(BUNDLE), "v0.1.0"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    bundle = repo / "dist" / "tangleark-v0.1.0.tar.gz"
    document, error = hygiene.compose_provenance(
        repo,
        bundle,
        tag="v0.1.0",
        expected_commit=commit_a,
        trusted_fingerprints={"ABC"},
        require_authentication=True,
        reader=_verified_reader(commit_a),
    )
    assert error is None
    assert document is not None
    assert document["commit"] == commit_a
    assert document["authentication"]["status"] == "verified"


def test_release_archive_follows_the_commit_after_the_tag_moves(tmp_path: Path) -> None:
    """The rebuilt archive is the authenticated commit, not the current tag ref."""
    repo = _repo(tmp_path)
    _git(repo, "tag", "-a", "v0.1.0", "-m", "release")
    commit_a = _git(repo, "rev-parse", "HEAD")
    built = subprocess.run(
        [str(BUNDLE), "v0.1.0"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    original = hygiene.sha256_file(repo / "dist" / "tangleark-v0.1.0.tar.gz")
    assert hygiene.release_archive_sha256(repo, "v0.1.0", commit_a) == original
    (repo / "README").write_text("later\n", encoding="utf-8")
    _git(repo, "add", "README")
    _git(repo, "commit", "-m", "later")
    commit_b = _git(repo, "rev-parse", "HEAD")
    _git(repo, "tag", "-f", "-a", "v0.1.0", "-m", "moved")
    assert _git(repo, "rev-parse", "refs/tags/v0.1.0^{commit}") == commit_b
    assert hygiene.release_archive_sha256(repo, "v0.1.0", commit_a) == original
    assert hygiene.release_archive_sha256(repo, "v0.1.0", commit_b) != original


def test_bundle_script_archives_the_captured_commit_when_the_tag_moves(tmp_path: Path) -> None:
    """The bundler archives the commit it validated, not the tag ref afterward."""
    text = BUNDLE.read_text(encoding="utf-8")
    assert "archive_ref=$tag_commit" in text
    assert "archive_ref=$tag_ref" not in text

    repo = _repo(tmp_path)
    _git(repo, "tag", "-a", "v0.1.0", "-m", "release")
    commit_a = _git(repo, "rev-parse", "HEAD")
    (repo / "README").write_text("later\n", encoding="utf-8")
    _git(repo, "add", "README")
    _git(repo, "commit", "-m", "later")
    commit_b = _git(repo, "rev-parse", "HEAD")
    _git(repo, "switch", "--detach", commit_a)
    real_git = shutil.which("git")
    assert real_git is not None
    log = tmp_path / "archive-args"
    wrapper_dir = tmp_path / "bin"
    wrapper_dir.mkdir()
    wrapper = wrapper_dir / "git"
    wrapper.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = archive ]; then\n'
        f'  printf "%s\\n" "$@" > "{log}"\n'
        f'  "{real_git}" tag -f -a v0.1.0 -m moved "{commit_b}"\n'
        "fi\n"
        f'exec "{real_git}" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = str(wrapper_dir) + os.pathsep + env.get("PATH", "")
    built = subprocess.run(
        [str(BUNDLE), "v0.1.0"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    assert _git(repo, "rev-parse", "refs/tags/v0.1.0^{commit}") == commit_b
    recorded = log.read_text(encoding="utf-8")
    assert commit_a in recorded
    assert "refs/tags/v0.1.0" not in recorded
    bundle = repo / "dist" / "tangleark-v0.1.0.tar.gz"
    assert hygiene.sha256_file(bundle) == hygiene.release_archive_sha256(repo, "v0.1.0", commit_a)
    assert hygiene.sha256_file(bundle) != hygiene.release_archive_sha256(repo, "v0.1.0", commit_b)


def test_authenticated_emit_keeps_the_pinned_commit_and_digest(tmp_path: Path) -> None:
    """A moved HEAD or a replaced bundle cannot change an authenticated emit."""
    repo = _repo(tmp_path)
    _git(repo, "tag", "-a", "v0.1.0", "-m", "release")
    commit = _git(repo, "rev-parse", "HEAD")
    tree = _git(repo, "rev-parse", "HEAD^{tree}")
    built = subprocess.run(
        [str(BUNDLE), "v0.1.0"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert built.returncode == 0, built.stderr
    bundle = repo / "dist" / "tangleark-v0.1.0.tar.gz"
    matched = hygiene.sha256_file(bundle)
    calls = {"identity": 0, "bundle": 0}
    original_identity = hygiene._repo_identity
    original_sha = hygiene.sha256_file

    def identity(path: Path) -> tuple[str, str]:
        calls["identity"] += 1
        if calls["identity"] == 1:
            return commit, tree
        return "d" * 40, "e" * 40

    def hashing(path: Path) -> str:
        value = original_sha(path)
        if path == bundle:
            calls["bundle"] += 1
            if calls["bundle"] > 1:
                return "ab" * 32
        return value

    hygiene._repo_identity = identity
    hygiene.sha256_file = hashing
    try:
        document, error = hygiene.compose_provenance(
            repo,
            bundle,
            tag="v0.1.0",
            expected_commit=commit,
            trusted_fingerprints={"ABC"},
            require_authentication=True,
            reader=_verified_reader(commit),
        )
    finally:
        hygiene._repo_identity = original_identity
        hygiene.sha256_file = original_sha

    assert error is None
    assert document is not None
    assert calls == {"identity": 1, "bundle": 1}
    assert document["commit"] == commit
    assert document["tree"] == tree
    assert document["bundle_sha256"] == matched
    assert document["authentication"]["status"] == "verified"


def test_authenticated_emit_requires_tag_commit_and_trust(tmp_path: Path) -> None:
    """Requiring authentication with a missing input does not write provenance."""
    repo = _repo(tmp_path)
    bundle = tmp_path / "bundle.tar.gz"
    bundle.write_bytes(b"bytes")
    output = tmp_path / "out.json"
    base = [
        "provenance-emit",
        "--repo",
        str(repo),
        "--bundle",
        str(bundle),
        "--output",
        str(output),
    ]
    missing = (
        [*base, "--require-authentication"],
        [*base, "--tag", "v0.1.0", "--require-authentication"],
        [*base, "--expected-commit", "a" * 40, "--require-authentication"],
        [*base, "--tag", "v0.1.0", "--expected-commit", "a" * 40, "--require-authentication"],
    )
    for args in missing:
        output.unlink(missing_ok=True)
        completed = _run_in(repo, *args)
        assert completed.returncode == 1
        assert not output.exists()
        assert "requires a tag" in completed.stdout
    completed = _run_in(repo, *base)
    assert completed.returncode == 0, completed.stderr
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["authentication"]["status"] == "absent"


def test_rc_metadata_marked_stable_is_a_finding() -> None:
    """An rc tag presented as a stable release is rejected, and a real prerelease is not."""
    violation = hygiene.rc_prerelease_violation("v0.1.0-rc.4", False)
    assert violation is not None
    assert violation.format() == "rc-marked-stable v0.1.0-rc.4"
    assert hygiene.rc_prerelease_violation("v0.1.0-rc.4", True) is None
    assert hygiene.rc_prerelease_violation("v0.1.0", False) is None


def test_high_entropy_env_values_are_secrets_and_placeholders_are_not() -> None:
    """Generated values fail; long lowercase placeholders do not."""
    placeholder = "archive-manager-token-" + ("a" * 24)
    assert len(placeholder) >= 24
    assert hygiene.high_entropy_secret(placeholder) is False
    assert hygiene.high_entropy_secret(SYNTHETIC_HIGH_ENTROPY_VALUE) is True
    assert hygiene.high_entropy_secret("short") is False
    example = ROOT / "deploy" / ".env.example"
    findings = hygiene.scan_paths(ROOT, [example])
    assert [item.rule for item in findings if item.rule == "high-entropy-env"] == []


def test_scanner_rejects_markers_without_printing_them(tmp_path: Path) -> None:
    """Fixture trees fail closed, and the command output contains no secret value."""
    root = tmp_path / "tree"
    private = root / ".tangleclaw"
    private.mkdir(parents=True)
    (private / "note.txt").write_text("session\n", encoding="utf-8")
    marker = "tail" + "scale"
    host = "archive." + "lan"
    address = "192" + ".168.10.10"
    token = "ghp_" + ("A" * 24)
    key = "-----BEGIN " + "RSA PRIVATE KEY-----\nabc\n"
    env = root / "deploy"
    env.mkdir()
    (env / ".env.example").write_text(
        "SAFE=../archive\nTOKEN=" + SYNTHETIC_HIGH_ENTROPY_VALUE + "\n",
        encoding="utf-8",
    )
    (root / "notes.txt").write_text(
        f"{marker}\n{host}\n{address}\n{token}\n{key}\n",
        encoding="utf-8",
    )
    benign = root / "benign.txt"
    benign.write_text(
        "books.filter.lang\nurl_internal_entries\nmonadic parser\nlanguageName\n"
        "http://127.0.0.1/status\nlocalhost\n10 widgets\n",
        encoding="utf-8",
    )

    findings = hygiene.scan_tree(root)
    rendered = "\n".join(item.format() for item in findings)
    assert "tracked-tangleclaw .tangleclaw/note.txt" in rendered
    assert f"{'tail' + 'scale'} notes.txt:" in rendered
    assert "internal-host notes.txt:" in rendered
    assert "lan-address notes.txt:" in rendered
    assert "github-token notes.txt:" in rendered
    assert "private-key notes.txt:" in rendered
    assert "high-entropy-env deploy/.env.example:" in rendered
    assert "benign.txt" not in rendered
    assert host not in rendered
    assert address not in rendered
    assert token not in rendered
    assert "PRIVATE KEY" not in rendered

    completed = _run("scan-tree", "--root", str(root))
    assert completed.returncode == 1
    assert token not in completed.stdout
    assert host not in completed.stdout
    assert address not in completed.stdout


def test_lock_fixture_fails_on_a_reported_vulnerability_and_skips_the_local_package(
    tmp_path: Path,
) -> None:
    """The audit path is offline in tests and still fails when the fixture names a package."""
    lock = tmp_path / "uv.lock"
    lock.write_text(
        "\n".join(
            (
                "version = 1",
                "[[package]]",
                'name = "attrs"',
                'version = "26.1.0"',
                "[[package]]",
                'name = "tangleark"',
                'version = "0.1.0"',
                "",
            )
        ),
        encoding="utf-8",
    )
    failing = tmp_path / "failing.json"
    failing.write_text('{"attrs@26.1.0": ["PYSEC-TEST"]}\n', encoding="utf-8")
    clean = tmp_path / "clean.json"
    clean.write_text("{}\n", encoding="utf-8")

    failed = _run("audit-lock", "--lock", str(lock), "--fixture", str(failing))
    assert failed.returncode == 1
    assert "dependency-vulnerability attrs@26.1.0 PYSEC-TEST" in failed.stdout
    assert "tangleark" not in failed.stdout

    passed = _run("audit-lock", "--lock", str(lock), "--fixture", str(clean))
    assert passed.returncode == 0
    assert passed.stdout == ""


def test_release_archive_omits_tracked_tangleclaw_metadata(tmp_path: Path) -> None:
    """The published archive drops .tangleclaw without deleting it from the commit."""
    repo = _repo(tmp_path)
    metadata = repo / ".tangleclaw"
    metadata.mkdir()
    (metadata / "plan.md").write_text("internal plan\n", encoding="utf-8")
    _git(repo, "add", ".tangleclaw")
    _git(repo, "commit", "-m", "plan")
    completed = subprocess.run(
        [str(BUNDLE), "v0.1.0", "--candidate"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    archive = repo / "dist" / "tangleark-v0.1.0.tar.gz"
    listed = subprocess.run(
        ["tar", "-tzf", str(archive)],
        capture_output=True,
        text=True,
        check=True,
    )
    names = listed.stdout.splitlines()
    assert any(name.endswith("README") for name in names)
    assert all(".tangleclaw" not in name for name in names)
    assert (metadata / "plan.md").is_file()


def _run_in(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run the hygiene command against an explicit repository."""
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )


def test_changed_file_scan_rejects_a_new_marker_and_ignores_the_base(tmp_path: Path) -> None:
    """CI scans the merge-base diff, so an old marker outside the diff is not normalized."""
    repo = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    leaked = repo / "notes.txt"
    leaked.write_text("archive." + "lan\n", encoding="utf-8")
    _git(repo, "add", "notes.txt")
    _git(repo, "commit", "-m", "add marker")
    findings = hygiene.scan_paths(repo, hygiene.changed_files(repo, base))
    rendered = "\n".join(item.format() for item in findings)
    assert "internal-host notes.txt:" in rendered
    assert "README" not in rendered

    completed = _run_in(repo, "scan-changed", "--repo", str(repo), "--base", base)
    assert completed.returncode == 1
    assert "archive." + "lan" not in completed.stdout


def test_missing_or_invalid_base_fails_clearly(tmp_path: Path) -> None:
    """A scan whose base commit is absent names that failure and exits non-zero."""
    repo = _repo(tmp_path)
    missing = "a" * 40
    try:
        hygiene.changed_files(repo, missing)
    except OSError as error:
        assert "base is missing" in str(error)
    else:
        raise AssertionError("missing base was accepted")
    for base in (missing, "0" * 40, "not-a-commit"):
        completed = _run_in(repo, "scan-changed", "--repo", str(repo), "--base", base)
        assert completed.returncode == 1
        assert "base is missing" in completed.stdout
    workflow = CI.read_text(encoding="utf-8")
    prerequisites = workflow.split("clean-host-prerequisites:", 1)[1].split(
        "macos-backup-safety:", 1
    )[0]
    assert "fetch-depth: 0" in prerequisites


def test_strict_scan_has_no_baseline_and_is_the_later_gate() -> None:
    """Full-tree mode stays available and is documented as expected to fail for now."""
    assert not (ROOT / "scripts" / "release-baselines").exists()
    assert "no baseline" in (hygiene.scan_tree.__doc__ or "")
    assert "expected to fail" in (hygiene.__doc__ or "")
    workflow = CI.read_text(encoding="utf-8")
    assert "scan-changed" in workflow
    assert "release-baselines" not in workflow
    assert "--baseline" not in workflow


def test_ci_pins_uv_and_keeps_authentication_distinct_from_integrity() -> None:
    """CI pins tool inputs and refuses to treat a checksum as a signature."""
    workflow = CI.read_text(encoding="utf-8")
    bundle = BUNDLE.read_text(encoding="utf-8")
    assert "latest-known" not in workflow
    assert workflow.count('version: "0.7.3"') == 5
    assert "Real zim-tools 3.8.0 integration" in workflow
    assert (
        "ghcr.io/openzim/zim-tools@"
        "sha256:0d14065583cf92694b06f54a2447d59b6a363365ad54135c5633a4db76b2b3c5" in workflow
    )
    assert "pytest -q tests/test_zimcheck_integration.py" in workflow
    assert "v0.1.0-rc.8" not in workflow
    assert workflow.count("./scripts/build-release-bundle.sh v0.1.0 --candidate") == 2
    assert "pull_request_target" not in workflow
    assert "contents: read" in workflow
    assert "audit-lock --lock uv.lock" in workflow
    assert "scan-changed --repo . --base" in workflow
    assert "--require-authentication" in workflow
    assert "checksum was accepted as publisher authentication" in workflow
    assert '":(exclude).tangleclaw"' in bundle
    provenance = hygiene.build_provenance(
        commit="e" * 40,
        tree="f" * 40,
        bundle_sha256="ab" * 32,
        tag=None,
        authentication=hygiene.AuthResult(True, "signed tag verified", "ABC"),
    )
    assert provenance["authentication"]["status"] == "verified"
    assert provenance["integrity"]["verified"] is False
    json.dumps(provenance)


def test_stable_tag_promotes_authenticates_and_attests_the_exact_candidate() -> None:
    """The stable bundle promotes pre-tag bytes through authentication and attestation."""
    workflow = RELEASE_ATTESTATION.read_text(encoding="utf-8")
    assert 'tags: ["v*"]' in workflow
    assert "tags: [v0.1.0]" not in workflow
    assert "^v(0|[1-9][0-9]*)" in workflow
    assert "permissions:\n  contents: read" in workflow
    for permission in (
        "contents: read",
        "id-token: write",
        "attestations: write",
        "artifact-metadata: write",
    ):
        assert permission in workflow
    assert "persist-credentials: false" in workflow
    assert "fetch-depth: 0" in workflow
    assert f"TRUSTED_RELEASE_FINGERPRINT: {RELEASE_FINGERPRINT}" in workflow
    assert "gpg --batch --import .github/release-signing-key.asc" in workflow
    assert 'test "$imported_key_count" = 1' in workflow
    assert 'test "$imported_fingerprint" = "$TRUSTED_RELEASE_FINGERPRINT"' in workflow
    assert 'git rev-parse --verify "refs/tags/$GITHUB_REF_NAME^{tag}"' in workflow
    assert (
        'RELEASE_COMMIT=$(git rev-parse --verify "refs/tags/$GITHUB_REF_NAME^{commit}")' in workflow
    )
    assert 'test "$RELEASE_COMMIT" = "$(git rev-parse --verify HEAD)"' in workflow
    assert "scripts/release_hygiene.py authenticate" in workflow
    assert '--tag "$GITHUB_REF_NAME"' in workflow
    assert '--expected-commit "$RELEASE_COMMIT"' in workflow
    assert '--trust "$TRUSTED_RELEASE_FINGERPRINT"' in workflow
    assert "pre-tag-tangleark-$GITHUB_REF_NAME-$RELEASE_COMMIT" in workflow
    assert "build-release-bundle.sh" not in workflow
    assert "scripts/release_hygiene.py provenance-emit" in workflow
    assert "scripts/release_hygiene.py provenance-verify" in workflow
    assert workflow.count("--require-authentication") == 2
    assert "TANGLEARK_RELEASE_EVIDENCE_URL" in workflow
    assert "TANGLEARK_RELEASE_EVIDENCE_SHA256" in workflow
    assert "scripts/release_hygiene.py evidence-url-check" in workflow
    assert '[[ "$RELEASE_EVIDENCE_URL" == https://github.com/' not in workflow
    assert "gh attestation verify" in workflow
    assert "scripts/release_hygiene.py evidence-verify" in workflow
    evidence_gate = workflow.index("- name: Require exact release evidence")
    url_check = workflow.index("scripts/release_hygiene.py evidence-url-check")
    download = workflow.index("curl --fail --location")
    final_attestation = workflow.index("- name: Attest final release bundle")
    assert evidence_gate < url_check < download < final_attestation
    assert "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2" in workflow
    assert (
        "subject-path: ${{ github.workspace }}/dist/tangleark-${{ github.ref_name }}.tar.gz"
        in workflow
    )
    assert "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2" in workflow
    for artifact in (
        "dist/tangleark-${{ github.ref_name }}.tar.gz",
        "dist/tangleark-${{ github.ref_name }}.tar.gz.sha256",
        "dist/tangleark-${{ github.ref_name }}.provenance.json",
    ):
        assert artifact in workflow
    assert "retention-days: 7" in workflow
    assert "gh release upload" in workflow


def test_pre_tag_producer_binds_validated_inputs_to_public_main() -> None:
    """The dispatch accepts only an exact public-main commit and stable tag."""
    workflow = PRE_TAG_ARTIFACT.read_text(encoding="utf-8")
    assert "workflow_dispatch:" in workflow
    assert "push:" not in workflow
    assert "pull_request:" not in workflow
    for input_name in ("commit", "tag"):
        assert f"      {input_name}:\n" in workflow
    assert workflow.count("        required: true") == 2
    assert workflow.count("        type: string") == 2
    validation = workflow.index("- name: Validate exact dispatch inputs")
    main_checkout = workflow.index("- name: Check out public main for reachability proof")
    reachability = workflow.index("- name: Require candidate commit on public main and unused tag")
    exact_checkout = workflow.index("- name: Check out exact candidate commit")
    binding = workflow.index("- name: Bind checkout to dispatch inputs")
    assert validation < main_checkout < reachability < exact_checkout < binding
    assert "RELEASE_COMMIT: ${{ inputs.commit }}" in workflow
    assert "RELEASE_TAG: ${{ inputs.tag }}" in workflow
    assert '[[ "$RELEASE_COMMIT" =~ ^[0-9a-f]{40}$ ]]' in workflow
    assert '[[ "$RELEASE_TAG" =~ ^v(0|[1-9][0-9]*)' in workflow
    assert 'test "$GITHUB_REPOSITORY" = "Jason-Vaughan/TangleArk"' in workflow
    assert 'git merge-base --is-ancestor "$RELEASE_COMMIT" refs/remotes/origin/main' in workflow
    assert 'remote_tag=$(git ls-remote --tags origin "refs/tags/$RELEASE_TAG")' in workflow
    assert 'test -z "$remote_tag"' in workflow
    assert "ref: ${{ inputs.commit }}" in workflow
    assert 'test "$(git rev-parse --verify HEAD)" = "$RELEASE_COMMIT"' in workflow


def test_pre_tag_remote_failure_fails_closed(tmp_path: Path) -> None:
    """A failed remote tag query aborts instead of looking like an unused tag."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_git = fake_bin / "git"
    fake_git.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "ls-remote" ]; then\n'
        '  echo "simulated ls-remote failure" >&2\n'
        "  exit 23\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    fake_git.chmod(0o755)
    script = _workflow_step_script(
        PRE_TAG_ARTIFACT, "Require candidate commit on public main and unused tag"
    )
    completed = subprocess.run(
        ["bash", "-c", script],
        env=os.environ
        | {
            "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}",
            "RELEASE_COMMIT": "a" * 40,
            "RELEASE_TAG": "v1.2.3",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 23
    assert "simulated ls-remote failure" in completed.stderr


def test_pre_tag_producer_attests_before_upload_and_exposes_immutable_receipts() -> None:
    """The exact candidate is built, attested, uploaded, then linked immutably."""
    workflow = PRE_TAG_ARTIFACT.read_text(encoding="utf-8")
    build = workflow.index("- name: Build deterministic pre-tag candidate")
    provenance = workflow.index("- name: Emit and verify commit-bound provenance")
    attest = workflow.index("- name: Attest exact candidate bundle")
    upload = workflow.index("- name: Upload pre-tag candidate evidence")
    evidence = workflow.index("- name: Expose immutable producer evidence")
    assert build < provenance < attest < upload < evidence
    assert './scripts/build-release-bundle.sh "$RELEASE_TAG" --candidate' in workflow
    assert "scripts/release_hygiene.py provenance-emit" in workflow
    assert "scripts/release_hygiene.py provenance-verify" in workflow
    assert workflow.count('--expected-commit "$RELEASE_COMMIT"') == 2
    assert "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2" in workflow
    assert "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2" in workflow
    for artifact in (".tar.gz", ".tar.gz.sha256", ".provenance.json"):
        assert f"dist/tangleark-${{{{ inputs.tag }}}}{artifact}" in workflow
    assert "/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT" in workflow
    assert "${{ steps.attest.outputs.attestation-url }}" in workflow


def test_pre_tag_producer_has_minimal_permissions_and_cannot_publish() -> None:
    """The producer may attest and upload but cannot mutate repository releases."""
    workflow = PRE_TAG_ARTIFACT.read_text(encoding="utf-8")
    assert "permissions:\n  contents: read" in workflow
    for permission in ("id-token: write", "attestations: write", "artifact-metadata: write"):
        assert permission in workflow
    lowered = workflow.lower()
    for forbidden in (
        "contents: write",
        "git push",
        "gh release",
        "create-release",
        "softprops/action-gh-release",
    ):
        assert forbidden not in lowered


def test_release_runtime_install_uses_manifested_requirements_without_network() -> None:
    """Release proofs must exercise the same hashed wheelhouse interface as the updater."""
    for workflow, release_name in (
        (PRE_TAG_ARTIFACT, "$RELEASE_TAG"),
        (RELEASE_ATTESTATION, "$GITHUB_REF_NAME"),
    ):
        script = _workflow_step_script(
            workflow, "Prove locked install from empty cache with no network"
        )
        lock_check = '"$uv_bin" lock --check --project "$project"'
        assert lock_check in script
        assert script.index(lock_check) < script.index("for version in 3.11 3.12 3.13 3.14")
        assert 'OFFLINE_REQUIREMENTS="$PWD/dist/tangleark-' in script
        assert f"tangleark-{release_name}-offline/requirements.lock" in script
        assert "sudo unshare --net env" in script
        assert '"$OFFLINE_UV" venv --python "$OFFLINE_PYTHON" --no-python-downloads' in script
        assert script.count('"$OFFLINE_UV" pip install') == 2
        assert "--require-hashes --strict --only-binary :all:" in script
        assert '--find-links "$OFFLINE_WHEELS"' in script
        assert '--requirements "$OFFLINE_REQUIREMENTS"' in script
        assert '--no-deps --no-build-isolation "$OFFLINE_PROJECT"' in script
        assert '"$OFFLINE_UV" pip check' in script
        assert "import importlib.metadata, tangleark" in script
        assert "--offline --no-cache --no-index" in script
        assert 'test -z "$(find "$cache_root/$version" -mindepth 1 -print -quit)"' in script
        assert '"$uv_bin" sync' not in script
        assert "--locked --offline" not in script
        assert "--extra dev" not in script
        assert "--all-extras" not in script
        assert "pytest" not in script


def test_final_release_promotes_exact_attested_candidate_without_rebuilding() -> None:
    workflow = RELEASE_ATTESTATION.read_text(encoding="utf-8")
    producer = PRE_TAG_ARTIFACT.read_text(encoding="utf-8")
    assert "pre-tag-tangleark-$GITHUB_REF_NAME-$RELEASE_COMMIT" in workflow
    assert workflow.count("gh attestation verify") >= 2
    assert "offline-manifest-digest.txt" in workflow
    producer_step = _workflow_step_script(
        PRE_TAG_ARTIFACT, "Build self-contained offline candidate"
    )
    assert 'build_log="$RUNNER_TEMP/offline-build.log"' in producer_step
    assert 'tee "$build_log"' in producer_step
    assert "> offline-manifest-digest.txt" in producer_step
    assert 'test "$(wc -l < offline-manifest-digest.txt)" = 1' in producer_step
    assert "| tee offline-manifest-digest.txt" not in producer_step
    assert "gh release upload" in workflow
    assert "--clobber" not in workflow
    assert "--draft" in workflow
    assert 'if [ "$initial_draft" = false ]' in workflow
    assert 'test "$initial_draft" = true' in workflow
    assert workflow.count('test "$(sort <<<"$existing")" = "$expected_names"') == 2
    assert 'cmp "$offline/tangleark-$GITHUB_REF_NAME.tar.gz"' in workflow
    assert 'cmp "$offline/tangleark-$GITHUB_REF_NAME.tar.gz.sha256"' in workflow
    assert "tangleark-$GITHUB_REF_NAME-offline.tar.gz" in workflow
    assert "tangleark-$RELEASE_TAG-offline.tar.gz" in producer
    assert "offline-candidate.tar.gz" not in workflow
    assert "offline-candidate.tar.gz" not in producer
    assert "tangleark-$GITHUB_REF_NAME.signed-tag.bundle" in workflow
    assert 'git bundle create "dist/tangleark-$GITHUB_REF_NAME.signed-tag.bundle"' in workflow
    assert 'git bundle create "$offline/' not in workflow
    assert "--sort=name" not in workflow
    assert "gzip -n" not in workflow
    assert "build-release-bundle.sh" not in workflow
    assert "build-offline-update-bundle.sh" not in workflow
    assert "persist-credentials: false" in workflow
    assert "prove-offline-oci-bundle.sh" in workflow
    assert "for version in 3.11 3.12 3.13 3.14" in workflow
    assert 'sudo rm -rf "$project/.venv"' in workflow
    assert 'test -f "$completed/$version"' in workflow
    proof = (ROOT / "scripts/prove-offline-oci-bundle.sh").read_text(encoding="utf-8")
    assert "--network none" in proof
    assert "daemon_root=/tangleark-proof" in proof
    assert '--volume "$temporary:$daemon_root"' in proof
    assert '--volume "$temporary:$temporary"' not in proof
    assert "--detach --rm --privileged" not in proof
    assert '--host="unix://$daemon_root/socket/docker.sock"' in proof
    assert "TANGLEARK_ARCHIVE_PATH=$daemon_root/archive" in proof
    assert "TANGLEARK_STAGING_PATH=$daemon_root/staging" in proof
    assert "TANGLEARK_STATUS_PATH=$daemon_root/status" in proof
    assert 'socket="unix://$temporary/socket/docker.sock"' in proof
    assert '--volume "$source_root:$source_root:ro"' in proof
    assert 'entry.get("role") == "image"' in proof
    assert "tangleark.offline-update-bundle/2" in proof
    assert 'entry["image_id"]' in proof
    assert '--file "$source_root/deploy/compose.offline.yaml"' in proof
    assert "offline_ids != declared_ids" in proof
    assert "compose config --images" in proof
    assert proof.count("compose up --detach --wait --pull never") == 2
    assert "{{.State.Health.Status}}" in proof
    builder = (ROOT / "scripts/build-offline-update-bundle.sh").read_text(encoding="utf-8")
    assert "tangleark.offline-update-bundle/2" in builder
    assert "docker image inspect --platform linux/amd64 --format '{{.Architecture}}'" in builder
    assert "docker image inspect --platform linux/amd64 --format '{{json .RepoDigests}}'" in builder
    assert 'python3 scripts/verify-docker-image-identity.py "$image"' in builder
    assert "image_id=$(docker image inspect --format '{{.Id}}'" not in builder
    assert (
        'docker image save --platform linux/amd64 --output "$bundle/$relative" "$image"' in builder
    )
    assert (
        'python3 scripts/verify-docker-image-archive.py "$bundle/$relative" "$expected_id"'
    ) in builder
    assert 'entry["service"], entry["identity"], entry["image_id"]' in builder
    assert '".compose.offline.json"' in builder
    assert 'test "$image_id" = "$expected_id"' not in builder
    assert '"$image" "$expected_id" >>"$resolved_tsv"' in builder
    assert "for python_version in 3.11 3.12 3.13 3.14" in builder
    assert "--platform manylinux2014_x86_64" in builder
    assert 'requirements="$bundle/requirements.lock"' in builder
    assert '"requirements.lock": "requirements"' in builder
    assert 'rm "$requirements"' not in builder
    assert "python3 -m pip download" not in builder
    assert (
        "target_python=$(uv python find --no-project --managed-python --no-python-downloads \\\n"
        '    "$python_version")'
    ) in builder
    assert 'download_environment="$bundle/.pip-download-$python_version"' in builder
    assert '"$target_python" -m venv "$download_environment"' in builder
    assert '"$download_environment/bin/python" -m pip download --require-hashes' in builder
    assert builder.count('rm -rf "$download_environment"') == 2
    assert builder.rindex('rm -rf "$download_environment"') < builder.index(
        "# Save each digest-pinned image separately"
    )


def test_ci_requires_real_systemd_updater_confinement_proof() -> None:
    workflow = CI.read_text(encoding="utf-8")
    command = (
        "sudo sh scripts/prove-updater-systemd-sandbox.sh --system "
        '"$RUNNER_TEMP/updater-sandbox-proof"'
    )
    assert command in workflow
    assert f"{command} || true" not in workflow
    setup_tests = (ROOT / "tests/test_setup.py").read_text(encoding="utf-8")
    assert 'os.environ.get("TANGLEARK_RUN_USER_SYSTEMD_PROOF") != "1"' in setup_tests
    assert "TANGLEARK_RUN_USER_SYSTEMD_PROOF=1" not in workflow


@pytest.mark.parametrize(
    ("expected", "observed"),
    [
        (
            f"docker.io/library/caddy:2.11.9-alpine@sha256:{'a' * 64}",
            f"caddy@sha256:{'a' * 64}",
        ),
        (
            f"caddy:2.11.9-alpine@sha256:{'a' * 64}",
            f"docker.io/library/caddy@sha256:{'a' * 64}",
        ),
        (
            f"docker.io/example/runtime:v1@sha256:{'b' * 64}",
            f"example/runtime@sha256:{'b' * 64}",
        ),
        (
            f"example/runtime:v1@sha256:{'b' * 64}",
            f"docker.io/example/runtime@sha256:{'b' * 64}",
        ),
        (
            f"ghcr.io/kiwix/kiwix-serve:3.8.2@sha256:{'c' * 64}",
            f"ghcr.io/kiwix/kiwix-serve@sha256:{'c' * 64}",
        ),
    ],
)
def test_docker_repo_digest_identity_accepts_only_reviewed_canonical_spelling(
    expected: str, observed: str
) -> None:
    verified = _verify_image_identity(expected, [observed])

    assert verified.returncode == 0, verified.stderr


def test_docker_archive_accepts_null_repo_tags_from_containerd_save(
    tmp_path: Path,
) -> None:
    config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    config_hex = hashlib.sha256(config).hexdigest()
    config_name = f"blobs/sha256/{config_hex}"
    manifest = [{"Config": config_name, "RepoTags": None, "Layers": ["layer.tar"]}]
    archive = tmp_path / "image.tar"
    expected = _docker_archive(archive, config, config_name=config_name, manifest=manifest)

    verified = _verify_image_archive(archive, expected)

    assert verified.returncode == 0, verified.stderr


@pytest.mark.parametrize("repo_tags", [123, {}, ["valid:tag", 123]])
def test_docker_archive_rejects_malformed_repo_tags(tmp_path: Path, repo_tags: object) -> None:
    config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    config_hex = hashlib.sha256(config).hexdigest()
    config_name = f"{config_hex}.json"
    manifest = [{"Config": config_name, "RepoTags": repo_tags, "Layers": ["layer.tar"]}]
    archive = tmp_path / "image.tar"
    expected = _docker_archive(archive, config, config_name=config_name, manifest=manifest)

    rejected = _verify_image_archive(archive, expected)

    assert rejected.returncode == 1
    assert "RepoTags" in rejected.stderr


@pytest.mark.parametrize(
    ("expected", "observed"),
    [
        (
            f"docker.io/library/caddy:2.11.9-alpine@sha256:{'a' * 64}",
            f"ghcr.io/library/caddy@sha256:{'a' * 64}",
        ),
        (
            f"docker.io/library/caddy:2.11.9-alpine@sha256:{'a' * 64}",
            f"example/caddy@sha256:{'a' * 64}",
        ),
        (
            f"docker.io/library/caddy:2.11.9-alpine@sha256:{'a' * 64}",
            f"caddy@sha256:{'b' * 64}",
        ),
        (
            f"ghcr.io/kiwix/kiwix-serve:3.8.2@sha256:{'c' * 64}",
            f"kiwix/kiwix-serve@sha256:{'c' * 64}",
        ),
        (
            f"localhost/acme:v1@sha256:{'d' * 64}",
            f"docker.io/localhost/acme@sha256:{'d' * 64}",
        ),
        (
            f"docker.io/localhost/acme:v1@sha256:{'d' * 64}",
            f"localhost/acme@sha256:{'d' * 64}",
        ),
        (
            f"ghcr.io/acme:v1@sha256:{'e' * 64}",
            f"docker.io/ghcr.io/acme@sha256:{'e' * 64}",
        ),
        (
            f"docker.io/ghcr.io/acme:v1@sha256:{'e' * 64}",
            f"ghcr.io/acme@sha256:{'e' * 64}",
        ),
        (
            "docker.io/library/caddy:2.11.9-alpine",
            f"caddy@sha256:{'a' * 64}",
        ),
        (
            f"docker.io/library/caddy:2.11.9-alpine@sha256:{'a' * 64}",
            "caddy:2.11.9-alpine",
        ),
        (
            f"docker.io/library/caddy:2.11.9-alpine@sha256:{'a' * 64}",
            f"docker.io//library/caddy@sha256:{'a' * 64}",
        ),
    ],
)
def test_docker_repo_digest_identity_rejects_substitution_and_malformed_values(
    expected: str, observed: str
) -> None:
    rejected = _verify_image_identity(expected, [observed])

    assert rejected.returncode == 1
    assert "exact digest identity" in rejected.stderr


@pytest.mark.parametrize("repo_digests", [None, {}, [], [123], ["not-json@sha256:bad"]])
def test_docker_repo_digest_identity_rejects_malformed_inspection(
    repo_digests: object,
) -> None:
    expected = f"docker.io/library/caddy:2.11.9-alpine@sha256:{'a' * 64}"

    rejected = _verify_image_identity(expected, repo_digests)

    assert rejected.returncode == 1


@pytest.mark.parametrize("style", ["classic", "blob"])
def test_docker_archive_accepts_canonical_reviewed_amd64_config(tmp_path: Path, style: str) -> None:
    config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    config_hex = hashlib.sha256(config).hexdigest()
    config_name = f"{config_hex}.json" if style == "classic" else f"blobs/sha256/{config_hex}"
    archive = tmp_path / "image.tar"
    expected = _docker_archive(archive, config, config_name=config_name)

    verified = _verify_image_archive(archive, expected)

    assert verified.returncode == 0, verified.stderr


def test_docker_archive_rejects_config_bytes_that_do_not_match_reviewed_id(
    tmp_path: Path,
) -> None:
    reviewed = json.dumps({"architecture": "amd64", "value": "reviewed"}).encode()
    substituted = json.dumps({"architecture": "amd64", "value": "substituted"}).encode()
    reviewed_hex = hashlib.sha256(reviewed).hexdigest()
    archive = tmp_path / "image.tar"
    _docker_archive(archive, substituted, config_name=f"{reviewed_hex}.json")

    rejected = _verify_image_archive(archive, f"sha256:{reviewed_hex}")

    assert rejected.returncode == 1
    assert "config bytes" in rejected.stderr


@pytest.mark.parametrize(
    "config_name",
    [
        "../config.json",
        "/config.json",
        "blobs/sha256/not-a-digest",
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ],
)
def test_docker_archive_rejects_noncanonical_config_references(
    tmp_path: Path, config_name: str
) -> None:
    config = json.dumps({"architecture": "amd64"}).encode()
    archive = tmp_path / "image.tar"
    expected = f"sha256:{hashlib.sha256(config).hexdigest()}"
    safe_member = f"{expected.removeprefix('sha256:')}.json"
    manifest = [{"Config": config_name, "RepoTags": [], "Layers": ["layer.tar"]}]
    _docker_archive(archive, config, config_name=safe_member, manifest=manifest)

    rejected = _verify_image_archive(archive, expected)

    assert rejected.returncode == 1
    assert "manifest Config" in rejected.stderr


@pytest.mark.parametrize(
    "manifest",
    [
        {},
        [],
        [
            {"Config": "a.json", "RepoTags": [], "Layers": ["layer.tar"]},
            {"Config": "b.json", "RepoTags": [], "Layers": ["layer.tar"]},
        ],
        [{"Config": 123, "RepoTags": [], "Layers": ["layer.tar"]}],
        [{"Config": "a.json", "RepoTags": [], "Layers": []}],
    ],
)
def test_docker_archive_rejects_malformed_or_multiple_manifest_entries(
    tmp_path: Path, manifest: object
) -> None:
    config = json.dumps({"architecture": "amd64"}).encode()
    archive = tmp_path / "image.tar"
    expected = _docker_archive(archive, config, manifest=manifest)

    rejected = _verify_image_archive(archive, expected)

    assert rejected.returncode == 1


def test_docker_archive_rejects_duplicate_manifest_member(tmp_path: Path) -> None:
    archive = tmp_path / "image.tar"
    payload = b"[]"
    with tarfile.open(archive, "w") as tar:
        for _ in range(2):
            info = tarfile.TarInfo("manifest.json")
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))

    rejected = _verify_image_archive(archive, f"sha256:{'a' * 64}")

    assert rejected.returncode == 1
    assert "duplicate" in rejected.stderr


@pytest.mark.parametrize("unsafe_name", ["./manifest.json", "a//b", "a/./b"])
def test_docker_archive_rejects_raw_path_aliases(tmp_path: Path, unsafe_name: str) -> None:
    archive = tmp_path / "image.tar"
    with tarfile.open(archive, "w") as tar:
        info = tarfile.TarInfo(unsafe_name)
        info.size = 0
        tar.addfile(info, io.BytesIO())

    rejected = _verify_image_archive(archive, f"sha256:{'a' * 64}")

    assert rejected.returncode == 1
    assert "unsafe member" in rejected.stderr


def test_docker_archive_rejects_canonical_member_alias_collision(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "image.tar"
    with tarfile.open(archive, "w") as tar:
        file_info = tarfile.TarInfo("alias")
        file_info.size = 0
        tar.addfile(file_info, io.BytesIO())
        directory_info = tarfile.TarInfo("alias/")
        directory_info.type = tarfile.DIRTYPE
        tar.addfile(directory_info)

    rejected = _verify_image_archive(archive, f"sha256:{'a' * 64}")

    assert rejected.returncode == 1
    assert "duplicate" in rejected.stderr


def test_docker_archive_allows_canonical_trailing_directory_members(
    tmp_path: Path,
) -> None:
    config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    config_hex = hashlib.sha256(config).hexdigest()
    config_name = f"blobs/sha256/{config_hex}"
    archive = tmp_path / "image.tar"
    expected = _docker_archive(archive, config, config_name=config_name)
    with tarfile.open(archive, "a") as tar:
        for name in ("blobs/", "blobs/sha256/"):
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            tar.addfile(info)

    verified = _verify_image_archive(archive, expected)

    assert verified.returncode == 0, verified.stderr


@pytest.mark.parametrize("constant", [float("nan"), float("inf"), float("-inf")])
def test_docker_archive_rejects_nonfinite_manifest_json(tmp_path: Path, constant: float) -> None:
    config = json.dumps({"architecture": "amd64", "os": "linux"}).encode()
    config_hex = hashlib.sha256(config).hexdigest()
    config_name = f"{config_hex}.json"
    manifest = [{"Config": config_name, "RepoTags": [constant], "Layers": ["layer.tar"]}]
    archive = tmp_path / "image.tar"
    expected = _docker_archive(archive, config, config_name=config_name, manifest=manifest)

    rejected = _verify_image_archive(archive, expected)

    assert rejected.returncode == 1
    assert "non-finite JSON" in rejected.stderr


@pytest.mark.parametrize("constant", [float("nan"), float("inf"), float("-inf")])
def test_docker_archive_rejects_nonfinite_config_json(tmp_path: Path, constant: float) -> None:
    config = json.dumps({"architecture": "amd64", "os": "linux", "created": constant}).encode()
    archive = tmp_path / "image.tar"
    expected = _docker_archive(archive, config)

    rejected = _verify_image_archive(archive, expected)

    assert rejected.returncode == 1
    assert "non-finite JSON" in rejected.stderr


def test_docker_archive_rejects_non_amd64_config(tmp_path: Path) -> None:
    archive = tmp_path / "image.tar"
    expected = _docker_archive(
        archive, json.dumps({"architecture": "arm64", "os": "linux"}).encode()
    )

    rejected = _verify_image_archive(archive, expected)

    assert rejected.returncode == 1
    assert "platform" in rejected.stderr


def test_docker_archive_rejects_non_linux_config(tmp_path: Path) -> None:
    archive = tmp_path / "image.tar"
    expected = _docker_archive(
        archive, json.dumps({"architecture": "amd64", "os": "windows"}).encode()
    )

    rejected = _verify_image_archive(archive, expected)

    assert rejected.returncode == 1
    assert "platform" in rejected.stderr


def test_release_public_key_and_fingerprint_are_reviewable(tmp_path: Path) -> None:
    """Exactly one armored public release identity is committed and pinned."""
    key = RELEASE_KEY.read_text(encoding="utf-8")
    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert key.count("-----BEGIN PGP PUBLIC KEY BLOCK-----") == 1
    assert key.count("-----END PGP PUBLIC KEY BLOCK-----") == 1
    assert "PRIVATE KEY" not in key
    assert RELEASE_FINGERPRINT in security
    assert RELEASE_FINGERPRINT in readme
    gnupg_home = tmp_path / "gnupg"
    gnupg_home.mkdir(mode=0o700)
    inspected = subprocess.run(
        [
            "gpg",
            "--batch",
            "--no-options",
            "--homedir",
            str(gnupg_home),
            "--import-options",
            "show-only",
            "--dry-run",
            "--with-colons",
            "--import",
            str(RELEASE_KEY),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    records = [line.split(":") for line in inspected.stdout.splitlines()]
    assert sum(record[0] == "pub" for record in records) == 1
    primary_fingerprints = []
    awaiting_primary_fingerprint = False
    for record in records:
        if record[0] == "pub":
            awaiting_primary_fingerprint = True
        elif record[0] == "sub":
            awaiting_primary_fingerprint = False
        elif record[0] == "fpr" and awaiting_primary_fingerprint:
            primary_fingerprints.append(record[9])
            awaiting_primary_fingerprint = False
    assert primary_fingerprints == [RELEASE_FINGERPRINT]
