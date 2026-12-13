"""Static tests for the offline Kiwix/Caddy deployment boundary."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_PATH = ROOT / "deploy" / "compose.yaml"
CADDYFILE_PATH = ROOT / "deploy" / "Caddyfile"
ADR_PATH = ROOT / "docs" / "decisions" / "0002-separate-privileged-service-origin.md"
SMOKE_PATH = ROOT / "scripts" / "smoke-serve.sh"
RELEASE_BUNDLE_PATH = ROOT / "scripts" / "build-release-bundle.sh"
CI_PATH = ROOT / ".github" / "workflows" / "ci.yml"
CUSTOM_INDEX_PATH = ROOT / "deploy" / "ui" / "index.html"
SHA256_PIN = re.compile(r"@sha256:[0-9a-f]{64}$")


def _compose() -> dict[str, object]:
    """Load the checked-in Compose model."""
    return yaml.safe_load(COMPOSE_PATH.read_text(encoding="utf-8"))


def test_images_are_versioned_and_digest_pinned() -> None:
    """Pin both runtime images to reviewed tags and immutable manifest digests."""
    services = _compose()["services"]
    assert services["kiwix"]["image"].startswith("ghcr.io/kiwix/kiwix-serve:3.8.2@")
    assert services["caddy"]["image"].startswith("docker.io/library/caddy:2.11.9-alpine@")
    assert SHA256_PIN.search(services["kiwix"]["image"])
    assert SHA256_PIN.search(services["caddy"]["image"])


def test_only_caddy_publishes_a_host_port() -> None:
    """Keep Kiwix private and expose only the configurable Caddy listener."""
    services = _compose()["services"]
    assert "ports" not in services["kiwix"]
    assert services["kiwix"]["expose"] == ["8080"]
    assert services["caddy"]["ports"] == [
        {
            "name": "archive-http",
            "target": 8080,
            "published": "${TANGLEARK_PORT:-8080}",
            "host_ip": "${TANGLEARK_DANGEROUS_BIND_ADDRESS_OVERRIDE:-127.0.0.1}",
            "protocol": "tcp",
        }
    ]
    assert _compose()["networks"]["archive"]["internal"] is True
    assert services["kiwix"]["networks"] == ["archive"]
    assert services["caddy"]["networks"] == ["edge", "archive"]
    assert _compose()["networks"]["edge"]["driver_opts"] == {
        "com.docker.network.bridge.enable_ip_masquerade": "false"
    }


def _render_compose(bind_override: str | None = None) -> dict[str, object]:
    """Render the concrete Compose model without contacting the Docker daemon."""
    if shutil.which("docker") is None:
        pytest.skip("Docker Compose CLI is unavailable")
    environment = os.environ.copy()
    environment.pop("TANGLEARK_DANGEROUS_BIND_ADDRESS_OVERRIDE", None)
    environment["TANGLEARK_BIND_ADDRESS"] = "0.0.0.0"
    if bind_override is not None:
        environment["TANGLEARK_DANGEROUS_BIND_ADDRESS_OVERRIDE"] = bind_override
    completed = subprocess.run(
        [
            "docker",
            "compose",
            "--project-directory",
            str(ROOT),
            "-f",
            str(COMPOSE_PATH),
            "config",
            "--format",
            "json",
        ],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
    )
    return json.loads(completed.stdout)


@pytest.mark.parametrize("address", [None, "192.0.2.10", "::1"])
def test_compose_renders_only_the_selected_concrete_listener(address: str | None) -> None:
    """Default and reviewed multi-interface selections render one exact Caddy listener."""
    rendered = _render_compose(address)
    ports = rendered["services"]["caddy"]["ports"]
    expected = "127.0.0.1" if address is None else address

    assert len(ports) == 1
    assert ports[0]["host_ip"] == expected
    assert ports[0]["target"] == 8080
    assert "ports" not in rendered["services"]["kiwix"]


def test_wildcard_listener_requires_the_explicit_dangerous_override() -> None:
    """An ordinary bind variable cannot silently turn the safe default into a wildcard."""
    rendered = _render_compose()
    assert rendered["services"]["caddy"]["ports"][0]["host_ip"] == "127.0.0.1"

    dangerous = _render_compose("0.0.0.0")
    assert dangerous["services"]["caddy"]["ports"][0]["host_ip"] == "0.0.0.0"


def test_services_apply_runtime_hardening() -> None:
    """Require read-only roots, dropped capabilities and no-new-privileges."""
    services = _compose()["services"]
    for service in services.values():
        assert service["read_only"] is True
        assert service["cap_drop"] == ["ALL"]
        assert service["security_opt"] == ["no-new-privileges:true"]
        assert "healthcheck" in service
    assert services["caddy"]["user"] == "65532:65532"
    assert services["kiwix"]["volumes"][0]["read_only"] is True


def test_custom_index_is_read_only_and_enabled() -> None:
    """Serve the local theme without granting the container write access."""
    kiwix = _compose()["services"]["kiwix"]
    assert kiwix["command"] == ["--customIndex=/ui/index.html", "*.zim"]
    assert kiwix["volumes"][1] == {
        "type": "bind",
        "source": "./ui/index.html",
        "target": "/ui/index.html",
        "read_only": True,
    }


def test_custom_index_supports_offline_multi_library_browser() -> None:
    """Keep theming, library selection, persistent reading and search entirely local."""
    index = CUSTOM_INDEX_PATH.read_text(encoding="utf-8")
    assert "prefers-color-scheme: dark" in index
    assert 'id="theme-toggle"' in index
    assert 'id="library-picker"' in index
    assert 'id="archive-status"' in index
    assert 'id="manager-link"' in index
    assert 'id="reader-frame"' in index
    assert "position: sticky" in index
    assert 'aria-live="polite"' in index
    assert 'fetch("/catalog/v2/entries?count=-1"' in index
    assert "libraryFromEntry" in index
    assert "archiveStatus.textContent = `Offline · ${library.title} · ${snapshot}`" in index
    assert 'fetch("/status/manager.json"' in index
    assert "managerURL.port" not in index
    assert "TANGLEARK_MANAGER_TOKEN" not in index
    assert "Authorization" not in index
    assert 'updatePanel.hidden = state === "ready"' in index
    assert "fetch(`/search?${params}`" in index
    assert '"books.name": selectedLibrary.bookId' in index
    index_without_approved_credit = index.replace("https://visualworksllc.com/", "")
    assert "http://" not in index_without_approved_credit
    assert "https://" not in index_without_approved_credit


def test_reserved_routes_cannot_fall_through_to_kiwix() -> None:
    """Return a clear 503 for every reserved namespace before proxying `/`."""
    caddyfile = CADDYFILE_PATH.read_text(encoding="utf-8")
    assert "@reserved path /ask /ask/* /api /api/* /admin /admin/*" in caddyfile
    assert 'respond "TangleArk route reserved; service not configured.\\n" 503' in caddyfile
    assert caddyfile.index("handle @reserved") < caddyfile.index("reverse_proxy kiwix:8080")


def test_hostile_archive_content_has_a_deny_by_default_browser_policy() -> None:
    """Keep untrusted ZIM pages on their own origin and outside privileged capabilities."""
    caddyfile = CADDYFILE_PATH.read_text(encoding="utf-8")
    content_policy = caddyfile.split(
        "http://{$TANGLEARK_CONTENT_HOSTNAME:content.localhost}:8080", 1
    )[1]

    assert "@archive_content path /content/*" in caddyfile
    redirect_policy = caddyfile.split("handle @archive_content", 1)[1].split("handle {", 1)[0]
    assert "TANGLEARK_BROWSER_CONTENT_ORIGIN" in redirect_policy
    assert "redir" in redirect_policy
    assert "reverse_proxy kiwix:8080" not in redirect_policy
    assert "default-src 'none'" in content_policy
    assert "connect-src 'self'" in content_policy
    assert "form-action 'none'" in content_policy
    assert "object-src 'none'" in content_policy
    assert "base-uri 'none'" in content_policy
    assert "frame-ancestors *" in content_policy
    assert "script-src 'self' data: blob:" in content_policy
    assert "'unsafe-eval'" not in content_policy
    assert "script-src 'self' 'unsafe-inline'" not in content_policy
    assert 'X-Frame-Options "SAMEORIGIN"' not in content_policy
    assert "allow-same-origin" not in content_policy
    assert "allow-top-navigation" not in content_policy
    assert "allow-popups" not in content_policy
    assert "allow-forms" not in content_policy
    assert "allow-downloads" not in content_policy


def test_status_routes_are_exact_inert_json_projections() -> None:
    """Expose only the reviewed inert JSON projections under the status namespace."""
    caddyfile = CADDYFILE_PATH.read_text(encoding="utf-8")
    status_policy = caddyfile.split("handle @public_status", 1)[1].split("@reserved", 1)[0]

    assert (
        "@public_status path /status/update.json /status/manager.json /status/libraries.json"
        in caddyfile
    )
    assert 'Cache-Control "no-store"' in status_policy
    assert "default-src 'none'" in status_policy
    assert "connect-src 'none'" in status_policy
    assert "frame-ancestors 'none'" in status_policy
    assert 'Referrer-Policy "no-referrer"' in status_policy
    assert 'X-Content-Type-Options "nosniff"' in status_policy
    assert 'Content-Type "application/json; charset=utf-8"' in status_policy
    assert "reverse_proxy" not in status_policy
    assert "manager:8081" not in caddyfile


def test_settings_route_proxies_only_to_the_local_manager_socket() -> None:
    """Keep Settings on the trusted app origin without adding a network listener."""
    caddyfile = CADDYFILE_PATH.read_text(encoding="utf-8")
    settings_policy = caddyfile.split("handle @settings", 1)[1].split("@archive_content", 1)[0]

    assert "@settings path /settings /settings/*" in caddyfile
    assert "reverse_proxy unix//srv/status/manager.sock" in settings_policy
    assert "http://" not in settings_policy
    assert caddyfile.index("handle @settings") < caddyfile.index("handle @archive_content")
    assert caddyfile.index("handle @settings") < caddyfile.index("reverse_proxy kiwix:8080")


def test_smoke_proves_runtime_cannot_reach_an_external_address() -> None:
    """Keep negative Kiwix and Caddy egress probes in the serving smoke test."""
    smoke = SMOKE_PATH.read_text(encoding="utf-8")
    assert 'grep -F "TangleArk Offline Wikipedia"' in smoke
    assert "offline themed index passed" in smoke
    assert 'test "$(docker port "$caddy_container" 8080/tcp)" = "127.0.0.1:$host_port"' in smoke
    assert 'docker exec "$kiwix_container" wget -T 2 -q --spider http://1.1.1.1' in smoke
    assert "Kiwix unexpectedly reached an external address" in smoke
    assert 'docker exec "$caddy_container" wget -T 2 -q --spider http://1.1.1.1' in smoke
    assert "Caddy unexpectedly reached an external address" in smoke


def test_future_privileged_services_require_a_separate_origin() -> None:
    """Record the origin boundary before reserved routes become active services."""
    decision = ADR_PATH.read_text(encoding="utf-8")
    assert "Status: Accepted" in decision
    assert "separate origin and listener" in decision


def test_ci_smokes_a_source_release_archive_instead_of_only_the_checkout() -> None:
    """Keep tag resolution, digest pins, and an extracted archive in CI."""
    bundle = RELEASE_BUNDLE_PATH.read_text(encoding="utf-8")
    workflow = CI_PATH.read_text(encoding="utf-8")
    prerequisites = workflow.split("clean-host-prerequisites:", 1)[1].split(
        "macos-backup-safety:", 1
    )[0]

    assert "git archive --format=tar.gz" in bundle
    assert "git diff --quiet" in bundle
    assert 'tag_ref="refs/tags/$version"' in bundle
    assert 'git rev-parse --verify "$tag_ref^{commit}"' in bundle
    assert "refs/heads/$version is not a release tag" in bundle
    assert "archive_ref=$tag_commit" in bundle
    assert "tagged-source-smoke:" in workflow
    assert "Install only from extracted release contents" in workflow
    assert "./scripts/smoke-serve.sh" in workflow
    assert "extracted candidate leaked a git checkout" in workflow
    assert "setup-uv" not in prerequisites
    assert "pinned zimcheck 3.8.0 is required" in prerequisites
    invocations = [
        line.strip()
        for line in prerequisites.splitlines()
        if line.strip().startswith(("systemctl", "docker", "curl ", "uv "))
    ]
    assert invocations == []


def _git(repo: Path, *args: str) -> str:
    """Run git inside an isolated repository and return stripped stdout."""
    completed = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def _init_release_repo(path: Path) -> str:
    """Commit one file in a new repository and return its HEAD."""
    path.mkdir()
    _git(path, "init", "-b", "main")
    _git(path, "config", "user.email", "release-harness@example.com")
    _git(path, "config", "user.name", "Release Harness")
    (path / "README").write_text("exact-head\n", encoding="utf-8")
    _git(path, "add", "README")
    _git(path, "-c", "commit.gpgsign=false", "commit", "-m", "initial")
    return _git(path, "rev-parse", "HEAD")


def _bundle(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run the release bundler against an isolated repository."""
    return subprocess.run(
        [str(RELEASE_BUNDLE_PATH), *args],
        cwd=repo,
        capture_output=True,
        text=True,
    )


def _extract(archive: Path, destination: Path) -> Path:
    """Extract a release archive outside the source repository."""
    destination.mkdir()
    subprocess.run(["tar", "-xzf", str(archive), "-C", str(destination)], check=True)
    entries = list(destination.iterdir())
    assert len(entries) == 1
    return entries[0]


def test_release_named_branch_cannot_satisfy_the_tag_requirement(tmp_path: Path) -> None:
    """A branch named like a version is not a release tag."""
    repo = tmp_path / "repo"
    base = _init_release_repo(repo)
    _git(repo, "branch", "v0.1.0", base)

    result = _bundle(repo, "v0.1.0")

    assert result.returncode != 0
    assert "branch refs/heads/v0.1.0 is not a release tag" in result.stderr
    assert not (repo / "dist" / "tangleark-v0.1.0.tar.gz").exists()


def test_refs_tags_exact_head_archive_ignores_same_named_branch(tmp_path: Path) -> None:
    """Archive refs/tags at HEAD when a same-named branch points somewhere else."""
    repo = tmp_path / "repo"
    base = _init_release_repo(repo)
    (repo / "README").write_text("decoy-branch\n", encoding="utf-8")
    _git(repo, "add", "README")
    _git(repo, "-c", "commit.gpgsign=false", "commit", "-m", "decoy")
    decoy = _git(repo, "rev-parse", "HEAD")
    _git(repo, "branch", "v0.1.0", decoy)
    _git(repo, "switch", "--detach", base)
    _git(repo, "tag", "-a", "v0.1.0", "-m", "release", base)

    result = _bundle(repo, "v0.1.0")

    archive = repo / "dist" / "tangleark-v0.1.0.tar.gz"
    assert result.returncode == 0
    assert Path(result.stdout.strip()).resolve() == archive.resolve()
    assert _git(repo, "rev-parse", "refs/tags/v0.1.0^{commit}") == base
    assert _git(repo, "rev-parse", "refs/heads/v0.1.0") == decoy
    payload = _extract(archive, tmp_path / "extracted")
    assert (payload / "README").read_text(encoding="utf-8") == "exact-head\n"
    assert not (payload / ".git").exists()
    sidecar = Path(str(archive) + ".sha256").read_text(encoding="utf-8")
    assert hashlib.sha256(archive.read_bytes()).hexdigest() in sidecar


def test_release_tag_must_point_at_exact_head(tmp_path: Path) -> None:
    """Refuse a real tag when it does not resolve to the current HEAD."""
    repo = tmp_path / "repo"
    base = _init_release_repo(repo)
    _git(repo, "tag", "v0.1.0", base)
    (repo / "README").write_text("moved-head\n", encoding="utf-8")
    _git(repo, "add", "README")
    _git(repo, "-c", "commit.gpgsign=false", "commit", "-m", "move")

    result = _bundle(repo, "v0.1.0")

    assert result.returncode != 0
    assert "does not point at HEAD" in result.stderr


def test_candidate_bundle_extracts_without_checkout_leakage(tmp_path: Path) -> None:
    """A candidate extract stays installable and omits the source checkout."""
    repo = tmp_path / "repo"
    _init_release_repo(repo)
    (repo / "check.sh").write_text("#!/bin/sh\necho probe-ok\n", encoding="utf-8")
    _git(repo, "add", "check.sh")
    _git(repo, "-c", "commit.gpgsign=false", "commit", "-m", "probe")
    (repo / "SECRET").write_text("untracked-secret\n", encoding="utf-8")

    result = _bundle(repo, "v0.1.0-rc.1", "--candidate")

    archive = repo / "dist" / "tangleark-v0.1.0-rc.1.tar.gz"
    assert result.returncode == 0
    payload = _extract(archive, tmp_path / "outside")
    assert (payload / "check.sh").read_text(encoding="utf-8") == "#!/bin/sh\necho probe-ok\n"
    assert not (payload / "SECRET").exists()
    assert not (payload / ".git").exists()
    assert list(payload.rglob(".git")) == []
    probe = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        cwd=payload,
        capture_output=True,
        text=True,
    )
    assert probe.returncode != 0
    subprocess.run(["sh", "-n", str(payload / "check.sh")], check=True)
