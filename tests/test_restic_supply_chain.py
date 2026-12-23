"""Supply-chain authentication for the CI-installed restic binary (issue #49).

These tests never touch the real network or the real restic project. They
stand up a local fake HTTP server and ephemeral GPG keypairs, then point
``scripts/install-restic-authenticated.sh`` at them through its env-var
overrides so the installer's authentication logic can be exercised exactly
as it runs in CI, without depending on restic.net or GitHub being reachable.
"""

from __future__ import annotations

import bz2
import hashlib
import importlib.util
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "install-restic-authenticated.sh"
PUBLISH_SCRIPT = ROOT / "scripts" / "restic-safe-publish.py"
CI = ROOT / ".github" / "workflows" / "ci.yml"
_SPEC = importlib.util.spec_from_file_location("restic_safe_publish", PUBLISH_SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
safe_publish = importlib.util.module_from_spec(_SPEC)
sys.modules["restic_safe_publish"] = safe_publish
_SPEC.loader.exec_module(safe_publish)

pytestmark = pytest.mark.skipif(
    shutil.which("gpg") is None or shutil.which("bunzip2") is None,
    reason="gpg and bunzip2 are required to exercise the real authentication path",
)


def _asset_name(version: str) -> str:
    """Compute the asset filename the installer derives from the live host."""
    os_name = platform.system().lower()
    arch = platform.machine()
    arch = {"x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(arch, arch)
    return f"restic_{version}_{os_name}_{arch}.bz2"


@dataclass
class _Signer:
    """An ephemeral GPG identity used only within a single test."""

    home: Path
    fingerprint: str
    public_key_path: Path

    def sign(self, payload: Path) -> bytes:
        """Return a detached armored signature over `payload`."""
        out = payload.with_suffix(payload.suffix + ".sig")
        subprocess.run(
            [
                "gpg",
                "--homedir",
                str(self.home),
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--local-user",
                self.fingerprint,
                "--detach-sign",
                "--armor",
                "-o",
                str(out),
                str(payload),
            ],
            check=True,
            capture_output=True,
        )
        return out.read_bytes()


@pytest.fixture
def gpg_home_factory():
    """Create short-path GNUPGHOME directories (pytest's tmp_path is too deep
    on macOS for gpg-agent's Unix socket) and kill/remove them afterward."""
    created: list[Path] = []

    def factory(name: str) -> Path:
        home = Path(tempfile.mkdtemp(dir="/tmp", prefix=f"ta-restic-{name}-"))
        home.chmod(0o700)
        created.append(home)
        return home

    yield factory
    for home in created:
        subprocess.run(
            ["gpgconf", "--homedir", str(home), "--kill", "all"],
            capture_output=True,
            check=False,
        )
        shutil.rmtree(home, ignore_errors=True)


def _make_signer(tmp_path: Path, home: Path, name: str) -> _Signer:
    """Generate a throwaway ed25519 key pair and export its public key."""
    identity = f"Test {name} <{name}@example.com>"
    subprocess.run(
        [
            "gpg",
            "--homedir",
            str(home),
            "--batch",
            "--quick-gen-key",
            "--passphrase",
            "",
            identity,
            "ed25519",
            "sign",
            "0",
        ],
        check=True,
        capture_output=True,
    )
    listed = subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", "--list-keys", "--with-colons"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    fingerprint = None
    pending = False
    for line in listed.splitlines():
        fields = line.split(":")
        if fields[0] == "pub":
            pending = True
            continue
        if fields[0] == "sub":
            pending = False
            continue
        if fields[0] == "fpr" and pending:
            fingerprint = fields[9]
            pending = False
    assert fingerprint is not None
    public_key_path = tmp_path / f"{name}.asc"
    exported = subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", "--export", "--armor", fingerprint],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    public_key_path.write_text(exported, encoding="utf-8")
    return _Signer(home=home, fingerprint=fingerprint, public_key_path=public_key_path)


class _FixtureHandler(BaseHTTPRequestHandler):
    """Serve SHA256SUMS, its signature, and release assets from mutable state."""

    server: _FixtureServer

    def do_GET(self) -> None:
        """Serve the requested fixture resource, or 404."""
        state = self.server.state
        state.requested_paths.append(self.path)
        name = self.path.lstrip("/")
        if name == "SHA256SUMS":
            self._respond(state.sums_text.encode("utf-8"))
            return
        if name == "SHA256SUMS.asc":
            if state.sums_signature is None:
                self.send_error(404)
                return
            self._respond(state.sums_signature)
            return
        if name in state.assets:
            self._respond(state.assets[name])
            return
        self.send_error(404)

    def _respond(self, payload: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:
        """Keep test output quiet."""


class _FixtureServer(ThreadingHTTPServer):
    """HTTP server carrying mutable fixture state for one test."""

    state: SimpleNamespace


@pytest.fixture
def fixture_server():
    """Run a local fake release server and return its base URL and state."""
    state = SimpleNamespace(
        sums_text="",
        sums_signature=None,
        assets={},
        requested_paths=[],
    )
    server = _FixtureServer(("127.0.0.1", 0), _FixtureHandler)
    server.state = state
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@dataclass
class _Env:
    """Env-var overrides the installer accepts, assembled per test."""

    version: str
    base_url: str
    key_file: Path
    pinned_fingerprint: str
    cache_dir: Path
    out_dir: Path
    extra: dict[str, str] = field(default_factory=dict)

    def as_dict(self) -> dict[str, str]:
        import os

        env = dict(os.environ)
        env.update(
            {
                "RESTIC_AUTH_ALLOW_TEST_OVERRIDES": "1",
                "RESTIC_AUTH_VERSION": self.version,
                "RESTIC_AUTH_BASE_URL": self.base_url,
                "RESTIC_AUTH_KEY_FILE": str(self.key_file),
                "RESTIC_AUTH_PINNED_FINGERPRINT": self.pinned_fingerprint,
                "RESTIC_AUTH_CACHE_DIR": str(self.cache_dir),
                "RESTIC_AUTH_OUT_DIR": str(self.out_dir),
            }
        )
        env.update(self.extra)
        return env


def _run_installer(env: _Env) -> subprocess.CompletedProcess[str]:
    """Invoke the installer script with the given env overrides."""
    return subprocess.run(
        [str(SCRIPT)],
        env=env.as_dict(),
        capture_output=True,
        text=True,
        check=False,
    )


def _bz2_asset(payload: bytes) -> bytes:
    """Compress a fixture payload the way restic's real release assets are."""
    return bz2.compress(payload)


def test_authenticated_binary_is_installed_and_runnable(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A correctly signed SHA256SUMS authenticates and installs the asset."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"

    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode == 0, completed.stderr

    installed = env.out_dir / "restic"
    assert installed.is_file()
    assert installed.read_bytes() == payload
    cache_entries = list(env.cache_dir.glob(f"restic-{version}-{digest}"))
    assert len(cache_entries) == 1


def test_cache_is_reused_without_a_second_asset_download(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A second run reuses the authenticated cache instead of refetching the asset."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    first = _run_installer(env)
    assert first.returncode == 0, first.stderr
    second = _run_installer(env)
    assert second.returncode == 0, second.stderr

    asset_requests = [path for path in state.requested_paths if path.lstrip("/") == asset]
    assert len(asset_requests) == 1
    sums_requests = [path for path in state.requested_paths if path.lstrip("/") == "SHA256SUMS"]
    assert len(sums_requests) == 2


def test_poisoned_cached_asset_is_not_trusted_and_is_redownloaded(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """Local tampering with the cache cannot plant a forged binary.

    The cache keys and re-validates the compressed asset against this run's
    freshly authenticated digest -- there is deliberately no locally written
    sidecar hash to also forge, which is what made an earlier design
    poisonable by anyone with write access to the cache directory.
    """
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    first = _run_installer(env)
    assert first.returncode == 0, first.stderr

    cached_asset = env.cache_dir / f"restic-{version}-{digest}" / asset
    assert cached_asset.is_file()
    cached_asset.write_bytes(_bz2_asset(b"#!/bin/sh\necho malicious-cache-poison\n"))

    second = _run_installer(env)
    assert second.returncode == 0, second.stderr
    assert "failed authenticated digest recheck" in second.stderr
    installed = env.out_dir / "restic"
    assert installed.read_bytes() == payload

    asset_requests = [path for path in state.requested_paths if path.lstrip("/") == asset]
    assert len(asset_requests) == 2


def test_stale_cache_directory_is_overwritten_without_recursive_deletion(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A stale/wrong-digest cache entry is re-authenticated and overwritten
    by name, never by recursively removing its directory first.

    final_dir is built from caller-supplied cache_dir; `rm -rf` on that
    pathname would follow whatever it resolves to at that exact moment,
    with no fd-anchoring or symlink protection, and a symlinked or
    replaced ancestor could redirect it well outside the cache tree. A
    sentinel file placed alongside the stale asset proves nothing
    recursive happened: it is still there afterward, because only the
    one named asset entry was ever touched.
    """
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    first = _run_installer(env)
    assert first.returncode == 0, first.stderr

    final_dir = env.cache_dir / f"restic-{version}-{digest}"
    cached_asset = final_dir / asset
    assert cached_asset.is_file()
    cached_asset.write_bytes(_bz2_asset(b"#!/bin/sh\necho malicious-cache-poison\n"))
    sentinel = final_dir / "unrelated-sentinel-file.txt"
    sentinel.write_text("sentinel-content\n", encoding="utf-8")

    second = _run_installer(env)
    assert second.returncode == 0, second.stderr
    assert "failed authenticated digest recheck" in second.stderr
    assert sentinel.is_file()
    assert sentinel.read_text(encoding="utf-8") == "sentinel-content\n"


def test_cache_refetch_path_never_recursively_removes_final_dir() -> None:
    """The stale-cache re-fetch branch no longer runs rm -rf on final_dir."""
    text = SCRIPT.read_text(encoding="utf-8")
    refetch_branch = text.split('if [ "$cache_hit" != true ]; then', 1)[1].split("bunzip2", 1)[0]
    code_lines = [line for line in refetch_branch.splitlines() if not line.strip().startswith("#")]
    assert not any("rm -rf" in line for line in code_lines)
    assert "final_dir" in refetch_branch  # still present (read, just not removed)


def test_cache_hash_runs_against_a_private_copy_not_the_shared_path(tmp_path: Path) -> None:
    """The shared cache path is read exactly once per run, into a private file.

    Hashing cached_asset in place and separately reopening it later for
    decompression would leave a check-then-use window in which the shared,
    potentially attacker-writable path could be swapped between the two
    opens. This asserts the implementation copies it into work_dir first and
    only ever hashes/decompresses that private copy afterward -- the dynamic
    poisoned-cache test above proves the externally observable effect of
    this; this proves the mechanism that makes it true in general, not only
    for a swap that happens to land between two whole runs.
    """
    text = SCRIPT.read_text(encoding="utf-8")
    cache_section = text.split('final_dir="$cache_dir/restic-', 1)[1]
    cache_section = cache_section.split('if [ "$cache_hit" != true ]', 1)[0]
    assert 'cp -- "$cached_asset" "$cache_candidate"' in cache_section
    assert 'sha256_of "$cache_candidate"' in cache_section
    assert 'sha256_of "$cached_asset"' not in cache_section
    assert 'asset_path="$cache_candidate"' in cache_section


def test_symlinked_cached_asset_is_not_followed_and_is_redownloaded(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A cached_asset that is itself a symlink is treated as a miss, not a hit."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    cache_dir = tmp_path / "cache"
    final_dir = cache_dir / f"restic-{version}-{digest}"
    final_dir.mkdir(parents=True)
    elsewhere = tmp_path / "elsewhere-outside-cache"
    elsewhere.write_bytes(compressed)
    (final_dir / asset).symlink_to(elsewhere)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=cache_dir,
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode == 0, completed.stderr
    assert "downloading" in completed.stderr
    installed = env.out_dir / "restic"
    assert installed.read_bytes() == payload
    assert not (final_dir / asset).is_symlink()


def test_ancestor_symlink_under_cache_dir_skips_cache_but_still_installs(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A symlinked cache_dir ancestor fails cache publication only, non-fatally."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    linked_parent = tmp_path / "linked-parent"
    linked_parent.symlink_to(real_parent)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=linked_parent / "cache",
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode == 0, completed.stderr
    assert "cache publication failed or detected a substitution" in completed.stderr
    assert "path component is a symlink or not a directory" in completed.stderr
    installed = env.out_dir / "restic"
    assert installed.read_bytes() == payload


def test_ancestor_symlink_under_out_dir_fails_closed(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A symlinked out_dir ancestor fails the overall install, fatally."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    linked_parent = tmp_path / "linked-parent"
    linked_parent.symlink_to(real_parent)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=linked_parent / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode != 0
    assert "output publication failed or detected a substitution" in completed.stderr
    assert "path component is a symlink or not a directory" in completed.stderr


def test_disallowed_version_characters_are_rejected(tmp_path: Path, fixture_server) -> None:
    """A version containing path or shell metacharacters is refused outright."""
    base_url, state = fixture_server
    for bad_version in ("../../etc/passwd", "1.0 0", "1.0;rm", "-rf", "1.0/2.0"):
        env = _Env(
            version=bad_version,
            base_url=base_url,
            key_file=tmp_path / "missing-key.asc",
            pinned_fingerprint="0" * 40,
            cache_dir=tmp_path / "cache",
            out_dir=tmp_path / "out",
        )
        completed = _run_installer(env)
        assert completed.returncode != 0, bad_version
        assert "refusing" in completed.stderr, bad_version
    assert state.requested_paths == []


def test_env_overrides_are_ignored_without_the_test_sentinel(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """Ambient RESTIC_AUTH_* vars do nothing unless the test sentinel is set.

    This is what keeps a production (CI) invocation safe even if one of
    these variables is somehow already present in the ambient environment:
    without RESTIC_AUTH_ALLOW_TEST_OVERRIDES=1, the script always uses its
    hardcoded pin regardless of what is set around it.
    """
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    env = _Env(
        version="9.9.9-test",
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    env_dict = env.as_dict()
    del env_dict["RESTIC_AUTH_ALLOW_TEST_OVERRIDES"]
    # Without the sentinel, base_url/version/key_file/fingerprint fall back
    # to the script's REAL hardcoded pin -- i.e. it would actually try the
    # real restic.net/GitHub release. A well-connected CI runner can finish
    # that real fetch in well under a second, so racing it with a timeout is
    # not reliable (it was caught doing exactly that on a fast runner) and
    # it would mean this suite sometimes touches the real network, which it
    # must never do. Intercept curl instead: a fake binary on PATH records
    # the URL it was asked to fetch and fails immediately, so the real
    # network is never reached regardless of how fast or slow it would have
    # been, while still proving which base_url/version the script actually
    # used.
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    curl_log = tmp_path / "curl-requests.log"
    fake_curl = fake_bin / "curl"
    fake_curl.write_text(
        f'#!/bin/sh\necho "$@" >> "{curl_log}"\nexit 7\n',
        encoding="utf-8",
    )
    fake_curl.chmod(0o755)
    env_dict["PATH"] = f"{fake_bin}{os.pathsep}{env_dict['PATH']}"

    completed = subprocess.run(
        [str(SCRIPT)], env=env_dict, capture_output=True, text=True, check=False
    )
    assert completed.returncode != 0
    requests = curl_log.read_text(encoding="utf-8") if curl_log.exists() else ""
    assert "restic.net" not in requests
    assert base_url not in requests
    assert "github.com/restic/restic/releases/download/v0.20.0/SHA256SUMS" in requests
    assert str(legit.public_key_path) not in completed.stderr
    assert state.requested_paths == []


def test_output_symlink_is_replaced_atomically_without_being_followed(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A pre-existing destination symlink is replaced, never written through.

    A plain cp/chmod onto out_dir/restic would follow a symlink there and
    clobber (and chmod) whatever it points at. Publication instead writes a
    create-only temp file inside out_dir and atomically renames it onto
    restic, which replaces the symlink itself without ever dereferencing it.
    """
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    out_dir = tmp_path / "out"
    out_dir.mkdir()
    sentinel = tmp_path / "sentinel-outside-out-dir"
    sentinel.write_text("sentinel-content\n", encoding="utf-8")
    sentinel.chmod(0o644)
    (out_dir / "restic").symlink_to(sentinel)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=out_dir,
    )
    completed = _run_installer(env)
    assert completed.returncode == 0, completed.stderr

    assert sentinel.read_text(encoding="utf-8") == "sentinel-content\n"
    assert (sentinel.stat().st_mode & 0o777) == 0o644
    installed = out_dir / "restic"
    assert not installed.is_symlink()
    assert installed.read_bytes() == payload


def test_signed_digest_valid_but_wrong_reported_version_is_rejected(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A fully authenticated asset that reports the wrong version is refused.

    SHA256SUMS is correctly signed and its digest matches the served bytes
    exactly -- only the executed binary's own reported version differs from
    the pinned version, which must fail closed on its own.
    """
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    wrong_version_payload = b"#!/bin/sh\necho restic 1.1.1-wrong fixture\n"
    compressed = _bz2_asset(wrong_version_payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode != 0
    assert "expected pinned version" in completed.stderr
    assert not (env.out_dir / "restic").exists()
    # The compressed asset is authentic bytes for an honestly signed release,
    # but publication is deferred until decompression AND the version check
    # both succeed -- a version mismatch must leave no cache residue at all.
    assert list(env.cache_dir.glob("restic-*")) == []


def test_checksum_matching_unauthenticated_substitute_is_rejected(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A checksum match alone does not authenticate a substitute asset."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    attacker = _make_signer(tmp_path, gpg_home_factory("attacker"), "attacker")
    version = "9.9.9-test"
    asset = _asset_name(version)
    substitute_payload = b"#!/bin/sh\necho malicious-substitute\n"
    compressed = _bz2_asset(substitute_payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    # The checksum line is internally correct for the substitute bytes -- a
    # naive "does the digest match" check would accept this.
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    # ...but it is signed by a key the installer does not trust.
    state.sums_signature = attacker.sign(sums_path)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode != 0
    assert "refusing" in completed.stderr
    assert not (env.out_dir / "restic").exists()
    assert list(env.cache_dir.glob("restic-*")) == []


def test_malformed_signature_data_fails_closed(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """Signature bytes that are not valid OpenPGP data at all are refused."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    state.sums_signature = b"this is not a PGP signature\n"

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode != 0
    assert "signature verification failed" in completed.stderr
    assert not (env.out_dir / "restic").exists()


def test_ambiguous_duplicate_valid_signature_is_rejected(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """Two independently valid signatures from the same key are not 'exactly one'.

    gpg exits 0 as long as every signature present verifies, even if there
    are several of them -- it does not itself enforce "exactly one". The
    installer requires exactly one VALIDSIG record so a status output with
    more than one, even all from the pinned key, is treated as ambiguous
    and refused rather than silently accepted.
    """
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    payload = f"#!/bin/sh\necho restic {version} fixture\n".encode()
    compressed = _bz2_asset(payload)
    digest = hashlib.sha256(compressed).hexdigest()
    state.assets[asset] = compressed
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    first_signature = legit.sign(sums_path)
    second_signature = legit.sign(sums_path)
    state.sums_signature = first_signature + second_signature

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode != 0
    assert "exactly one VALIDSIG" in completed.stderr
    assert not (env.out_dir / "restic").exists()


def test_pinned_fingerprint_mismatch_fails_before_any_fetch(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A key file that does not match the pinned fingerprint aborts immediately."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    env = _Env(
        version="9.9.9-test",
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint="0" * 40,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode != 0
    assert "does not match pinned fingerprint" in completed.stderr
    assert state.requested_paths == []


def test_digest_mismatch_after_valid_signature_fails_closed(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """A tampered asset body is rejected even though SHA256SUMS itself is authentic."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    asset = _asset_name(version)
    honest_payload = b"#!/bin/sh\necho fixture-restic\n"
    honest_compressed = _bz2_asset(honest_payload)
    digest = hashlib.sha256(honest_compressed).hexdigest()
    state.sums_text = f"{digest}  {asset}\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)
    # The server now serves different bytes than the ones that were signed for.
    state.assets[asset] = _bz2_asset(b"#!/bin/sh\necho tampered-in-transit\n")

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode != 0
    assert "digest mismatch" in completed.stderr
    assert not (env.out_dir / "restic").exists()
    assert list(env.cache_dir.glob("restic-*")) == []


def test_missing_platform_entry_fails_closed(
    tmp_path: Path, fixture_server, gpg_home_factory
) -> None:
    """An authenticated SHA256SUMS with no entry for this platform is refused."""
    base_url, state = fixture_server
    legit = _make_signer(tmp_path, gpg_home_factory("legit"), "legit")
    version = "9.9.9-test"
    state.sums_text = f"{'0' * 64}  restic_{version}_plan9_amd64.bz2\n"
    sums_path = tmp_path / "SHA256SUMS"
    sums_path.write_text(state.sums_text, encoding="utf-8")
    state.sums_signature = legit.sign(sums_path)

    env = _Env(
        version=version,
        base_url=base_url,
        key_file=legit.public_key_path,
        pinned_fingerprint=legit.fingerprint,
        cache_dir=tmp_path / "cache",
        out_dir=tmp_path / "out",
    )
    completed = _run_installer(env)
    assert completed.returncode != 0
    assert "expected exactly one authenticated checksum entry" in completed.stderr


def test_version_is_pinned_explicitly_not_resolved_as_latest() -> None:
    """The installer carries an explicit default version, never a 'latest' lookup."""
    text = SCRIPT.read_text(encoding="utf-8")
    assert "version=${RESTIC_AUTH_VERSION:-" in text
    assert "releases/latest" not in text
    assert "/latest" not in text


def test_ci_uses_the_authenticated_installer_and_a_named_runner_image() -> None:
    """CI no longer trusts brew's floating formula or a floating macOS image."""
    workflow = CI.read_text(encoding="utf-8")
    job = workflow.split("macos-backup-safety:", 1)[1]
    assert "brew install restic" not in job
    assert "install-restic-authenticated.sh" in job
    assert "macos-latest" not in job
    assert "github.event_name == 'pull_request' &&" in job
    assert "github.event.pull_request.head.repo.full_name == github.repository &&" in job
    assert "github.event.pull_request.head.sha == vars.TA_MACOS_15_HEAD &&" in job
    assert "'ta-macos-15-arm64' || 'macos-15'" in job
    assert 'cmp "$out_dir/restic" /usr/local/bin/restic' in job


def test_ci_unsets_ambient_override_vars_before_the_production_invocation() -> None:
    """CI explicitly clears RESTIC_AUTH_* before invoking the installer.

    This is belt-and-braces on top of the script's own
    RESTIC_AUTH_ALLOW_TEST_OVERRIDES gate: the production call site itself
    never relies on an ambient environment having the right (absent) shape.
    """
    workflow = CI.read_text(encoding="utf-8")
    job = workflow.split("macos-backup-safety:", 1)[1]
    install_step = job.split("Install authenticated backup tool", 1)[1]
    assert "unset" in install_step
    for name in (
        "RESTIC_AUTH_ALLOW_TEST_OVERRIDES",
        "RESTIC_AUTH_VERSION",
        "RESTIC_AUTH_PINNED_FINGERPRINT",
        "RESTIC_AUTH_KEY_FILE",
        "RESTIC_AUTH_BASE_URL",
        "RESTIC_AUTH_TEST_SYNC_HOOK",
    ):
        assert name in install_step


def test_installer_documents_the_residual_runner_trust_boundary() -> None:
    """The script names the hosted-runner image as an unauthenticated residual boundary."""
    text = SCRIPT.read_text(encoding="utf-8")
    assert "residual" in text.lower()
    assert "runner" in text.lower()


# --- restic-safe-publish.py: descriptor-anchored, no-follow publication ----


def _symlink_stat(uid: int = 0) -> os.stat_result:
    """Build a stat_result for a symlink (S_IFLNK), owned by `uid`."""
    return os.stat_result((0o120777, 1, 1, 1, uid, 0, 0, 0, 0, 0))


def test_resolve_known_aliases_rewrites_only_the_two_known_macos_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only /tmp and /var are ever substituted, and only to their real target.

    Fully mocked rather than relying on the real filesystem's /tmp and
    /var, which are macOS-style symlinks on macOS but ordinary
    directories on Linux -- this must hold the same way on both.
    """

    def fake_lstat(path, *a, **kw):
        if path in ("/tmp", "/var"):
            return _symlink_stat()
        raise AssertionError(f"unexpected lstat: {path!r}")

    def fake_readlink(path, *a, **kw):
        if path == "/tmp":
            return "private/tmp"
        if path == "/var":
            return "private/var"
        raise AssertionError(f"unexpected readlink: {path!r}")

    monkeypatch.setattr(safe_publish.os, "lstat", fake_lstat)
    monkeypatch.setattr(safe_publish.os, "readlink", fake_readlink)

    assert safe_publish.resolve_known_aliases("/tmp/a/b") == "/private/tmp/a/b"
    assert safe_publish.resolve_known_aliases("/var/a/b") == "/private/var/a/b"
    assert safe_publish.resolve_known_aliases("/tmp") == "/private/tmp"
    # Not under /tmp or /var at all -- returned unchanged without ever
    # consulting lstat/readlink (the fakes above would raise if it did).
    assert safe_publish.resolve_known_aliases("/Users/me/.cache") == "/Users/me/.cache"


def test_resolve_known_aliases_rejects_a_mismatched_or_unowned_alias(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A /tmp that does not resolve exactly as expected is refused, not trusted.

    Both scenarios mock lstat to report an actual symlink (as macOS's real
    /tmp is) so the rejection is exercised the same way on every platform,
    regardless of what the real /tmp happens to be on the host running
    this test.
    """

    def fake_lstat_unowned(path, *a, **kw):
        if path == "/tmp":
            return _symlink_stat(uid=1234)
        raise AssertionError(f"unexpected lstat: {path!r}")

    def fake_readlink_correct_target(path, *a, **kw):
        if path == "/tmp":
            return "private/tmp"
        raise AssertionError(f"unexpected readlink: {path!r}")

    monkeypatch.setattr(safe_publish.os, "lstat", fake_lstat_unowned)
    monkeypatch.setattr(safe_publish.os, "readlink", fake_readlink_correct_target)
    with pytest.raises(safe_publish.SafePublishError, match="not the expected validated"):
        safe_publish.resolve_known_aliases("/tmp/a")

    def fake_lstat_root_owned(path, *a, **kw):
        if path == "/tmp":
            return _symlink_stat(uid=0)
        raise AssertionError(f"unexpected lstat: {path!r}")

    def fake_readlink_wrong_target(path, *a, **kw):
        if path == "/tmp":
            return "somewhere/else"
        raise AssertionError(f"unexpected readlink: {path!r}")

    monkeypatch.setattr(safe_publish.os, "lstat", fake_lstat_root_owned)
    monkeypatch.setattr(safe_publish.os, "readlink", fake_readlink_wrong_target)
    with pytest.raises(safe_publish.SafePublishError, match="not the expected validated"):
        safe_publish.resolve_known_aliases("/tmp/a")


def test_resolve_known_aliases_leaves_an_ordinary_directory_unchanged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A /tmp or /var that is a plain directory, not a symlink, is left alone.

    This is the real shape on Linux, where /tmp and /var are ordinary
    directories rather than macOS-style aliases: there is nothing to
    substitute, and readlink must never even be attempted on a
    non-symlink (it raises EINVAL there, which is exactly the bug this
    test guards against regressing).
    """
    real_lstat = os.lstat

    def fake_lstat_plain_dir(path, *a, **kw):
        if path in ("/tmp", "/var"):
            return os.stat_result((0o40755, 1, 1, 1, 0, 0, 0, 0, 0, 0))  # S_IFDIR, root-owned
        return real_lstat(path, *a, **kw)

    def readlink_must_not_be_called(path, *a, **kw):
        raise AssertionError(f"readlink should not be called for a non-symlink: {path!r}")

    monkeypatch.setattr(safe_publish.os, "lstat", fake_lstat_plain_dir)
    monkeypatch.setattr(safe_publish.os, "readlink", readlink_must_not_be_called)

    assert safe_publish.resolve_known_aliases("/tmp/a/b") == "/tmp/a/b"
    assert safe_publish.resolve_known_aliases("/var/a/b") == "/var/a/b"


def test_open_dir_chain_creates_missing_components_and_rejects_symlinks(
    tmp_path: Path,
) -> None:
    """The walker creates missing directories and refuses an existing symlink."""
    target = tmp_path / "a" / "b" / "c"
    fd = safe_publish.open_dir_chain(str(target))
    try:
        assert os.path.samestat(os.fstat(fd), os.stat(target))
    finally:
        os.close(fd)

    linked = tmp_path / "linked"
    linked.symlink_to(tmp_path / "a")
    with pytest.raises(safe_publish.SafePublishError, match="symlink"):
        safe_publish.open_dir_chain(str(linked / "d"))


def _write_executable(path: Path, body: str) -> None:
    """Write a small shell script and make it executable."""
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _run_publish(
    args: list[str], env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Invoke restic-safe-publish.py as a subprocess with the given args/env."""
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(
        [str(PUBLISH_SCRIPT), *args], env=full_env, capture_output=True, text=True, check=False
    )


def test_live_race_output_temp_replacement_is_detected(tmp_path: Path) -> None:
    """Swapping the staged temp file before rename is caught, not trusted.

    This is a live race against the running process, synchronized by a
    blocking sentinel-gated hook -- not a cross-run poisoning scenario.
    """
    source = tmp_path / "source.bin"
    source.write_bytes(b"authentic-bytes")
    dest_dir = tmp_path / "out"

    hook = tmp_path / "hook.sh"
    _write_executable(
        hook,
        '#!/bin/sh\nif [ "$1" = "output-staged" ]; then echo "attacker-bytes" > "$2/$3"; fi\n',
    )

    completed = _run_publish(
        [
            "publish-output",
            "--source",
            str(source),
            "--dest-dir",
            str(dest_dir),
            "--name",
            "out.bin",
        ],
        env={"RESTIC_AUTH_ALLOW_TEST_OVERRIDES": "1", "RESTIC_AUTH_TEST_SYNC_HOOK": str(hook)},
    )
    assert completed.returncode != 0
    assert "did not match the bytes this process wrote" in completed.stderr
    assert list(dest_dir.iterdir()) == []


def test_live_race_output_staged_symlink_substitution_is_removed_without_following(
    tmp_path: Path,
) -> None:
    """A symlink substituted for the staged temp entry is removed, not left installed.

    Earlier, reopening the published name O_NOFOLLOW raised an uncaught
    OSError when it turned out to be a symlink rather than a regular file
    with different content, skipping cleanup entirely and leaving the
    attacker's symlink installed at the caller-visible final name. This
    proves the failure path now removes it and never follows it to the
    sentinel it points at.
    """
    source = tmp_path / "source.bin"
    source.write_bytes(b"authentic-bytes")
    dest_dir = tmp_path / "out"
    sentinel = tmp_path / "sentinel-outside-dest-dir.txt"
    sentinel.write_text("sentinel-content\n", encoding="utf-8")

    hook = tmp_path / "hook.sh"
    _write_executable(
        hook,
        "#!/bin/sh\n"
        f'if [ "$1" = "output-staged" ]; then rm -f "$2/$3"; ln -s "{sentinel}" "$2/$3"; fi\n',
    )

    completed = _run_publish(
        [
            "publish-output",
            "--source",
            str(source),
            "--dest-dir",
            str(dest_dir),
            "--name",
            "out.bin",
        ],
        env={"RESTIC_AUTH_ALLOW_TEST_OVERRIDES": "1", "RESTIC_AUTH_TEST_SYNC_HOOK": str(hook)},
    )
    assert completed.returncode != 0
    assert "replaced with a symlink" in completed.stderr
    assert list(dest_dir.iterdir()) == []
    assert sentinel.read_text(encoding="utf-8") == "sentinel-content\n"


def test_live_race_cache_staged_symlink_substitution_is_removed_without_following(
    tmp_path: Path,
) -> None:
    """The same symlink-substitution failure, for the cache-publish path."""
    source = tmp_path / "source.bin"
    source.write_bytes(b"authentic-bytes")
    cache_dir = tmp_path / "cache"
    sentinel = tmp_path / "sentinel-outside-cache.txt"
    sentinel.write_text("sentinel-content\n", encoding="utf-8")

    hook = tmp_path / "hook.sh"
    _write_executable(
        hook,
        "#!/bin/sh\n"
        f'if [ "$1" = "cache-staged" ]; then rm -f "$2/$3"; ln -s "{sentinel}" "$2/$3"; fi\n',
    )

    completed = _run_publish(
        [
            "publish-cache",
            "--source",
            str(source),
            "--cache-dir",
            str(cache_dir),
            "--digest-dir",
            "restic-1.0-abc",
            "--name",
            "asset.bz2",
        ],
        env={"RESTIC_AUTH_ALLOW_TEST_OVERRIDES": "1", "RESTIC_AUTH_TEST_SYNC_HOOK": str(hook)},
    )
    assert completed.returncode != 0
    assert "replaced with a symlink" in completed.stderr
    assert list((cache_dir / "restic-1.0-abc").iterdir()) == []
    assert sentinel.read_text(encoding="utf-8") == "sentinel-content\n"


def test_live_race_cache_asset_replacement_is_detected(tmp_path: Path) -> None:
    """The same temp-replacement race, for the cache-publish path."""
    source = tmp_path / "source.bin"
    source.write_bytes(b"authentic-bytes")
    cache_dir = tmp_path / "cache"

    hook = tmp_path / "hook.sh"
    _write_executable(
        hook,
        '#!/bin/sh\nif [ "$1" = "cache-staged" ]; then echo "attacker-bytes" > "$2/$3"; fi\n',
    )

    completed = _run_publish(
        [
            "publish-cache",
            "--source",
            str(source),
            "--cache-dir",
            str(cache_dir),
            "--digest-dir",
            "restic-1.0-abc",
            "--name",
            "asset.bz2",
        ],
        env={"RESTIC_AUTH_ALLOW_TEST_OVERRIDES": "1", "RESTIC_AUTH_TEST_SYNC_HOOK": str(hook)},
    )
    assert completed.returncode != 0
    assert "did not match the bytes this process wrote" in completed.stderr
    assert list((cache_dir / "restic-1.0-abc").iterdir()) == []


def test_live_race_ancestor_replacement_after_validation_is_detected(tmp_path: Path) -> None:
    """Replacing the validated output directory mid-publish is caught.

    The write itself lands safely in the directory this process actually
    validated and held open (proving the descriptor-anchored write is not
    redirected), but the final pathname check then correctly refuses to
    report success, since a later caller looking the path up again would
    find the attacker's replacement, not what was published.
    """
    source = tmp_path / "source.bin"
    source.write_bytes(b"authentic-bytes")
    dest_dir = tmp_path / "out"

    hook = tmp_path / "hook.sh"
    _write_executable(
        hook,
        "#!/bin/sh\n"
        'if [ "$1" = "output-opened" ]; then\n'
        '  mv "$2" "$2.moved-aside"\n'
        '  mkdir -p "$2"\n'
        '  echo attacker-decoy > "$2/decoy"\n'
        "fi\n",
    )

    completed = _run_publish(
        [
            "publish-output",
            "--source",
            str(source),
            "--dest-dir",
            str(dest_dir),
            "--name",
            "out.bin",
        ],
        env={"RESTIC_AUTH_ALLOW_TEST_OVERRIDES": "1", "RESTIC_AUTH_TEST_SYNC_HOOK": str(hook)},
    )
    assert completed.returncode != 0
    assert "an ancestor was replaced during publication" in completed.stderr

    moved_aside = Path(str(dest_dir) + ".moved-aside")
    assert (moved_aside / "out.bin").read_bytes() == b"authentic-bytes"
    assert [p.name for p in dest_dir.iterdir()] == ["decoy"]


def test_live_race_cache_directory_replacement_after_validation_is_detected(
    tmp_path: Path,
) -> None:
    """The same ancestor-replacement race, for the cache digest directory."""
    source = tmp_path / "source.bin"
    source.write_bytes(b"authentic-bytes")
    cache_dir = tmp_path / "cache"

    hook = tmp_path / "hook.sh"
    _write_executable(
        hook,
        "#!/bin/sh\n"
        'if [ "$1" = "cache-opened" ]; then\n'
        '  mv "$2" "$2.moved-aside"\n'
        '  mkdir -p "$2"\n'
        '  echo attacker-decoy > "$2/decoy"\n'
        "fi\n",
    )

    completed = _run_publish(
        [
            "publish-cache",
            "--source",
            str(source),
            "--cache-dir",
            str(cache_dir),
            "--digest-dir",
            "restic-1.0-abc",
            "--name",
            "asset.bz2",
        ],
        env={"RESTIC_AUTH_ALLOW_TEST_OVERRIDES": "1", "RESTIC_AUTH_TEST_SYNC_HOOK": str(hook)},
    )
    assert completed.returncode != 0
    assert "an ancestor was replaced during publication" in completed.stderr

    digest_dir = cache_dir / "restic-1.0-abc"
    moved_aside = Path(str(digest_dir) + ".moved-aside")
    assert (moved_aside / "asset.bz2").read_bytes() == b"authentic-bytes"
    assert [p.name for p in digest_dir.iterdir()] == ["decoy"]


def test_sync_hooks_are_inert_without_the_test_override_sentinel(tmp_path: Path) -> None:
    """A hook that would corrupt the result never runs without the sentinel."""
    source = tmp_path / "source.bin"
    source.write_bytes(b"authentic-bytes")
    dest_dir = tmp_path / "out"

    hook = tmp_path / "hook.sh"
    _write_executable(
        hook,
        '#!/bin/sh\necho "SHOULD NEVER RUN" >> "$0.ran"\nexit 1\n',
    )

    completed = _run_publish(
        [
            "publish-output",
            "--source",
            str(source),
            "--dest-dir",
            str(dest_dir),
            "--name",
            "out.bin",
        ],
        env={"RESTIC_AUTH_TEST_SYNC_HOOK": str(hook)},
    )
    assert completed.returncode == 0, completed.stderr
    assert (dest_dir / "out.bin").read_bytes() == b"authentic-bytes"
    assert not Path(f"{hook}.ran").exists()
