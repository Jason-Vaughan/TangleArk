"""Private Settings authentication state and ephemeral browser sessions."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import stat
import threading
import time
import unicodedata
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class AuthError(RuntimeError):
    """Raised when Settings authentication state or input is invalid."""


@dataclass(frozen=True)
class Session:
    bearer: str
    csrf: str
    revision: int


_SCHEMA = 1
_SCRYPT_N = 1 << 14
_SCRYPT_R = 8
_SCRYPT_P = 1
_MAX_FAILURES = 8
_FAILURE_WINDOW_SECONDS = 60.0


class SettingsAuth:
    """Verify Settings credentials without exposing the internal root secret."""

    def __init__(self, path: Path | None, root_secret: str) -> None:
        if len(root_secret) < 32:
            raise AuthError("internal Settings secret must contain at least 32 characters")
        if path is not None and not path.is_absolute():
            raise AuthError("Settings authentication state path must be absolute")
        self.path = path
        self._root_secret = root_secret.encode()
        self._sessions: dict[str, Session] = {}
        self._failures: deque[float] = deque()
        self._lock = threading.Lock()
        self._login_lock = threading.Lock()

    def public_state(self) -> dict[str, object]:
        state = self._read_state()
        return {
            "mode": (
                "legacy"
                if state["legacy_enabled"] and state["password"] is None
                else "setup"
                if state["password"] is None
                else "password"
            )
        }

    def login(self, credential: str) -> Session:
        with self._login_lock:
            self._check_rate_limit()
            state = self._read_state()
            valid = False
            if state["password"] is not None:
                valid = self._verify_password(credential, state["password"])
            elif state["legacy_enabled"]:
                valid = hmac.compare_digest(credential.encode(), self._root_secret)
            if not valid:
                self._record_failure()
                raise AuthError("Settings sign-in failed")
        return self._new_session(int(state["revision"]))

    def create_password(
        self,
        password: str,
        confirmation: str,
        *,
        legacy_access_code: str | None,
    ) -> Session:
        with self._login_lock:
            self._check_rate_limit()
            self._validate_password(password, confirmation)
            with self._state_lock():
                state = self._read_state()
                if state["password"] is not None:
                    raise AuthError("Settings password is already configured")
                if state["legacy_enabled"] and (
                    legacy_access_code is None
                    or not hmac.compare_digest(legacy_access_code.encode(), self._root_secret)
                ):
                    self._record_failure()
                    raise AuthError("Existing Settings access code was not accepted")
                revision = int(state["revision"]) + 1
                updated = {
                    "schema": _SCHEMA,
                    "revision": revision,
                    "legacy_enabled": False,
                    "password": self._password_record(password),
                    "updated_at": datetime.now(UTC).isoformat(),
                }
                if "reset_audit" in state:
                    updated["reset_audit"] = state["reset_audit"]
                self._write_state(updated)
        self._revoke_sessions()
        return self._new_session(revision)

    def authenticate(self, bearer: str) -> Session | None:
        state = self._read_state()
        revision = int(state["revision"])
        # The updater health gate and pre-password API clients use this private
        # deployment secret. It is never returned to, or requested from, the UI.
        if hmac.compare_digest(bearer.encode(), self._root_secret):
            return Session(bearer=bearer, csrf=bearer, revision=revision)
        with self._lock:
            session = self._sessions.get(bearer)
        if session is not None and session.revision == revision:
            return session
        return None

    def csrf_valid(self, bearer: str, csrf: str) -> bool:
        session = self.authenticate(bearer)
        return session is not None and hmac.compare_digest(session.csrf, csrf)

    def _new_session(self, revision: int) -> Session:
        session = Session(secrets.token_urlsafe(32), secrets.token_urlsafe(32), revision)
        with self._lock:
            if len(self._sessions) >= 64:
                self._sessions.pop(next(iter(self._sessions)))
            self._sessions[session.bearer] = session
        return session

    def _revoke_sessions(self) -> None:
        with self._lock:
            self._sessions.clear()

    def _check_rate_limit(self) -> None:
        cutoff = time.monotonic() - _FAILURE_WINDOW_SECONDS
        with self._lock:
            while self._failures and self._failures[0] < cutoff:
                self._failures.popleft()
            if len(self._failures) >= _MAX_FAILURES:
                raise AuthError("Settings sign-in is temporarily unavailable")

    def _record_failure(self) -> None:
        with self._lock:
            self._failures.append(time.monotonic())

    def _password_record(self, password: str) -> dict[str, object]:
        salt = secrets.token_bytes(16)
        digest = self._derive(password, salt)
        return {
            "algorithm": "scrypt",
            "n": _SCRYPT_N,
            "r": _SCRYPT_R,
            "p": _SCRYPT_P,
            "salt": salt.hex(),
            "digest": digest.hex(),
        }

    def _verify_password(self, password: str, record: object) -> bool:
        if not isinstance(record, dict):
            raise AuthError("Settings authentication state is invalid")
        try:
            if (
                record["algorithm"] != "scrypt"
                or record["n"] != _SCRYPT_N
                or record["r"] != _SCRYPT_R
                or record["p"] != _SCRYPT_P
            ):
                raise AuthError("Settings authentication parameters are invalid")
            salt = bytes.fromhex(str(record["salt"]))
            expected = bytes.fromhex(str(record["digest"]))
        except (KeyError, ValueError) as error:
            raise AuthError("Settings authentication state is invalid") from error
        return hmac.compare_digest(self._derive(password, salt), expected)

    def _derive(self, password: str, salt: bytes) -> bytes:
        material = hmac.digest(self._root_secret, password.encode("utf-8"), "sha256")
        return hashlib.scrypt(
            material,
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            dklen=32,
        )

    @staticmethod
    def _validate_password(password: str, confirmation: str) -> None:
        if not hmac.compare_digest(password.encode("utf-8"), confirmation.encode("utf-8")):
            raise AuthError("Password confirmation does not match")
        if not 10 <= len(password) <= 256:
            raise AuthError("Settings password must contain 10 to 256 characters")
        if any(unicodedata.category(character) == "Cc" for character in password):
            raise AuthError("Settings password must not contain control characters")

    def _read_state(self) -> dict[str, Any]:
        if self.path is None:
            return _legacy_state()
        try:
            descriptor = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            return _legacy_state()
        except OSError as error:
            raise AuthError("Settings authentication state cannot be opened safely") from error
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise AuthError("Settings authentication state must be a private regular file")
            with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
                descriptor = -1
                state = json.load(stream)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise AuthError("Settings authentication state is invalid") from error
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        return _validate_loaded_state(state)

    @contextlib.contextmanager
    def _state_lock(self) -> Iterator[None]:
        if self.path is None:
            yield
            return
        _ensure_private_directory(self.path.parent)
        lock_path = self.path.with_name(f".{self.path.name}.lock")
        descriptor = os.open(
            lock_path,
            os.O_RDWR | os.O_CREAT | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise AuthError("Settings authentication lock must be a regular file")
            os.fchmod(descriptor, 0o600)
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            os.close(descriptor)

    def _write_state(self, state: dict[str, object]) -> None:
        if self.path is None:
            raise AuthError("Settings authentication state path is required")
        _atomic_private_write(self.path, json.dumps(state, sort_keys=True).encode() + b"\n")


def initialize_fresh_auth(path: Path) -> None:
    """Create a fresh-install marker without overwriting an existing credential."""
    if not path.is_absolute():
        raise AuthError("Settings authentication state path must be absolute")
    state = {
        "schema": _SCHEMA,
        "revision": 0,
        "legacy_enabled": False,
        "password": None,
        "updated_at": datetime.now(UTC).isoformat(),
    }
    _ensure_private_directory(path.parent)
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except FileExistsError:
        SettingsAuth(path, "fresh-state-validation-secret-0000").public_state()
        return
    except OSError as error:
        raise AuthError("Settings authentication state could not be created safely") from error
    try:
        os.fchmod(descriptor, 0o600)
        _write_descriptor(descriptor, json.dumps(state, sort_keys=True).encode() + b"\n")
        os.fsync(descriptor)
    except OSError as error:
        raise AuthError("Settings authentication state could not be created safely") from error
    finally:
        os.close(descriptor)
    _fsync_directory(path.parent)


def reset_settings_password(path: Path, audit_path: Path) -> None:
    """Use host filesystem authority to require local password onboarding again."""
    if not path.is_absolute() or not audit_path.is_absolute():
        raise AuthError("reset paths must be absolute")
    auth = SettingsAuth(path, "reset-authority-placeholder-00000000")
    with auth._state_lock():
        state = auth._read_state()
        prior_evidence = state.get("reset_audit")
        if isinstance(prior_evidence, dict):
            prepared, committed = _reset_audit_status(audit_path, prior_evidence)
            if not prepared:
                raise AuthError("Settings reset audit evidence cannot be reconciled")
            if not committed:
                _append_reset_commit(
                    audit_path, prior_evidence, int(prior_evidence["prior_revision"]) + 1
                )
            if state["password"] is None:
                return

        txid = secrets.token_hex(16)
        prepared_at = datetime.now(UTC).isoformat()
        actor_uid = os.getuid()
        prior_revision = int(state["revision"])
        reset_evidence: dict[str, object] = {
            "event": "settings_password_reset",
            "txid": txid,
            "prepared_at": prepared_at,
            "actor_uid": actor_uid,
            "prior_revision": prior_revision,
        }
        _append_audit(
            audit_path,
            "settings_password_reset_prepared",
            txid=txid,
            prepared_at=prepared_at,
            actor_uid=actor_uid,
            prior_revision=prior_revision,
            target_revision=prior_revision + 1,
        )
        auth._write_state(
            {
                "schema": _SCHEMA,
                "revision": prior_revision + 1,
                "legacy_enabled": False,
                "password": None,
                "updated_at": datetime.now(UTC).isoformat(),
                "reset_audit": reset_evidence,
            }
        )
        persisted = auth._read_state()
        if (
            persisted.get("reset_audit") != reset_evidence
            or persisted.get("revision") != prior_revision + 1
            or persisted.get("password") is not None
        ):
            raise AuthError("Settings reset state transaction could not be verified")
        _append_reset_commit(audit_path, reset_evidence, prior_revision + 1)


def _legacy_state() -> dict[str, object]:
    return {"schema": _SCHEMA, "revision": 0, "legacy_enabled": True, "password": None}


def _validate_loaded_state(value: object) -> dict[str, Any]:
    required = {"schema", "revision", "legacy_enabled", "password", "updated_at"}
    if (
        not isinstance(value, dict)
        or set(value) not in (required, required | {"reset_audit"})
        or value.get("schema") != _SCHEMA
        or isinstance(value.get("revision"), bool)
        or not isinstance(value.get("revision"), int)
        or value["revision"] < 0
        or value.get("legacy_enabled") is not False
        or not isinstance(value.get("updated_at"), str)
    ):
        raise AuthError("Settings authentication state is invalid")
    try:
        datetime.fromisoformat(value["updated_at"])
    except ValueError as error:
        raise AuthError("Settings authentication state is invalid") from error
    reset_audit = value.get("reset_audit")
    if reset_audit is not None:
        _validate_reset_audit(reset_audit, int(value["revision"]))
    password = value.get("password")
    if password is None:
        return value
    if (
        not isinstance(password, dict)
        or set(password) != {"algorithm", "n", "r", "p", "salt", "digest"}
        or password.get("algorithm") != "scrypt"
        or password.get("n") != _SCRYPT_N
        or password.get("r") != _SCRYPT_R
        or password.get("p") != _SCRYPT_P
    ):
        raise AuthError("Settings authentication state is invalid")
    try:
        salt = bytes.fromhex(password["salt"])
        digest = bytes.fromhex(password["digest"])
    except (KeyError, TypeError, ValueError) as error:
        raise AuthError("Settings authentication state is invalid") from error
    if len(salt) != 16 or len(digest) != 32:
        raise AuthError("Settings authentication state is invalid")
    return value


def _validate_reset_audit(value: object, revision: int) -> None:
    if (
        not isinstance(value, dict)
        or set(value) != {"event", "txid", "prepared_at", "actor_uid", "prior_revision"}
        or value.get("event") != "settings_password_reset"
        or not isinstance(value.get("txid"), str)
        or len(value["txid"]) != 32
        or any(character not in "0123456789abcdef" for character in value["txid"])
        or not isinstance(value.get("prepared_at"), str)
        or isinstance(value.get("actor_uid"), bool)
        or not isinstance(value.get("actor_uid"), int)
        or value["actor_uid"] < 0
        or isinstance(value.get("prior_revision"), bool)
        or not isinstance(value.get("prior_revision"), int)
        or value["prior_revision"] < 0
        or revision < value["prior_revision"] + 1
    ):
        raise AuthError("Settings reset audit evidence is invalid")
    try:
        datetime.fromisoformat(value["prepared_at"])
    except ValueError as error:
        raise AuthError("Settings reset audit evidence is invalid") from error


def _ensure_private_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise AuthError("Settings authentication directory must be a private directory")
    os.chmod(path, 0o700)


def _atomic_private_write(path: Path, data: bytes) -> None:
    if not path.is_absolute():
        raise AuthError("Settings authentication state path must be absolute")
    _ensure_private_directory(path.parent)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(12)}.tmp")
    descriptor: int | None = None
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        os.fchmod(descriptor, 0o600)
        _write_descriptor(descriptor, data)
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = None
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    except OSError as error:
        raise AuthError("Settings authentication state could not be written safely") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


def _write_descriptor(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        written = os.write(descriptor, view[offset:])
        if written <= 0:
            raise OSError("private state write did not complete")
        offset += written


def _fsync_directory(path: Path) -> None:
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _ensure_durable_directory(path: Path) -> None:
    existing_ancestor = path
    while not existing_ancestor.exists() and existing_ancestor != existing_ancestor.parent:
        existing_ancestor = existing_ancestor.parent
    path.mkdir(parents=True, exist_ok=True)
    cursor = path
    while True:
        _fsync_directory(cursor)
        if cursor == existing_ancestor:
            break
        cursor = cursor.parent


def _append_audit(path: Path, event: str, **details: object) -> None:
    record = {"at": datetime.now(UTC).isoformat(), "event": event, **details}
    serialized = json.dumps(record, sort_keys=True).encode() + b"\n"
    try:
        _ensure_durable_directory(path.parent)
        descriptor = os.open(
            path,
            os.O_APPEND | os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            os.close(descriptor)
            raise AuthError("Settings reset audit must be a regular file")
        try:
            os.fchmod(descriptor, 0o600)
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            _read_and_repair_audit(descriptor)
            os.lseek(descriptor, 0, os.SEEK_END)
            _write_descriptor(descriptor, serialized)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        _fsync_directory(path.parent)
    except OSError as error:
        raise AuthError("Settings reset could not be audited") from error


def _append_reset_commit(path: Path, evidence: dict[str, object], revision: int) -> None:
    _append_audit(
        path,
        "settings_password_reset_committed",
        txid=evidence["txid"],
        prepared_at=evidence["prepared_at"],
        actor_uid=evidence["actor_uid"],
        prior_revision=evidence["prior_revision"],
        revision=revision,
    )


def _reset_audit_status(path: Path, evidence: dict[str, object]) -> tuple[bool, bool]:
    try:
        descriptor = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return False, False
    except OSError as error:
        raise AuthError("Settings reset audit could not be reconciled") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise AuthError("Settings reset audit must be a regular file")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        serialized = _read_and_repair_audit(descriptor)
        records = [json.loads(line) for line in serialized.decode("utf-8").splitlines() if line]
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AuthError("Settings reset audit could not be reconciled") from error
    finally:
        if descriptor >= 0:
            os.close(descriptor)

    txid = evidence["txid"]
    prepared = False
    committed = False
    for record in records:
        if not isinstance(record, dict) or record.get("txid") != txid:
            continue
        event = record.get("event")
        if event == "settings_password_reset_prepared":
            prepared = prepared or (
                record.get("prepared_at") == evidence["prepared_at"]
                and record.get("actor_uid") == evidence["actor_uid"]
                and record.get("prior_revision") == evidence["prior_revision"]
                and record.get("target_revision") == int(evidence["prior_revision"]) + 1
            )
        elif event == "settings_password_reset_committed":
            committed = committed or (
                record.get("prepared_at") == evidence["prepared_at"]
                and record.get("actor_uid") == evidence["actor_uid"]
                and record.get("prior_revision") == evidence["prior_revision"]
                and record.get("revision") == int(evidence["prior_revision"]) + 1
            )
    if committed and not prepared:
        raise AuthError("Settings reset audit commit has no matching preparation")
    return prepared, committed


def _read_and_repair_audit(descriptor: int) -> bytes:
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    while True:
        chunk = os.read(descriptor, 64 * 1024)
        if not chunk:
            break
        chunks.append(chunk)
    serialized = b"".join(chunks)
    if serialized and not serialized.endswith(b"\n"):
        complete_length = serialized.rfind(b"\n") + 1
        os.ftruncate(descriptor, complete_length)
        os.fsync(descriptor)
        serialized = serialized[:complete_length]
    return serialized
