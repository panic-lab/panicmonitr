"""Password providers for direct and service-managed daemon execution.

Service installations use either ``systemd-creds`` or the unattended,
host-bound ``machine-id`` backend. ``env``, ``stdin``, and ``pinentry`` remain
available for direct daemon/container execution.
"""
from __future__ import annotations

import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import re
import sys
from pathlib import Path
from typing import Protocol

import nacl.exceptions
import nacl.secret
import nacl.utils
from argon2.low_level import Type, hash_secret_raw
from loguru import logger

from src import paths
from src.fileutil import atomic_write_text, ensure_private_dir

PASSWORD_ENV = "PANIC_MONITOR_PASSWORD"
PASSWORD_FROM_ENV = "PANIC_MONITOR_PASSWORD_FROM"
CRED_NAME = "panic-monitor-password"

_FORMAT_VERSION = 2
_KDF_NAME = "argon2id"
_KDF_TIME_COST = 3
_KDF_MEMORY_COST = 32768
_KDF_PARALLELISM = 4
_KEY_LEN = 32
_SALT_LEN = 16
_MACHINE_ID_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def _machine_id() -> bytes:
    """Return the validated host ID used to bind a portable credential."""
    found_invalid: tuple[Path, str] | None = None
    for path in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            value = path.read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if not value:
            continue
        if not _MACHINE_ID_RE.fullmatch(value):
            found_invalid = (path, value)
            continue
        return value.lower().encode("ascii")
    if found_invalid is not None:
        source, value = found_invalid
        raise RuntimeError(
            f"machine-id is malformed at {source}: expected 32 hexadecimal "
            f"characters, found {len(value)}"
        )
    raise RuntimeError(
        "machine-id is missing: neither /etc/machine-id nor "
        "/var/lib/dbus/machine-id contains a usable ID; use "
        "--password-from systemd-creds"
    )


def _derive_key(
    salt: bytes,
    *,
    machine_id: bytes | None = None,
    time_cost: int = _KDF_TIME_COST,
    memory_cost: int = _KDF_MEMORY_COST,
    parallelism: int = _KDF_PARALLELISM,
) -> bytes:
    return hash_secret_raw(
        secret=machine_id if machine_id is not None else _machine_id(),
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=_KEY_LEN,
        type=Type.ID,
    )


def _machine_id_digest(machine_id: bytes) -> str:
    return hashlib.sha256(machine_id).hexdigest()


def seal_password_to_path(password: str, destination: Path) -> Path:
    """Atomically write a version-2 host-bound credential to *destination*.

    The machine ID is host binding, not a secret: any process with same-user
    access (and root) can derive this key. Use systemd credentials where its
    service-manager consumer probe succeeds and stronger isolation is needed.
    """
    machine_id = _machine_id()
    salt = nacl.utils.random(_SALT_LEN)
    ciphertext = nacl.secret.SecretBox(
        _derive_key(salt, machine_id=machine_id)
    ).encrypt(password.encode("utf-8"))
    envelope = {
        "version": _FORMAT_VERSION,
        "kdf": {
            "name": _KDF_NAME,
            "time_cost": _KDF_TIME_COST,
            "memory_cost": _KDF_MEMORY_COST,
            "parallelism": _KDF_PARALLELISM,
            "salt": base64.b64encode(salt).decode("ascii"),
        },
        "machine_id_sha256": _machine_id_digest(machine_id),
        "ciphertext": base64.b64encode(bytes(ciphertext)).decode("ascii"),
    }
    ensure_private_dir(destination.parent)
    atomic_write_text(destination, json.dumps(envelope, indent=2) + "\n")
    return destination


def seal_password_to_disk(password: str, config_dir: Path) -> Path:
    """Write the live v2 credential and finish any legacy-pair migration."""
    enc_path = seal_password_to_path(
        password, config_dir / paths.PASSWORD_ENC_NAME
    )

    # A successful v2 replace is the migration commit point. The legacy salt
    # is no longer needed, so remove it only afterwards.
    legacy_salt = config_dir / paths.PASSWORD_SALT_NAME
    try:
        legacy_salt.unlink()
    except FileNotFoundError:
        pass
    return enc_path


def _decode_v2(raw: bytes, source: Path) -> str:
    try:
        envelope = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            f"machine-id credential is malformed at {source}: invalid JSON"
        ) from exc
    if not isinstance(envelope, dict):
        raise RuntimeError(
            f"machine-id credential is malformed at {source}: expected an object"
        )
    if envelope.get("version") != _FORMAT_VERSION:
        raise RuntimeError(
            f"machine-id credential at {source} has unsupported version "
            f"{envelope.get('version')!r} (expected {_FORMAT_VERSION})"
        )
    try:
        kdf = envelope["kdf"]
        if not isinstance(kdf, dict) or kdf["name"] != _KDF_NAME:
            raise ValueError("unsupported KDF")
        time_cost = int(kdf["time_cost"])
        memory_cost = int(kdf["memory_cost"])
        parallelism = int(kdf["parallelism"])
        salt = base64.b64decode(kdf["salt"], validate=True)
        ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
        recorded_digest = envelope["machine_id_sha256"]
        if (
            time_cost <= 0
            or time_cost > 32
            or memory_cost < 8
            or memory_cost > 1024 * 1024
            or parallelism <= 0
            or parallelism > 64
            or len(salt) != _SALT_LEN
            or len(ciphertext) <= nacl.secret.SecretBox.NONCE_SIZE
            or not isinstance(recorded_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", recorded_digest)
        ):
            raise ValueError("invalid field value")
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise RuntimeError(
            f"machine-id credential is malformed at {source}: invalid or "
            "missing KDF/ciphertext metadata"
        ) from exc

    machine_id = _machine_id()
    if not hmac.compare_digest(recorded_digest, _machine_id_digest(machine_id)):
        raise RuntimeError(
            "machine-id has changed since this password was sealed; restore the "
            "original machine ID or rotate the service credential with the "
            "identity password"
        )
    key = _derive_key(
        salt,
        machine_id=machine_id,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    try:
        plaintext = nacl.secret.SecretBox(key).decrypt(ciphertext)
        return plaintext.decode("utf-8")
    except (nacl.exceptions.CryptoError, UnicodeDecodeError) as exc:
        raise RuntimeError(
            "machine-id credential decryption failed: password.enc is corrupted "
            "or was sealed for different host material"
        ) from exc


def _decode_legacy(raw: bytes, salt_path: Path, source: Path) -> str:
    if not salt_path.exists():
        raise RuntimeError(
            f"legacy machine-id credential is incomplete: {salt_path} is missing"
        )
    try:
        salt = salt_path.read_bytes()
    except OSError as exc:
        raise RuntimeError(
            f"cannot read legacy machine-id salt at {salt_path}: {exc}"
        ) from exc
    if len(salt) != _SALT_LEN:
        raise RuntimeError(
            f"legacy machine-id credential is malformed: {salt_path} must be "
            f"{_SALT_LEN} bytes (found {len(salt)})"
        )
    try:
        return nacl.secret.SecretBox(_derive_key(salt)).decrypt(raw).decode("utf-8")
    except (nacl.exceptions.CryptoError, UnicodeDecodeError) as exc:
        raise RuntimeError(
            f"legacy machine-id credential decryption failed at {source}: the "
            "machine ID may have changed or the credential is corrupted"
        ) from exc


class PasswordProvider(Protocol):
    def get(self) -> str: ...


class StdinProvider:
    def get(self) -> str:
        data = sys.stdin.readline()
        if not data:
            raise RuntimeError("no password on stdin")
        return data.rstrip("\n")


class EnvVarProvider:
    def get(self) -> str:
        val = os.environ.get(PASSWORD_ENV)
        if not val:
            raise RuntimeError(f"{PASSWORD_ENV} is not set")
        logger.warning(
            "Using a plaintext environment password; prefer a service credential "
            "for unattended installations."
        )
        return val


class SystemdCredsProvider:
    def get(self) -> str:
        cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
        if not cred_dir:
            raise RuntimeError(
                "$CREDENTIALS_DIRECTORY is not set; the unit needs "
                "LoadCredentialEncrypted=panic-monitor-password:..."
            )
        path = Path(cred_dir) / CRED_NAME
        if not path.is_file():
            raise RuntimeError(f"credential file is missing at {path}")
        return path.read_text(encoding="utf-8").rstrip("\n")


class MachineIdProvider:
    def get(self) -> str:
        config_dir = paths.config_dir()
        enc_path = config_dir / paths.PASSWORD_ENC_NAME
        if not enc_path.exists():
            raise RuntimeError(
                f"machine-id credential is missing at {enc_path}; run "
                "'panic-monitor --install-service --password-from machine-id'"
            )
        try:
            raw = enc_path.read_bytes()
        except OSError as exc:
            raise RuntimeError(
                f"cannot read machine-id credential at {enc_path}: {exc}"
            ) from exc
        # Version 2 is JSON. Legacy SecretBox ciphertext is binary and is read
        # with the adjacent password.salt until the next successful rotation.
        if raw.lstrip().startswith((b"{", b"[")):
            return _decode_v2(raw, enc_path)
        return _decode_legacy(raw, config_dir / paths.PASSWORD_SALT_NAME, enc_path)


class PinentryProvider:
    def get(self) -> str:
        try:
            return getpass.getpass("Password: ")
        except (EOFError, KeyboardInterrupt) as exc:
            raise RuntimeError("password prompt aborted") from exc


_BACKENDS = {
    "systemd-creds": SystemdCredsProvider,
    "machine-id": MachineIdProvider,
    "stdin": StdinProvider,
    "env": EnvVarProvider,
    "pinentry": PinentryProvider,
}


def select_backend(explicit: str | None = None) -> str:
    if explicit:
        if explicit not in _BACKENDS:
            raise ValueError(f"unknown password backend: {explicit}")
        return explicit
    env = os.environ.get(PASSWORD_FROM_ENV)
    if env:
        if env not in _BACKENDS:
            raise ValueError(f"unknown password backend in {PASSWORD_FROM_ENV}: {env}")
        return env
    if os.environ.get("CREDENTIALS_DIRECTORY"):
        credential = Path(os.environ["CREDENTIALS_DIRECTORY"]) / CRED_NAME
        if credential.is_file():
            return "systemd-creds"
    if (paths.config_dir() / paths.PASSWORD_ENC_NAME).is_file():
        return "machine-id"
    if os.environ.get(PASSWORD_ENV):
        return "env"
    if sys.stdin.isatty():
        return "pinentry"
    return "stdin"


def get_password(explicit_backend: str | None = None) -> str:
    name = select_backend(explicit_backend)
    logger.debug("[password] backend={}", name)
    return _BACKENDS[name]().get()
