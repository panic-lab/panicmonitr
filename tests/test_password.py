from __future__ import annotations

import json
import os
from pathlib import Path

import nacl.secret
import nacl.utils
import pytest

from src import password, paths


MACHINE_ID = b"0123456789abcdef0123456789abcdef"
OTHER_MACHINE_ID = b"fedcba9876543210fedcba9876543210"


@pytest.fixture
def credential_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "config"
    monkeypatch.setattr(password, "_machine_id", lambda: MACHINE_ID)
    monkeypatch.setattr(paths, "config_dir", lambda: directory)
    return directory


def test_v2_round_trip_is_one_atomic_private_file(credential_dir: Path) -> None:
    destination = password.seal_password_to_disk("correct horse", credential_dir)

    envelope = json.loads(destination.read_text())
    assert envelope["version"] == 2
    assert envelope["kdf"]["name"] == "argon2id"
    assert password.MachineIdProvider().get() == "correct horse"
    assert not (credential_dir / paths.PASSWORD_SALT_NAME).exists()
    assert destination.stat().st_mode & 0o777 == 0o600
    assert credential_dir.stat().st_mode & 0o777 == 0o700
    assert not list(credential_dir.glob(f".{destination.name}.*"))


def test_seal_migrates_legacy_pair_after_success(credential_dir: Path) -> None:
    salt = nacl.utils.random(password._SALT_LEN)
    ciphertext = nacl.secret.SecretBox(password._derive_key(salt)).encrypt(b"old")
    credential_dir.mkdir()
    enc_path = credential_dir / paths.PASSWORD_ENC_NAME
    salt_path = credential_dir / paths.PASSWORD_SALT_NAME
    enc_path.write_bytes(ciphertext)
    salt_path.write_bytes(salt)

    assert password.MachineIdProvider().get() == "old"
    password.seal_password_to_disk("new", credential_dir)

    assert password.MachineIdProvider().get() == "new"
    assert json.loads(enc_path.read_text())["version"] == 2
    assert not salt_path.exists()


def test_incomplete_legacy_pair_has_distinct_error(credential_dir: Path) -> None:
    credential_dir.mkdir()
    (credential_dir / paths.PASSWORD_ENC_NAME).write_bytes(b"legacy ciphertext")

    with pytest.raises(RuntimeError, match="legacy machine-id credential is incomplete"):
        password.MachineIdProvider().get()


@pytest.mark.parametrize(
    ("contents", "message"),
    [
        (b"{not json", "invalid JSON"),
        (b'{"version": 99}', "unsupported version 99"),
        (b'{"version": 2}', "invalid or missing KDF/ciphertext metadata"),
    ],
)
def test_malformed_v2_has_actionable_error(
    credential_dir: Path, contents: bytes, message: str
) -> None:
    credential_dir.mkdir()
    (credential_dir / paths.PASSWORD_ENC_NAME).write_bytes(contents)

    with pytest.raises(RuntimeError, match=message):
        password.MachineIdProvider().get()


def test_machine_id_change_is_reported_before_decryption(
    credential_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    password.seal_password_to_disk("correct horse", credential_dir)
    monkeypatch.setattr(password, "_machine_id", lambda: OTHER_MACHINE_ID)

    with pytest.raises(RuntimeError, match="machine-id has changed"):
        password.MachineIdProvider().get()


def test_corrupt_ciphertext_has_distinct_decryption_error(credential_dir: Path) -> None:
    destination = password.seal_password_to_disk("correct horse", credential_dir)
    envelope = json.loads(destination.read_text())
    envelope["ciphertext"] = "A" * len(envelope["ciphertext"])
    destination.write_text(json.dumps(envelope))

    with pytest.raises(RuntimeError, match="credential decryption failed"):
        password.MachineIdProvider().get()


def test_missing_machine_id_has_distinct_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def missing(_path: Path, *args: object, **kwargs: object) -> str:
        raise FileNotFoundError

    monkeypatch.setattr(Path, "read_text", missing)
    with pytest.raises(RuntimeError, match="machine-id is missing"):
        password._machine_id()


def test_malformed_machine_id_has_distinct_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "read_text", lambda *_args, **_kwargs: "not-an-id")
    with pytest.raises(RuntimeError, match="machine-id is malformed"):
        password._machine_id()


def test_atomic_replace_does_not_truncate_live_credential_on_failure(
    credential_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = password.seal_password_to_disk("original", credential_dir)
    original = destination.read_bytes()

    def fail_replace(_source: os.PathLike[str], _destination: os.PathLike[str]) -> None:
        raise OSError("injected replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="injected"):
        password.seal_password_to_disk("replacement", credential_dir)
    assert destination.read_bytes() == original
