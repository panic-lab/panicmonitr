"""Scoped deployment state and systemd credential capability probing."""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from src import paths
from src.fileutil import atomic_write_text
from src.sysenv import system_env

SERVICE_NAME = "panic-monitor.service"
MANIFEST_NAME = "deployment.json"
MANIFEST_VERSION = 1
SERVICE_BACKENDS = frozenset({"systemd-creds", "machine-id"})
DIRECT_BACKENDS = frozenset({"env", "stdin", "pinentry"})


class DeploymentError(RuntimeError):
    """A deployment request is invalid or its saved state cannot be trusted."""


@dataclass(frozen=True)
class DeploymentManifest:
    schema_version: int
    service_mode: str
    credential_backend: str

    @classmethod
    def create(cls, *, system: bool, backend: str) -> "DeploymentManifest":
        if backend not in SERVICE_BACKENDS:
            raise DeploymentError(f"unsupported service credential backend: {backend}")
        return cls(
            schema_version=MANIFEST_VERSION,
            service_mode="system" if system else "user",
            credential_backend=backend,
        )

    @classmethod
    def from_json(cls, value: str, *, source: Path) -> "DeploymentManifest":
        try:
            raw = json.loads(value)
            manifest = cls(
                schema_version=raw["schema_version"],
                service_mode=raw["service_mode"],
                credential_backend=raw["credential_backend"],
            )
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise DeploymentError(f"deployment manifest is malformed at {source}") from exc
        if manifest.schema_version != MANIFEST_VERSION:
            raise DeploymentError(
                f"deployment manifest at {source} uses unsupported schema "
                f"{manifest.schema_version!r} (expected {MANIFEST_VERSION})"
            )
        if not isinstance(manifest.service_mode, str) or manifest.service_mode not in {
            "user",
            "system",
        }:
            raise DeploymentError(
                f"deployment manifest at {source} has invalid service mode "
                f"{manifest.service_mode!r}"
            )
        if (
            not isinstance(manifest.credential_backend, str)
            or manifest.credential_backend not in SERVICE_BACKENDS
        ):
            raise DeploymentError(
                f"deployment manifest at {source} has invalid credential backend "
                f"{manifest.credential_backend!r}"
            )
        return manifest

    def to_json(self) -> str:
        return json.dumps(
            {
                "schema_version": self.schema_version,
                "service_mode": self.service_mode,
                "credential_backend": self.credential_backend,
            },
            indent=2,
        ) + "\n"


def _user_config_root() -> Path:
    value = os.environ.get("XDG_CONFIG_HOME")
    return Path(value) if value else Path.home() / ".config"


def _user_data_root() -> Path:
    value = os.environ.get("XDG_DATA_HOME")
    return Path(value) if value else Path.home() / ".local" / "share"


@dataclass(frozen=True)
class DeploymentContext:
    """All mode-sensitive paths and commands for one service deployment."""

    system: bool
    config_dir: Path
    data_dir: Path
    runtime_dir: Path
    unit_path: Path
    executable_argv: tuple[str, ...]

    @classmethod
    def create(
        cls,
        *,
        system: bool | None,
        euid: int | None = None,
        executable_argv: tuple[str, ...] | None = None,
    ) -> "DeploymentContext":
        effective_uid = os.geteuid() if euid is None else euid
        selected_system = effective_uid == 0 if system is None else system
        if effective_uid == 0 and not selected_system:
            raise DeploymentError(
                "root cannot install a --user service: run the command as the "
                "target login user so its manager and state have the same owner"
            )
        if effective_uid != 0 and selected_system:
            raise DeploymentError(
                "a --system service must be installed as root; re-run with sudo "
                "or omit --system for a user service"
            )

        config_override = os.environ.get(paths.ENV_CONFIG_DIR)
        data_override = os.environ.get(paths.ENV_DATA_DIR)
        if selected_system:
            config_dir = Path(config_override) if config_override else Path("/etc") / paths.APP_NAME
            data_dir = Path(data_override) if data_override else Path("/var/lib") / paths.APP_NAME
            runtime_dir = Path("/run") / paths.APP_NAME
            unit_path = Path("/etc/systemd/system") / SERVICE_NAME
        else:
            config_dir = Path(config_override) if config_override else _user_config_root() / paths.APP_NAME
            data_dir = Path(data_override) if data_override else _user_data_root() / paths.APP_NAME
            runtime_root = os.environ.get("XDG_RUNTIME_DIR")
            runtime_dir = (
                Path(runtime_root) / paths.APP_NAME
                if runtime_root
                else Path("/tmp") / f"{paths.APP_NAME}-{effective_uid}"
            )
            unit_path = _user_config_root() / "systemd" / "user" / SERVICE_NAME

        if executable_argv is None:
            executable_argv = resolve_executable_argv()
        return cls(
            system=selected_system,
            config_dir=config_dir,
            data_dir=data_dir,
            runtime_dir=runtime_dir,
            unit_path=unit_path,
            executable_argv=executable_argv,
        )

    @property
    def mode(self) -> str:
        return "system" if self.system else "user"

    @property
    def manifest_path(self) -> Path:
        return self.config_dir / MANIFEST_NAME

    @property
    def identity_path(self) -> Path:
        return self.config_dir / paths.SECRET_KEY_NAME

    @property
    def identity_meta_path(self) -> Path:
        return self.config_dir / paths.SECRET_META_NAME

    @property
    def systemctl_prefix(self) -> tuple[str, ...]:
        return ("systemctl",) if self.system else ("systemctl", "--user")

    def load_manifest(self, *, bootstrap_unit: bool = True) -> DeploymentManifest | None:
        if self.manifest_path.exists():
            manifest = DeploymentManifest.from_json(
                self.manifest_path.read_text(encoding="utf-8"),
                source=self.manifest_path,
            )
            if manifest.service_mode != self.mode:
                raise DeploymentError(
                    f"deployment manifest is for {manifest.service_mode} mode, "
                    f"but this request targets {self.mode} mode"
                )
            return manifest
        if bootstrap_unit and self.unit_path.exists():
            return self._manifest_from_existing_unit()
        return None

    def _manifest_from_existing_unit(self) -> DeploymentManifest:
        try:
            unit = self.unit_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise DeploymentError(f"cannot read existing unit at {self.unit_path}: {exc}") from exc
        match = re.search(
            r"--password-from(?:\s+|=)(?:\"|')?(systemd-creds|machine-id)(?:\"|')?",
            unit,
        )
        if match is None:
            raise DeploymentError(
                f"cannot determine the credential backend from existing unit "
                f"{self.unit_path}; pass --password-from explicitly"
            )
        return DeploymentManifest.create(system=self.system, backend=match.group(1))

    def save_manifest(self, backend: str) -> DeploymentManifest:
        manifest = DeploymentManifest.create(system=self.system, backend=backend)
        atomic_write_text(self.manifest_path, manifest.to_json())
        return manifest


def resolve_executable_argv() -> tuple[str, ...]:
    if getattr(sys, "frozen", False):
        return (os.path.realpath(sys.executable),)
    installed = shutil.which("panic-monitor")
    if installed:
        return (installed,)
    return (
        sys.executable,
        str(Path(__file__).resolve().parent.parent / "main.py"),
    )


@dataclass(frozen=True)
class CredentialProbeResult:
    viable: bool
    reason: str


def _failure_detail(proc: subprocess.CompletedProcess[bytes]) -> str:
    stderr = (proc.stderr or b"").decode(errors="replace").strip()
    stdout = (proc.stdout or b"").decode(errors="replace").strip()
    detail = stderr or stdout or "no diagnostic output"
    return " ".join(detail.split())


def probe_systemd_credentials(context: DeploymentContext) -> CredentialProbeResult:
    """Encrypt and consume a throwaway credential in the requested scope."""
    if shutil.which("systemd-creds") is None:
        return CredentialProbeResult(False, "systemd-creds is not installed")
    if shutil.which("systemd-run") is None:
        return CredentialProbeResult(False, "systemd-run is not installed")

    unit_name = f"panic-monitor-credential-probe-{os.getpid()}-{secrets.token_hex(4)}.service"
    systemctl = list(context.systemctl_prefix)
    try:
        with tempfile.TemporaryDirectory(prefix="panic-monitor-credential-probe-") as raw_dir:
            # systemd 255 requires the encrypted credential's embedded name
            # to match its source filename before it will materialize it.
            credential_path = Path(raw_dir) / "panic-monitor-probe"
            encrypt = [
                "systemd-creds",
                "encrypt",
                "--name=panic-monitor-probe",
                "--no-ask-password",
            ]
            if not context.system:
                encrypt.append("--user")
            encrypt += ["-", str(credential_path)]
            encrypt_env = system_env()
            # Older systemd-creds releases predate --no-ask-password. Keep
            # their compatible system-host-key path non-interactive too.
            encrypt_env["SYSTEMD_ASK_PASSWORD_AGENT"] = "0"
            encrypt_env["SYSTEMD_ASK_PASSWORD_WALL"] = "0"
            try:
                encrypted = subprocess.run(
                    encrypt,
                    input=secrets.token_bytes(32),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                    env=encrypt_env,
                )
            except OSError as exc:
                return CredentialProbeResult(False, f"credential encryption could not run: {exc}")
            detail = _failure_detail(encrypted)
            if (
                context.system
                and encrypted.returncode != 0
                and "--no-ask-password" in detail
            ):
                # systemd 255 can encrypt host-key credentials but does not
                # yet expose --no-ask-password. User scope intentionally does
                # not use this fallback because that release also lacks the
                # matching --user encryption semantics.
                compatible_encrypt = [
                    item for item in encrypt if item != "--no-ask-password"
                ]
                encrypted = subprocess.run(
                    compatible_encrypt,
                    input=secrets.token_bytes(32),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                    env=encrypt_env,
                )
            if encrypted.returncode != 0:
                return CredentialProbeResult(
                    False,
                    f"credential encryption failed (exit {encrypted.returncode}): "
                    f"{_failure_detail(encrypted)}",
                )

            run = ["systemd-run"]
            if not context.system:
                run.append("--user")
            run += [
                f"--unit={unit_name}",
                "--wait",
                "--collect",
                "--quiet",
                f"--property=LoadCredentialEncrypted=panic-monitor-probe:{credential_path}",
                "--property=ExecStartPre=/usr/bin/test -s "
                "${CREDENTIALS_DIRECTORY}/panic-monitor-probe",
                "/bin/true",
            ]
            try:
                consumed = subprocess.run(
                    run,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                    env=system_env(),
                )
            except OSError as exc:
                return CredentialProbeResult(False, f"transient consumer could not run: {exc}")
            if consumed.returncode != 0:
                detail = _failure_detail(consumed)
                if consumed.returncode == 243 or "CREDENTIALS" in detail.upper():
                    detail = f"243/CREDENTIALS: {detail}"
                return CredentialProbeResult(
                    False,
                    f"transient service-manager consumer failed (exit "
                    f"{consumed.returncode}): {detail}",
                )
            return CredentialProbeResult(
                True,
                f"throwaway credential was encrypted and consumed in {context.mode} scope",
            )
    finally:
        # --collect normally removes the unit. These calls also clean up a
        # failed transient activation, and are deliberately best-effort.
        for action in (("stop", unit_name), ("reset-failed", unit_name)):
            try:
                subprocess.run(
                    systemctl + list(action),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    check=False,
                    env=system_env(),
                )
            except OSError:
                pass
