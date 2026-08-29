"""`panic-monitor install-service` and `migrate` implementations.

User mode (default) writes ``~/.config/systemd/user/panic-monitor.service``
and uses ``systemctl --user``. System mode (when running as root) writes
``/etc/systemd/system/panic-monitor.service`` and uses ``systemctl``.

The unit template is rendered with the install-time values for executable
path, state directories, and credential backend so the generated unit is
self-contained — no path-mismatch between what's installed and what the
daemon actually reads.
"""
from __future__ import annotations

import getpass
import os
import shlex
import shutil
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from loguru import logger

from src import paths
from src.deployment import (
    DIRECT_BACKENDS,
    SERVICE_BACKENDS,
    SERVICE_NAME,
    DeploymentContext,
    DeploymentError,
    DeploymentManifest,
    probe_systemd_credentials,
)
from src.fileutil import atomic_write_bytes, atomic_write_text, ensure_private_dir
from src.identity import seal_identity_seed, unlock_identity
from src.password import CRED_NAME
from src.sysenv import system_env


def _resource_base() -> Path:
    """Base directory for bundled package resources.

    Under a frozen PyInstaller build, data files are unpacked beneath
    ``sys._MEIPASS`` (the definitive bundle marker); in a normal install they
    sit next to this module.
    """
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass is not None:
        return Path(meipass) / "src"
    return Path(__file__).resolve().parent


TEMPLATE_PATH = _resource_base() / "templates" / "panic-monitor.service.tmpl"

LEGACY_PATHS = [
    Path.cwd() / "secret.key",
    Path.cwd() / "secret.meta",
    Path.cwd() / "peers.json",
    Path.cwd() / "log.jsonl",
    Path.cwd() / "history.db",
    Path.cwd() / "logstore.db",
    Path("/etc/panic-monitor/secret.key"),
    Path("/etc/panic-monitor/secret.meta"),
    Path("/etc/panic-monitor/peers.json"),
    Path("/etc/panic-monitor/log.jsonl"),
    Path("/var/lib/panic-monitor/history.db"),
    Path("/var/lib/panic-monitor/logstore.db"),
]


def _systemctl(*args: str, system: bool) -> subprocess.CompletedProcess:
    cmd = ["systemctl"] + ([] if system else ["--user"]) + list(args)
    logger.debug("[install-service] $ {}", " ".join(cmd))
    try:
        return subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            env=system_env(),
        )
    except OSError as exc:
        return subprocess.CompletedProcess(
            cmd,
            127,
            stdout="",
            stderr=f"could not execute systemctl: {exc}",
        )


@dataclass(frozen=True)
class _FileSnapshot:
    existed: bool
    data: bytes
    mode: int


@dataclass
class _StagedFile:
    target: Path
    candidate: Path
    snapshot: _FileSnapshot
    mode: int
    private_parent: bool
    activated: bool = False


class _FileTransaction:
    """Stage same-filesystem replacements and restore exact prior contents."""

    def __init__(self) -> None:
        self.files: list[_StagedFile] = []
        self._token = uuid.uuid4().hex

    def stage_path(
        self,
        target: Path,
        *,
        mode: int,
        private_parent: bool = True,
    ) -> Path:
        if any(item.target == target for item in self.files):
            raise RuntimeError(f"transaction target staged twice: {target}")
        if target.exists():
            snapshot = _FileSnapshot(
                True,
                target.read_bytes(),
                stat.S_IMODE(target.stat().st_mode),
            )
        else:
            snapshot = _FileSnapshot(False, b"", mode)
        if private_parent:
            ensure_private_dir(target.parent)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
        candidate = target.parent / (
            f"{target.stem}-transaction-{self._token}{target.suffix}"
        )
        try:
            candidate.unlink()
        except FileNotFoundError:
            pass
        self.files.append(
            _StagedFile(target, candidate, snapshot, mode, private_parent)
        )
        return candidate

    def stage_bytes(
        self,
        target: Path,
        data: bytes,
        *,
        mode: int,
        private_parent: bool = True,
    ) -> Path:
        candidate = self.stage_path(
            target, mode=mode, private_parent=private_parent
        )
        atomic_write_bytes(
            candidate,
            data,
            mode=mode,
            private_parent=private_parent,
        )
        return candidate

    def stage_text(
        self,
        target: Path,
        data: str,
        *,
        mode: int,
        private_parent: bool = True,
    ) -> Path:
        return self.stage_bytes(
            target,
            data.encode("utf-8"),
            mode=mode,
            private_parent=private_parent,
        )

    def activate(self) -> None:
        for item in self.files:
            if not item.candidate.is_file():
                raise RuntimeError(
                    f"transaction candidate was not created: {item.candidate}"
                )
            os.replace(item.candidate, item.target)
            item.activated = True
            os.chmod(item.target, item.mode)

    def rollback(self) -> None:
        errors: list[str] = []
        for item in reversed(self.files):
            try:
                if item.activated:
                    if item.snapshot.existed:
                        atomic_write_bytes(
                            item.target,
                            item.snapshot.data,
                            mode=item.snapshot.mode,
                            private_parent=item.private_parent,
                        )
                    else:
                        item.target.unlink(missing_ok=True)
                item.candidate.unlink(missing_ok=True)
            except Exception as exc:
                errors.append(f"{item.target}: {exc}")
        if errors:
            raise RuntimeError("file rollback failed: " + "; ".join(errors))

    def commit(self) -> None:
        for item in self.files:
            item.candidate.unlink(missing_ok=True)


def _validate_unit(candidate: Path, *, system: bool) -> None:
    binary = shutil.which("systemd-analyze")
    if binary is None:
        raise RuntimeError(
            "systemd-analyze is required to validate the staged service unit"
        )
    command = [binary]
    if not system:
        command.append("--user")
    command += ["verify", str(candidate)]
    proc = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        env=system_env(),
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "no diagnostics").strip()
        raise RuntimeError(
            f"staged unit validation failed (exit {proc.returncode}): {detail}"
        )


def _healthcheck_env(context: DeploymentContext) -> dict[str, str]:
    environment = system_env()
    environment[paths.ENV_CONFIG_DIR] = str(context.config_dir)
    environment[paths.ENV_DATA_DIR] = str(context.data_dir)
    return environment


def _wait_for_health(
    context: DeploymentContext, *, timeout: float = 30.0
) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout
    last_detail = "healthcheck did not run"
    while True:
        try:
            proc = subprocess.run(
                [*context.executable_argv, "--healthcheck"],
                check=False,
                capture_output=True,
                text=True,
                timeout=min(5.0, max(0.1, timeout)),
                env=_healthcheck_env(context),
            )
            if proc.returncode == 0:
                return True, (proc.stdout or "healthy").strip()
            last_detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        except (OSError, subprocess.TimeoutExpired) as exc:
            last_detail = str(exc)
        if time.monotonic() >= deadline:
            return False, last_detail
        time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))


def _diagnostic_hint(text: str) -> str | None:
    upper = text.upper()
    if "243/CREDENTIALS" in upper or "STATUS=243" in upper:
        return (
            "credential setup failed (243/CREDENTIALS); the encrypted credential "
            "does not match this manager scope. Re-run an explicit credential "
            "rotation after checking the systemd-creds probe."
        )
    if "218/CAPABILITIES" in upper or "STATUS=218" in upper:
        return (
            "service capability setup failed (218/CAPABILITIES); this manager "
            "cannot apply one of the system-only hardening directives."
        )
    if "226/NAMESPACE" in upper or "STATUS=226" in upper:
        return (
            "service namespace setup failed (226/NAMESPACE); verify that the "
            "configured state paths exist and are accessible in this scope."
        )
    return None


def _service_diagnostics(context: DeploymentContext) -> str:
    show = _systemctl(
        "show",
        SERVICE_NAME,
        "--property=ActiveState,SubState,Result,ExecMainCode,ExecMainStatus",
        system=context.system,
    )
    journal_command = ["journalctl"]
    if not context.system:
        journal_command.append("--user")
    journal_command += [
        "-u",
        SERVICE_NAME,
        "-n",
        "40",
        "--no-pager",
        "--output=short-monotonic",
    ]
    try:
        journal = subprocess.run(
            journal_command,
            check=False,
            capture_output=True,
            text=True,
            env=system_env(),
        )
        journal_text = journal.stdout or journal.stderr or "journal unavailable"
    except OSError as exc:
        journal_text = f"journal unavailable: {exc}"
    show_text = show.stdout or show.stderr or "systemctl show unavailable"
    combined = f"systemctl show:\n{show_text.strip()}\nrecent journal:\n{journal_text.strip()}"
    hint = _diagnostic_hint(combined)
    if hint:
        combined += f"\naction: {hint}"
    return combined


def _rollback_service(
    context: DeploymentContext,
    transaction: _FileTransaction,
    *,
    fresh: bool,
) -> bool:
    """Restore files and either remove a fresh unit or recover the old one."""
    ok = True
    stopped = _systemctl("stop", SERVICE_NAME, system=context.system)
    if stopped.returncode != 0:
        print("Warning: failed to stop rejected service during rollback.", file=sys.stderr)
        ok = False
    if fresh:
        disabled = _systemctl("disable", SERVICE_NAME, system=context.system)
        if disabled.returncode != 0:
            print("Warning: failed to disable rejected fresh service.", file=sys.stderr)
            ok = False
    try:
        transaction.rollback()
    except RuntimeError as exc:
        print(f"Rollback file restoration failed: {exc}", file=sys.stderr)
        ok = False
    reload_result = _systemctl("daemon-reload", system=context.system)
    if reload_result.returncode != 0:
        print("Rollback daemon-reload failed.", file=sys.stderr)
        ok = False
    if not fresh:
        _systemctl("reset-failed", SERVICE_NAME, system=context.system)
        restarted = _systemctl("restart", SERVICE_NAME, system=context.system)
        if restarted.returncode != 0:
            print("Rollback could not restart the previous service.", file=sys.stderr)
            return False
        healthy, reason = _wait_for_health(context)
        if not healthy:
            print(
                f"Rollback restored files but the previous service is unhealthy: {reason}",
                file=sys.stderr,
            )
            return False
        print("Rollback restored and verified the previous service.", file=sys.stderr)
    return ok


def _remove_stale_credentials(
    context: DeploymentContext,
    *,
    old_backend: str | None,
    new_backend: str,
    machine_credential_replaced: bool,
) -> None:
    stale: list[Path] = []
    if old_backend is not None and old_backend != new_backend:
        if old_backend == "systemd-creds":
            stale.extend(
                (
                    context.config_dir / CRED_NAME,
                    context.config_dir / "password.cred",
                )
            )
        elif old_backend == "machine-id":
            stale.extend(
                (
                    context.config_dir / paths.PASSWORD_ENC_NAME,
                    context.config_dir / paths.PASSWORD_SALT_NAME,
                )
            )
    elif new_backend == "machine-id" and machine_credential_replaced:
        # Finishes a successful legacy two-file migration.
        stale.append(context.config_dir / paths.PASSWORD_SALT_NAME)
    elif new_backend == "systemd-creds":
        # v0.1.4 aligns the source filename with the embedded credential name
        # for systemd 255. Remove the old filename only after health succeeds.
        stale.append(context.config_dir / "password.cred")
    for path in stale:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            print(f"Warning: could not remove stale credential {path}: {exc}", file=sys.stderr)


def _systemd_quote(value: str | Path, *, exec_argument: bool = False) -> str:
    """Quote a literal for a unit file and suppress systemd expansions."""
    escaped = str(value).replace("%", "%%")
    escaped = escaped.replace("\\", "\\\\").replace('"', '\\"')
    if exec_argument:
        escaped = escaped.replace("$", "$$")
    escaped = escaped.replace("\n", "\\n").replace("\r", "\\r")
    return f'"{escaped}"'


def _systemd_path(value: str | Path) -> str:
    """Escape a path for directives that do not accept shell-style quotes."""
    escaped = str(value).replace("%", "%%")
    escaped = escaped.replace("\\", "\\x5c").replace('"', "\\x22")
    escaped = escaped.replace(" ", "\\x20").replace("\t", "\\x09")
    escaped = escaped.replace("\n", "\\x0a").replace("\r", "\\x0d")
    return escaped


def _render_unit(
    *,
    exec_start: str | Sequence[str],
    config_dir: Path,
    data_dir: Path,
    runtime_dir: Path,
    password_backend: str,
    credential_file: Path | None,
    system: bool,
) -> str:
    template = TEMPLATE_PATH.read_text()

    if password_backend == "systemd-creds" and credential_file is not None:
        credential_directive = (
            "LoadCredentialEncrypted=panic-monitor-password:"
            + _systemd_path(credential_file)
            + "\n"
        )
        password_env_directive = ""
    elif password_backend == "env":
        credential_directive = ""
        # Existing deployments may still set this externally; we don't bake a
        # plaintext value into the unit. See README for the migration path.
        password_env_directive = ""
    else:
        credential_directive = ""
        password_env_directive = ""

    # Hardening that touches the capability bounding set (Restrict*, Protect*
    # kernel surfaces) only works when the launching systemd instance holds
    # CAP_SETPCAP. The per-user instance doesn't, so we keep the privileged
    # block for system mode and omit it for user mode — without this the unit
    # fails at the CAPABILITIES step with "Operation not permitted".
    #
    # ProtectHome= is also system-only here: in user mode the daemon needs to
    # read its own ~/.config/panic-monitor, but ProtectHome=tmpfs masks the
    # entire home tree before the ReadWritePaths bind-mount can resolve. The
    # user-mode service runs *as* the user anyway, so hiding /home from itself
    # buys no security.
    if system:
        extra_hardening = (
            "ProtectHome=yes\n"
            "ProtectKernelTunables=yes\n"
            "ProtectKernelModules=yes\n"
            "ProtectControlGroups=yes\n"
            "RestrictSUIDSGID=yes\n"
            # Iroh enumerates local interfaces through a netlink socket before
            # binding its IPv4/IPv6 endpoints.
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK\n"
            "SystemCallFilter=@system-service\n"
            "SystemCallArchitectures=native\n"
        )
    else:
        extra_hardening = ""

    executable = shlex.split(exec_start) if isinstance(exec_start, str) else list(exec_start)
    return template.format(
        exec_start=" ".join(
            _systemd_quote(part, exec_argument=True) for part in executable
        ),
        identity_path=_systemd_quote(
            config_dir / paths.SECRET_KEY_NAME, exec_argument=True
        ),
        identity_meta_path=_systemd_quote(
            config_dir / paths.SECRET_META_NAME, exec_argument=True
        ),
        peers_path=_systemd_quote(
            config_dir / paths.PEERS_CACHE_NAME, exec_argument=True
        ),
        log_path=_systemd_quote(
            config_dir / paths.TRUST_LOG_NAME, exec_argument=True
        ),
        history_db=_systemd_quote(
            data_dir / paths.HISTORY_DB_NAME, exec_argument=True
        ),
        logstore_db=_systemd_quote(
            data_dir / paths.LOGSTORE_DB_NAME, exec_argument=True
        ),
        password_backend=_systemd_quote(password_backend, exec_argument=True),
        config_environment=_systemd_quote(f"PANIC_MONITOR_CONFIG_DIR={config_dir}"),
        data_environment=_systemd_quote(f"PANIC_MONITOR_DATA_DIR={data_dir}"),
        working_dir=_systemd_path(config_dir),
        runtime_directory_name=_systemd_path(runtime_dir.name),
        credential_directive=credential_directive,
        password_env_directive=password_env_directive,
        read_write_paths=" ".join(
            (
                _systemd_path(config_dir),
                _systemd_path(data_dir),
                _systemd_path(runtime_dir),
            )
        ),
        wanted_by="multi-user.target" if system else "default.target",
        extra_hardening=extra_hardening,
    )


def _encrypt_credential(password: str, dest: Path, *, system: bool) -> None:
    """Encrypt ``password`` with systemd-creds and write to ``dest``.

    User-mode installs pass ``--user`` so the resulting credential is decryptable
    by the per-user systemd instance. Without it, encryption defaults to the
    host key at ``/var/lib/systemd/credential.secret`` (root-only), and user
    services fail at the ``CREDENTIALS`` step with "Wrong medium type".
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["systemd-creds", "encrypt", "--name=panic-monitor-password"]
    if not system:
        cmd.append("--user")
    cmd += ["-", str(dest)]
    proc = subprocess.run(
        cmd,
        input=password.encode(),
        check=False,
        capture_output=True,
        env=system_env(),
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"systemd-creds encrypt failed (exit {proc.returncode}): "
            f"{proc.stderr.decode(errors='replace').strip()}"
        )
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass


def _prompt_password(label: str = "identity password: ") -> str:
    try:
        return getpass.getpass(label)
    except (EOFError, KeyboardInterrupt):
        print("\nAborted.", file=sys.stderr)
        sys.exit(1)


def install_service(
    *,
    system: bool | None = None,
    force: bool = False,
    password_backend: str | None = None,
    rotate_password: bool = False,
    rotation_only: bool = False,
) -> int:
    """Transactionally install, re-render, rotate, or switch a service."""
    try:
        context = DeploymentContext.create(system=system)
    except DeploymentError as exc:
        print(f"Invalid service scope: {exc}", file=sys.stderr)
        return 1

    if password_backend in DIRECT_BACKENDS:
        print(
            f"--password-from {password_backend} is only for direct daemon/container "
            "execution; service installs require systemd-creds or machine-id",
            file=sys.stderr,
        )
        return 1
    if password_backend is not None and password_backend not in SERVICE_BACKENDS:
        print(
            f"unsupported service credential backend: {password_backend}",
            file=sys.stderr,
        )
        return 1
    if context.unit_path.exists() and not force and not rotate_password:
        print(
            f"Refusing to overwrite existing unit at {context.unit_path}. Use --force.",
            file=sys.stderr,
        )
        return 1

    try:
        installed = context.load_manifest(bootstrap_unit=True)
    except DeploymentError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if rotation_only and installed is None:
        print(
            "No installed deployment to rotate. Run --install-service first.",
            file=sys.stderr,
        )
        return 1
    if installed is not None and not context.unit_path.exists():
        print(
            f"Deployment manifest exists at {context.manifest_path}, but the unit "
            f"is missing at {context.unit_path}; repair or remove the incomplete "
            "deployment before installing.",
            file=sys.stderr,
        )
        return 1

    explicit_backend = password_backend is not None
    if password_backend is None and installed is not None:
        password_backend = installed.credential_backend
        print(f"Preserving installed password backend: {password_backend}.")
    elif password_backend is None:
        probe = probe_systemd_credentials(context)
        if probe.viable:
            password_backend = "systemd-creds"
            print(f"Auto-selected password backend: systemd-creds ({probe.reason}).")
        else:
            password_backend = "machine-id"
            print(
                f"Warning: systemd-creds is unavailable in {context.mode} scope: "
                f"{probe.reason}. Falling back to machine-id.",
                file=sys.stderr,
            )
    elif password_backend == "systemd-creds":
        probe = probe_systemd_credentials(context)
        if not probe.viable:
            print(
                "Explicit systemd-creds request rejected before installation: "
                f"{probe.reason}",
                file=sys.stderr,
            )
            return 1

    assert password_backend is not None
    switching_backend = bool(
        installed is not None
        and explicit_backend
        and installed.credential_backend != password_backend
    )
    config_dir = context.config_dir
    data_dir = context.data_dir

    # Prompt and prove that the supplied password unlocks this identity before
    # any candidate credential or unit is provisioned.
    credential_file: Path | None = None
    password: str | None = None
    if password_backend == "systemd-creds":
        credential_file = config_dir / CRED_NAME
        legacy_credential_file = config_dir / "password.cred"
        if (
            not (credential_file.exists() or legacy_credential_file.exists())
            or rotate_password
            or switching_backend
            or installed is None
        ):
            print("Enter the identity password (will be encrypted with systemd-creds).")
            password = _prompt_password()
    elif password_backend == "machine-id":
        encrypted = config_dir / paths.PASSWORD_ENC_NAME
        if (
            not encrypted.exists()
            or rotate_password
            or switching_backend
            or installed is None
        ):
            print(
                "Enter the identity password (encrypted at rest, bound to this "
                "host's machine-id)."
            )
            password = _prompt_password()

    if password is not None:
        try:
            unlock_identity(password, context.identity_path, context.identity_meta_path)
        except (FileNotFoundError, ValueError) as exc:
            print(
                f"Identity password validation failed before provisioning: {exc}",
                file=sys.stderr,
            )
            return 1

    fresh = not context.unit_path.exists()
    ensure_private_dir(config_dir)
    ensure_private_dir(data_dir)
    context.unit_path.parent.mkdir(parents=True, exist_ok=True)
    transaction = _FileTransaction()
    machine_credential_replaced = False
    try:
        if (
            password_backend == "systemd-creds"
            and password is None
            and credential_file is not None
            and not credential_file.exists()
            and legacy_credential_file.exists()
        ):
            transaction.stage_bytes(
                credential_file,
                legacy_credential_file.read_bytes(),
                mode=0o600,
                private_parent=True,
            )
        if password is not None:
            if password_backend == "systemd-creds":
                assert credential_file is not None
                candidate = transaction.stage_path(
                    credential_file, mode=0o600, private_parent=True
                )
                _encrypt_credential(password, candidate, system=context.system)
            else:
                from src.password import seal_password_to_path

                credential_file = config_dir / paths.PASSWORD_ENC_NAME
                candidate = transaction.stage_path(
                    credential_file, mode=0o600, private_parent=True
                )
                seal_password_to_path(password, candidate)
                machine_credential_replaced = True

        content = _render_unit(
            exec_start=context.executable_argv,
            config_dir=config_dir,
            data_dir=data_dir,
            runtime_dir=context.runtime_dir,
            password_backend=password_backend,
            credential_file=(
                config_dir / CRED_NAME
                if password_backend == "systemd-creds"
                else None
            ),
            system=context.system,
        )
        unit_candidate = transaction.stage_text(
            context.unit_path,
            content,
            mode=0o644,
            private_parent=False,
        )
        manifest = DeploymentManifest.create(
            system=context.system, backend=password_backend
        )
        transaction.stage_text(
            context.manifest_path,
            manifest.to_json(),
            mode=0o600,
            private_parent=True,
        )
        _validate_unit(unit_candidate, system=context.system)
    except Exception as exc:
        try:
            transaction.rollback()
        except RuntimeError as rollback_exc:
            print(f"Candidate cleanup failed: {rollback_exc}", file=sys.stderr)
        print(f"Service candidate staging failed: {exc}", file=sys.stderr)
        return 1

    was_active = (
        _systemctl("is-active", "--quiet", SERVICE_NAME, system=context.system).returncode
        == 0
    )
    failure: str | None = None
    try:
        transaction.activate()
        reload_result = _systemctl("daemon-reload", system=context.system)
        if reload_result.returncode != 0:
            failure = "systemd daemon-reload rejected the candidate unit"
        if failure is None:
            action = "start" if fresh else "restart"
            _systemctl("reset-failed", SERVICE_NAME, system=context.system)
            activation = _systemctl(action, SERVICE_NAME, system=context.system)
            if activation.returncode != 0:
                failure = f"systemctl {action} failed"
        if failure is None:
            healthy, detail = _wait_for_health(context)
            if not healthy:
                failure = f"readiness timed out after 30 seconds: {detail}"
        if failure is None and fresh:
            enabled = _systemctl("enable", SERVICE_NAME, system=context.system)
            if enabled.returncode != 0:
                failure = "service became healthy but could not be enabled"
    except Exception as exc:
        failure = f"candidate activation failed: {exc}"

    if failure is not None:
        print(f"Service transaction failed: {failure}", file=sys.stderr)
        print(_service_diagnostics(context), file=sys.stderr)
        recovered = _rollback_service(context, transaction, fresh=fresh)
        if not recovered:
            print(
                "Automatic rollback did not recover a healthy previous service; "
                "inspect the diagnostics above.",
                file=sys.stderr,
            )
        return 1

    transaction.commit()
    _remove_stale_credentials(
        context,
        old_backend=installed.credential_backend if installed else None,
        new_backend=password_backend,
        machine_credential_replaced=machine_credential_replaced,
    )
    action = "restarted (upgrade)" if not fresh and was_active else (
        "started (previously inactive)" if not fresh else "enabled and started"
    )
    print(f"\n{SERVICE_NAME} {action} ({context.mode} mode).")
    print(f"  state config: {config_dir}")
    print(f"  state data:   {data_dir}")
    print(f"  password:     {password_backend}")
    print(
        f"\nFollow logs: journalctl "
        f"{'' if context.system else '--user '}-u {SERVICE_NAME} -f"
    )
    return 0


def reset_deployed_password(
    old_password: str,
    new_password: str,
    *,
    identity_path: Path,
    identity_meta_path: Path,
    system: bool | None = None,
) -> int | None:
    """Reset identity and unattended credential as one service transaction.

    Returns ``None`` when no service deployment exists, allowing the CLI to use
    its direct (non-service) reset path.
    """
    try:
        context = DeploymentContext.create(system=system)
        installed = context.load_manifest(bootstrap_unit=True)
    except DeploymentError as exc:
        print(f"Cannot reset deployed password: {exc}", file=sys.stderr)
        return 1
    if installed is None and not context.unit_path.exists():
        return None
    if installed is None or not context.unit_path.exists():
        print(
            "Deployment state is incomplete (unit or manifest is missing); "
            "repair it with --install-service --force before resetting the password.",
            file=sys.stderr,
        )
        return 1
    if identity_path != context.identity_path or identity_meta_path != context.identity_meta_path:
        print(
            "A service password reset must use the identity paths recorded by the "
            f"deployment ({context.identity_path} and {context.identity_meta_path}).",
            file=sys.stderr,
        )
        return 1
    try:
        seed, _meta = unlock_identity(
            old_password, identity_path, identity_meta_path
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"Current password validation failed: {exc}", file=sys.stderr)
        return 1

    transaction = _FileTransaction()
    machine_credential_replaced = False
    unit_replaced = False
    try:
        key_candidate = transaction.stage_path(
            identity_path, mode=0o600, private_parent=True
        )
        meta_candidate = transaction.stage_path(
            identity_meta_path, mode=0o600, private_parent=True
        )
        seal_identity_seed(seed, new_password, key_candidate, meta_candidate)

        if installed.credential_backend == "systemd-creds":
            credential_target = context.config_dir / CRED_NAME
            credential_candidate = transaction.stage_path(
                credential_target, mode=0o600, private_parent=True
            )
            _encrypt_credential(
                new_password, credential_candidate, system=context.system
            )
            legacy_credential = context.config_dir / "password.cred"
            legacy_source = _systemd_path(legacy_credential)
            current_unit = context.unit_path.read_text(encoding="utf-8")
            if legacy_source in current_unit:
                unit_candidate = transaction.stage_text(
                    context.unit_path,
                    _render_unit(
                        exec_start=context.executable_argv,
                        config_dir=context.config_dir,
                        data_dir=context.data_dir,
                        runtime_dir=context.runtime_dir,
                        password_backend="systemd-creds",
                        credential_file=credential_target,
                        system=context.system,
                    ),
                    mode=0o644,
                    private_parent=False,
                )
                _validate_unit(unit_candidate, system=context.system)
                unit_replaced = True
        else:
            from src.password import seal_password_to_path

            credential_target = context.config_dir / paths.PASSWORD_ENC_NAME
            credential_candidate = transaction.stage_path(
                credential_target, mode=0o600, private_parent=True
            )
            seal_password_to_path(new_password, credential_candidate)
            machine_credential_replaced = True
        transaction.stage_text(
            context.manifest_path,
            installed.to_json(),
            mode=0o600,
            private_parent=True,
        )
    except Exception as exc:
        try:
            transaction.rollback()
        except RuntimeError as rollback_exc:
            print(f"Candidate cleanup failed: {rollback_exc}", file=sys.stderr)
        print(f"Password reset staging failed: {exc}", file=sys.stderr)
        return 1

    failure: str | None = None
    try:
        transaction.activate()
        if unit_replaced:
            reloaded = _systemctl("daemon-reload", system=context.system)
            if reloaded.returncode != 0:
                failure = "systemd rejected the migrated credential unit"
        if failure is None:
            _systemctl("reset-failed", SERVICE_NAME, system=context.system)
            restarted = _systemctl("restart", SERVICE_NAME, system=context.system)
            if restarted.returncode != 0:
                failure = "service restart failed with the candidate password"
        if failure is None:
            healthy, detail = _wait_for_health(context)
            if not healthy:
                failure = f"candidate password failed readiness: {detail}"
    except Exception as exc:
        failure = f"password reset activation failed: {exc}"

    if failure is not None:
        print(f"Password reset transaction failed: {failure}", file=sys.stderr)
        print(_service_diagnostics(context), file=sys.stderr)
        recovered = _rollback_service(context, transaction, fresh=False)
        if not recovered:
            print(
                "The previous identity and credential were restored, but service "
                "recovery could not be verified.",
                file=sys.stderr,
            )
        return 1

    transaction.commit()
    _remove_stale_credentials(
        context,
        old_backend=installed.credential_backend,
        new_backend=installed.credential_backend,
        machine_credential_replaced=machine_credential_replaced,
    )
    print("Password updated transactionally; the service is healthy.")
    return 0


def uninstall_service(*, system: bool | None = None) -> int:
    try:
        context = DeploymentContext.create(system=system)
    except DeploymentError as exc:
        print(f"Invalid service scope: {exc}", file=sys.stderr)
        return 1

    failed = False
    disabled = _systemctl("disable", "--now", SERVICE_NAME, system=context.system)
    if disabled.returncode != 0:
        print(f"Failed to disable and stop {SERVICE_NAME}.", file=sys.stderr)
        failed = True
    for removable in (context.unit_path, context.manifest_path):
        try:
            if removable.exists():
                removable.unlink()
                print(f"Removed {removable}")
        except OSError as exc:
            print(f"Failed to remove {removable}: {exc}", file=sys.stderr)
            failed = True
    reloaded = _systemctl("daemon-reload", system=context.system)
    if reloaded.returncode != 0:
        print("daemon-reload failed after uninstall.", file=sys.stderr)
        failed = True
    _systemctl("reset-failed", SERVICE_NAME, system=context.system)
    if not failed:
        print("Service removed; identity, application state, and credentials were preserved.")
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# migrate
# ---------------------------------------------------------------------------

_CONFIG_FILES = {
    paths.SECRET_KEY_NAME,
    paths.SECRET_META_NAME,
    paths.PEERS_CACHE_NAME,
    paths.TRUST_LOG_NAME,
}
_DATA_FILES = {
    paths.HISTORY_DB_NAME,
    paths.LOGSTORE_DB_NAME,
}


def _is_legacy_candidate(p: Path) -> bool:
    """True if ``p`` is a real file that lives outside the resolved XDG roots."""
    if not p.exists() or not p.is_file():
        return False
    cfg = paths.config_dir().resolve()
    data = paths.data_dir().resolve()
    rp = p.resolve()
    return cfg not in rp.parents and data not in rp.parents and rp != cfg and rp != data


def migrate_legacy_state() -> int:
    """Copy files from legacy locations (CWD, /etc, /var/lib) into XDG paths.

    Non-destructive: source files are left in place. Refuses to overwrite an
    existing file at the destination.
    """
    cfg = paths.config_dir()
    data = paths.data_dir()
    cfg.mkdir(parents=True, exist_ok=True)
    data.mkdir(parents=True, exist_ok=True)

    moved: list[tuple[Path, Path]] = []
    skipped: list[tuple[Path, str]] = []

    for src in LEGACY_PATHS:
        if not _is_legacy_candidate(src):
            continue
        name = src.name
        if name in _CONFIG_FILES:
            dst = cfg / name
        elif name in _DATA_FILES:
            dst = data / name
        else:
            continue

        if dst.exists():
            skipped.append((src, f"destination {dst} already exists"))
            continue

        try:
            shutil.copy2(src, dst)
            # Match strict perms on the secret key.
            if name == paths.SECRET_KEY_NAME:
                os.chmod(dst, 0o600)
            moved.append((src, dst))
        except OSError as exc:
            skipped.append((src, str(exc)))

    if not moved and not skipped:
        print("No legacy state files found. Nothing to migrate.")
        return 0

    for src, dst in moved:
        print(f"  copied {src} -> {dst}")
    for src, reason in skipped:
        print(f"  skipped {src} ({reason})")

    if moved:
        print("\nDone. Source files were left in place. Verify the daemon picks up the new")
        print("locations, then remove the originals manually if you no longer need them.")
    return 0
