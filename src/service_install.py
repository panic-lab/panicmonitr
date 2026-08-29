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
import subprocess
import sys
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
    probe_systemd_credentials,
)
from src.fileutil import ensure_private_dir
from src.identity import unlock_identity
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
    return subprocess.run(cmd, check=False, env=system_env())


def _systemd_quote(value: str | Path, *, exec_argument: bool = False) -> str:
    """Quote a literal for a unit file and suppress systemd expansions."""
    escaped = str(value).replace("%", "%%")
    escaped = escaped.replace("\\", "\\\\").replace('"', '\\"')
    if exec_argument:
        escaped = escaped.replace("$", "$$")
    escaped = escaped.replace("\n", "\\n").replace("\r", "\\r")
    return f'"{escaped}"'


def _render_unit(
    *,
    exec_start: str | Sequence[str],
    config_dir: Path,
    data_dir: Path,
    password_backend: str,
    credential_file: Path | None,
    system: bool,
) -> str:
    template = TEMPLATE_PATH.read_text()

    if password_backend == "systemd-creds" and credential_file is not None:
        credential_directive = "LoadCredentialEncrypted=" + _systemd_quote(
            f"panic-monitor-password:{credential_file}"
        ) + "\n"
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
            "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n"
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
        working_dir=_systemd_quote(config_dir),
        credential_directive=credential_directive,
        password_env_directive=password_env_directive,
        read_write_paths=" ".join((_systemd_quote(config_dir), _systemd_quote(data_dir))),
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
) -> int:
    """Render and activate a service in one validated deployment scope."""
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
    # any credential or unit is provisioned.
    credential_file: Path | None = None
    password: str | None = None
    if password_backend == "systemd-creds":
        credential_file = config_dir / "password.cred"
        if (
            not credential_file.exists()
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

        if password_backend == "systemd-creds":
            assert credential_file is not None
            try:
                _encrypt_credential(password, credential_file, system=context.system)
            except RuntimeError as exc:
                print(str(exc), file=sys.stderr)
                return 1
            print(f"Encrypted credential written to {credential_file}")
        else:
            from src.password import seal_password_to_disk

            try:
                seal_password_to_disk(password, config_dir)
            except RuntimeError as exc:
                print(str(exc), file=sys.stderr)
                return 1
            print(
                f"Encrypted credential written to "
                f"{config_dir / paths.PASSWORD_ENC_NAME}"
            )

    content = _render_unit(
        exec_start=context.executable_argv,
        config_dir=config_dir,
        data_dir=data_dir,
        password_backend=password_backend,
        credential_file=credential_file,
        system=context.system,
    )
    context.unit_path.parent.mkdir(parents=True, exist_ok=True)
    ensure_private_dir(config_dir)
    ensure_private_dir(data_dir)
    context.unit_path.write_text(content)
    print(f"Wrote {context.unit_path}")

    was_active = (
        _systemctl(
            "is-active", "--quiet", SERVICE_NAME, system=context.system
        ).returncode
        == 0
    )
    if _systemctl("daemon-reload", system=context.system).returncode != 0:
        print("daemon-reload failed", file=sys.stderr)
        return 1
    if _systemctl("enable", SERVICE_NAME, system=context.system).returncode != 0:
        print(f"Failed to enable {SERVICE_NAME}", file=sys.stderr)
        return 1
    if _systemctl("restart", SERVICE_NAME, system=context.system).returncode != 0:
        print(f"Failed to (re)start {SERVICE_NAME}", file=sys.stderr)
        return 1

    try:
        context.save_manifest(password_backend)
    except (OSError, DeploymentError) as exc:
        print(f"Failed to persist deployment manifest: {exc}", file=sys.stderr)
        return 1

    action = "restarted (upgrade)" if was_active else "enabled and started"
    print(f"\n{SERVICE_NAME} {action} ({context.mode} mode).")
    print(f"  state config: {config_dir}")
    print(f"  state data:   {data_dir}")
    print(f"  password:     {password_backend}")
    print(
        f"\nFollow logs: journalctl "
        f"{'' if context.system else '--user '}-u {SERVICE_NAME} -f"
    )
    return 0


def uninstall_service(*, system: bool | None = None) -> int:
    try:
        context = DeploymentContext.create(system=system)
    except DeploymentError as exc:
        print(f"Invalid service scope: {exc}", file=sys.stderr)
        return 1

    _systemctl("disable", "--now", SERVICE_NAME, system=context.system)
    if context.unit_path.exists():
        context.unit_path.unlink()
        print(f"Removed {context.unit_path}")
    _systemctl("daemon-reload", system=context.system)
    return 0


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
