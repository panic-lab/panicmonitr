from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import main
from src import control_client, deployment, password, paths, service_install
from src.controlsock import ControlSocketServer
from src.errors import DaemonConfigurationError, EX_CONFIG
from src.identity import init_sealed_identity, unlock_identity


IDENTITY_PASSWORD = "the original long password"
NEW_PASSWORD = "the replacement password"
MACHINE_ID = b"0123456789abcdef0123456789abcdef"


def make_context(tmp_path: Path) -> deployment.DeploymentContext:
    return deployment.DeploymentContext(
        system=False,
        config_dir=tmp_path / "config",
        data_dir=tmp_path / "data",
        runtime_dir=tmp_path / "runtime",
        unit_path=tmp_path / "units" / deployment.SERVICE_NAME,
        executable_argv=("/opt/panic-monitor",),
    )


def completed(command: tuple[str, ...] | list[str], returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(command, returncode, stdout="", stderr="")


def prepare_identity(context: deployment.DeploymentContext) -> None:
    init_sealed_identity(
        IDENTITY_PASSWORD, context.identity_path, context.identity_meta_path
    )


def patch_fresh_machine_install(
    context: deployment.DeploymentContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    monkeypatch.setattr(
        service_install, "_prompt_password", lambda *_args: IDENTITY_PASSWORD
    )
    monkeypatch.setattr(password, "_machine_id", lambda: MACHINE_ID)
    monkeypatch.setattr(service_install, "_validate_unit", lambda *_args, **_kwargs: None)


def test_file_transaction_restores_partial_activation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = tmp_path / "private" / "first"
    second = tmp_path / "private" / "second"
    first.parent.mkdir()
    first.write_bytes(b"old-first")
    second.write_bytes(b"old-second")
    transaction = service_install._FileTransaction()
    transaction.stage_bytes(first, b"new-first", mode=0o600)
    transaction.stage_bytes(second, b"new-second", mode=0o600)
    real_replace = os.replace
    candidate_replacements = 0

    def fail_second_candidate(source: os.PathLike[str], target: os.PathLike[str]) -> None:
        nonlocal candidate_replacements
        if "transaction" in str(source):
            candidate_replacements += 1
            if candidate_replacements == 2:
                raise OSError("injected second activation failure")
        real_replace(source, target)

    monkeypatch.setattr(os, "replace", fail_second_candidate)
    with pytest.raises(OSError, match="injected"):
        transaction.activate()
    transaction.rollback()

    assert first.read_bytes() == b"old-first"
    assert second.read_bytes() == b"old-second"
    assert not list(first.parent.glob("*transaction*"))


def test_fresh_install_orders_validate_activate_start_health_enable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    prepare_identity(context)
    patch_fresh_machine_install(context, monkeypatch)
    events: list[str] = []
    original_activate = service_install._FileTransaction.activate

    def validate(*_args: object, **_kwargs: object) -> None:
        events.append("validate")

    def activate(transaction: service_install._FileTransaction) -> None:
        events.append("activate")
        original_activate(transaction)

    def systemctl(*args: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        events.append(args[0])
        return completed(args)

    def health(*_args: object, **_kwargs: object) -> tuple[bool, str]:
        events.append("health")
        return True, "healthy"

    monkeypatch.setattr(service_install, "_validate_unit", validate)
    monkeypatch.setattr(service_install._FileTransaction, "activate", activate)
    monkeypatch.setattr(service_install, "_systemctl", systemctl)
    monkeypatch.setattr(service_install, "_wait_for_health", health)

    assert service_install.install_service(password_backend="machine-id") == 0
    assert events.index("validate") < events.index("activate")
    assert events.index("activate") < events.index("daemon-reload")
    assert events.index("start") < events.index("health") < events.index("enable")
    assert context.unit_path.exists()
    assert context.manifest_path.exists()


def test_fresh_readiness_failure_removes_failed_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    prepare_identity(context)
    patch_fresh_machine_install(context, monkeypatch)
    commands: list[str] = []

    def systemctl(*args: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        commands.append(args[0])
        return completed(args)

    monkeypatch.setattr(service_install, "_systemctl", systemctl)
    monkeypatch.setattr(
        service_install, "_wait_for_health", lambda *_args, **_kwargs: (False, "socket absent")
    )
    monkeypatch.setattr(service_install, "_service_diagnostics", lambda _ctx: "diagnostics")

    assert service_install.install_service(password_backend="machine-id") == 1
    assert not context.unit_path.exists()
    assert not context.manifest_path.exists()
    assert not (context.config_dir / paths.PASSWORD_ENC_NAME).exists()
    assert "stop" in commands and "disable" in commands
    assert "enable" not in commands


def test_upgrade_readiness_failure_restores_all_files_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    prepare_identity(context)
    context.unit_path.parent.mkdir(parents=True)
    context.unit_path.write_bytes(b"old unit --password-from machine-id\n")
    context.save_manifest("machine-id")
    credential = context.config_dir / paths.PASSWORD_ENC_NAME
    credential.write_bytes(b"old credential")
    before = {
        context.unit_path: context.unit_path.read_bytes(),
        context.manifest_path: context.manifest_path.read_bytes(),
        credential: credential.read_bytes(),
    }
    patch_fresh_machine_install(context, monkeypatch)
    health_results = iter(((False, "candidate unhealthy"), (True, "old healthy")))
    monkeypatch.setattr(
        service_install, "_wait_for_health", lambda *_args, **_kwargs: next(health_results)
    )
    monkeypatch.setattr(
        service_install, "_systemctl", lambda *args, **_kwargs: completed(args)
    )
    monkeypatch.setattr(service_install, "_service_diagnostics", lambda _ctx: "diagnostics")

    assert service_install.install_service(
        force=True,
        password_backend="machine-id",
        rotate_password=True,
    ) == 1
    for target, contents in before.items():
        assert target.read_bytes() == contents


def test_backend_switch_deletes_old_credential_only_after_health(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    prepare_identity(context)
    context.unit_path.parent.mkdir(parents=True)
    context.unit_path.write_text("ExecStart=/bin/true --password-from machine-id\n")
    context.save_manifest("machine-id")
    old_credential = context.config_dir / paths.PASSWORD_ENC_NAME
    old_credential.write_bytes(b"old machine credential")
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    monkeypatch.setattr(
        service_install,
        "probe_systemd_credentials",
        lambda _ctx: deployment.CredentialProbeResult(True, "probe passed"),
    )
    monkeypatch.setattr(
        service_install, "_prompt_password", lambda *_args: IDENTITY_PASSWORD
    )
    monkeypatch.setattr(service_install, "_validate_unit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(
        service_install, "_systemctl", lambda *args, **_kwargs: completed(args)
    )

    def encrypt(_password: str, destination: Path, **_kwargs: object) -> None:
        destination.write_bytes(b"new system credential")

    def health(_context: deployment.DeploymentContext) -> tuple[bool, str]:
        assert old_credential.exists(), "old backend was deleted before commit"
        return True, "healthy"

    monkeypatch.setattr(service_install, "_encrypt_credential", encrypt)
    monkeypatch.setattr(service_install, "_wait_for_health", health)

    assert service_install.install_service(
        force=True,
        password_backend="systemd-creds",
        rotate_password=True,
    ) == 0
    assert not old_credential.exists()
    assert (context.config_dir / password.CRED_NAME).read_bytes() == b"new system credential"
    assert context.load_manifest().credential_backend == "systemd-creds"  # type: ignore[union-attr]


def test_force_migrates_legacy_systemd_credential_filename(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    prepare_identity(context)
    context.unit_path.parent.mkdir(parents=True)
    context.unit_path.write_text(
        "ExecStart=/bin/true --password-from systemd-creds\n"
    )
    context.save_manifest("systemd-creds")
    legacy = context.config_dir / "password.cred"
    legacy.write_bytes(b"encrypted credential")

    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    monkeypatch.setattr(
        service_install, "_validate_unit", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(
        service_install, "_systemctl", lambda *args, **_kwargs: completed(args)
    )
    monkeypatch.setattr(
        service_install, "_wait_for_health", lambda _context: (True, "healthy")
    )
    monkeypatch.setattr(
        service_install,
        "_prompt_password",
        lambda *_args: pytest.fail("legacy filename migration must not prompt"),
    )

    assert service_install.install_service(force=True) == 0

    migrated = context.config_dir / password.CRED_NAME
    assert migrated.read_bytes() == b"encrypted credential"
    assert not legacy.exists()
    assert str(migrated) in context.unit_path.read_text()


@pytest.mark.parametrize("succeed", [True, False])
def test_service_password_reset_commits_or_rolls_back_both_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    succeed: bool,
) -> None:
    context = make_context(tmp_path)
    prepare_identity(context)
    context.unit_path.parent.mkdir(parents=True)
    context.unit_path.write_text("ExecStart=/bin/true --password-from machine-id\n")
    context.save_manifest("machine-id")
    monkeypatch.setattr(password, "_machine_id", lambda: MACHINE_ID)
    password.seal_password_to_disk(IDENTITY_PASSWORD, context.config_dir)
    original_identity = context.identity_path.read_bytes()
    original_meta = context.identity_meta_path.read_bytes()
    original_credential = (context.config_dir / paths.PASSWORD_ENC_NAME).read_bytes()
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    systemctl_calls: list[tuple[str, ...]] = []

    def systemctl(*args: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        systemctl_calls.append(args)
        return completed(args)

    monkeypatch.setattr(service_install, "_systemctl", systemctl)
    if succeed:
        health_results = iter(((True, "candidate healthy"),))
    else:
        health_results = iter(((False, "candidate bad"), (True, "old healthy")))
        monkeypatch.setattr(service_install, "_service_diagnostics", lambda _ctx: "diagnostics")
    monkeypatch.setattr(
        service_install, "_wait_for_health", lambda *_args, **_kwargs: next(health_results)
    )

    result = service_install.reset_deployed_password(
        IDENTITY_PASSWORD,
        NEW_PASSWORD,
        identity_path=context.identity_path,
        identity_meta_path=context.identity_meta_path,
    )

    actions = [call[0] for call in systemctl_calls]
    for index, action in enumerate(actions):
        if action == "restart":
            assert actions[index - 1] == "reset-failed"

    if succeed:
        assert result == 0
        unlock_identity(NEW_PASSWORD, context.identity_path, context.identity_meta_path)
        monkeypatch.setattr(paths, "config_dir", lambda: context.config_dir)
        assert password.MachineIdProvider().get() == NEW_PASSWORD
    else:
        assert result == 1
        assert context.identity_path.read_bytes() == original_identity
        assert context.identity_meta_path.read_bytes() == original_meta
        assert (context.config_dir / paths.PASSWORD_ENC_NAME).read_bytes() == original_credential
        unlock_identity(IDENTITY_PASSWORD, context.identity_path, context.identity_meta_path)


@pytest.mark.parametrize("succeed", [True, False])
def test_password_reset_bootstraps_and_migrates_legacy_systemd_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, succeed: bool
) -> None:
    context = make_context(tmp_path)
    prepare_identity(context)
    context.unit_path.parent.mkdir(parents=True)
    legacy_credential = context.config_dir / "password.cred"
    legacy_credential.write_bytes(b"old credential")
    context.unit_path.write_text(
        "[Service]\n"
        f"LoadCredentialEncrypted={password.CRED_NAME}:"
        f"{service_install._systemd_path(legacy_credential)}\n"
        "ExecStart=/opt/panic-monitor --password-from systemd-creds\n"
    )
    original_unit = context.unit_path.read_bytes()

    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    monkeypatch.setattr(
        service_install, "_validate_unit", lambda *_args, **_kwargs: None
    )
    monkeypatch.setattr(
        service_install, "_systemctl", lambda *args, **_kwargs: completed(args)
    )
    health_results = (
        iter(((True, "candidate healthy"),))
        if succeed
        else iter(((False, "candidate bad"), (True, "old healthy")))
    )
    monkeypatch.setattr(
        service_install,
        "_wait_for_health",
        lambda _context: next(health_results),
    )
    monkeypatch.setattr(
        service_install, "_service_diagnostics", lambda _context: "diagnostics"
    )

    def encrypt(_password: str, destination: Path, **_kwargs: object) -> None:
        destination.write_bytes(b"new credential")

    monkeypatch.setattr(service_install, "_encrypt_credential", encrypt)

    result = service_install.reset_deployed_password(
        IDENTITY_PASSWORD,
        NEW_PASSWORD,
        identity_path=context.identity_path,
        identity_meta_path=context.identity_meta_path,
    )

    if succeed:
        assert result == 0
        manifest = context.load_manifest()
        assert manifest is not None
        assert manifest.credential_backend == "systemd-creds"
        assert (
            context.config_dir / password.CRED_NAME
        ).read_bytes() == b"new credential"
        assert not legacy_credential.exists()
        assert (
            str(context.config_dir / password.CRED_NAME)
            in context.unit_path.read_text()
        )
        unlock_identity(
            NEW_PASSWORD, context.identity_path, context.identity_meta_path
        )
    else:
        assert result == 1
        assert not context.manifest_path.exists()
        assert not (context.config_dir / password.CRED_NAME).exists()
        assert legacy_credential.read_bytes() == b"old credential"
        assert context.unit_path.read_bytes() == original_unit
        unlock_identity(
            IDENTITY_PASSWORD, context.identity_path, context.identity_meta_path
        )


def test_healthcheck_requires_answer_not_just_socket_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        control_client, "get", lambda *_args, **_kwargs: {"node_id": "a" * 64}
    )
    assert main._run_healthcheck() == 0
    monkeypatch.setattr(
        control_client,
        "get",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ConnectionRefusedError("refused")),
    )
    assert main._run_healthcheck() == 1


def test_control_socket_bind_failure_is_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(paths, "ensure_runtime_dir", lambda: tmp_path)
    monkeypatch.setattr(
        "src.controlsock._UnixHTTPServer",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("address in use")),
    )
    with pytest.raises(DaemonConfigurationError, match="address in use"):
        ControlSocketServer(object(), str(tmp_path / "control.sock")).start()  # type: ignore[arg-type]


def test_daemon_bad_password_exits_ex_config(tmp_path: Path) -> None:
    identity = tmp_path / "secret.key"
    meta = tmp_path / "secret.meta"
    init_sealed_identity(IDENTITY_PASSWORD, identity, meta)
    environment = os.environ.copy()
    environment["PANIC_MONITOR_PASSWORD"] = "a wrong password"
    proc = subprocess.run(
        [
            sys.executable,
            str(Path(main.__file__)),
            "--daemon",
            "--password-from",
            "env",
            "--identity",
            str(identity),
            "--identity-meta",
            str(meta),
            "--peers",
            str(tmp_path / "peers.json"),
            "--log-path",
            str(tmp_path / "log.jsonl"),
            "--history-db",
            str(tmp_path / "history.db"),
            "--logstore-db",
            str(tmp_path / "logstore.db"),
        ],
        check=False,
        capture_output=True,
        text=True,
        env=environment,
    )
    assert proc.returncode == EX_CONFIG
    assert "Unlock failed" in proc.stdout


@pytest.mark.parametrize(
    ("diagnostic", "fragment"),
    [
        ("ExecMainStatus=243", "credential setup failed"),
        ("status=218/CAPABILITIES", "capability setup failed"),
        ("status=226/NAMESPACE", "namespace setup failed"),
    ],
)
def test_diagnostics_translate_common_systemd_failures(
    diagnostic: str, fragment: str
) -> None:
    assert fragment in (service_install._diagnostic_hint(diagnostic) or "")


def test_template_has_no_sleep_and_prevents_config_restart_loop() -> None:
    template = service_install.TEMPLATE_PATH.read_text()
    assert "ExecStartPre=/bin/sleep" not in template
    assert "RestartPreventExitStatus=78 243" in template


def test_uninstall_removes_unit_and_manifest_but_preserves_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    context.unit_path.parent.mkdir(parents=True)
    context.unit_path.write_text("unit")
    context.save_manifest("machine-id")
    credential = context.config_dir / paths.PASSWORD_ENC_NAME
    credential.write_bytes(b"credential")
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    monkeypatch.setattr(
        service_install, "_systemctl", lambda *args, **_kwargs: completed(args)
    )

    assert service_install.uninstall_service() == 0
    assert not context.unit_path.exists()
    assert not context.manifest_path.exists()
    assert credential.read_bytes() == b"credential"


def test_uninstall_reports_systemctl_failure_but_still_removes_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    context.unit_path.parent.mkdir(parents=True)
    context.unit_path.write_text("unit")
    context.save_manifest("machine-id")
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )

    def systemctl(*args: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return completed(args, returncode=1 if args[0] == "disable" else 0)

    monkeypatch.setattr(service_install, "_systemctl", systemctl)
    assert service_install.uninstall_service() == 1
    assert not context.unit_path.exists()
    assert not context.manifest_path.exists()
