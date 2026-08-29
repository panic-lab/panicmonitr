from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from src import deployment, service_install
from src import password as password_module
from src.identity import init_sealed_identity


def make_context(tmp_path: Path, *, system: bool = False) -> deployment.DeploymentContext:
    return deployment.DeploymentContext(
        system=system,
        config_dir=tmp_path / "config space%dir",
        data_dir=tmp_path / "data space%dir",
        runtime_dir=tmp_path / "runtime",
        unit_path=tmp_path / "units" / deployment.SERVICE_NAME,
        executable_argv=(str(tmp_path / "bin space%dir" / "panic-monitor"),),
    )


def test_scope_validation_rejects_mixed_owner_modes() -> None:
    with pytest.raises(deployment.DeploymentError, match="root cannot install"):
        deployment.DeploymentContext.create(system=False, euid=0)
    with pytest.raises(deployment.DeploymentError, match="must be installed as root"):
        deployment.DeploymentContext.create(system=True, euid=1000)


def test_context_owns_requested_user_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "run"))
    context = deployment.DeploymentContext.create(
        system=False, euid=1000, executable_argv=("/opt/panic-monitor",)
    )

    assert context.config_dir == tmp_path / "cfg" / "panic-monitor"
    assert context.data_dir == tmp_path / "data" / "panic-monitor"
    assert context.runtime_dir == tmp_path / "run" / "panic-monitor"
    assert context.unit_path == tmp_path / "cfg" / "systemd/user/panic-monitor.service"
    assert context.systemctl_prefix == ("systemctl", "--user")


def test_manifest_round_trip_and_permissions(tmp_path: Path) -> None:
    context = make_context(tmp_path)
    saved = context.save_manifest("machine-id")

    assert context.load_manifest() == saved
    raw = json.loads(context.manifest_path.read_text())
    assert raw == {
        "schema_version": 1,
        "service_mode": "user",
        "credential_backend": "machine-id",
    }
    assert context.manifest_path.stat().st_mode & 0o777 == 0o600
    assert context.config_dir.stat().st_mode & 0o777 == 0o700


def test_manifest_bootstraps_backend_from_generated_unit(tmp_path: Path) -> None:
    context = make_context(tmp_path)
    context.unit_path.parent.mkdir(parents=True)
    context.unit_path.write_text(
        "ExecStart=/opt/panic-monitor --daemon --password-from systemd-creds\n"
    )

    manifest = context.load_manifest(bootstrap_unit=True)

    assert manifest is not None
    assert manifest.credential_backend == "systemd-creds"
    assert not context.manifest_path.exists()


@pytest.mark.parametrize(
    "contents",
    [
        "not-json",
        '{"schema_version":99,"service_mode":"user","credential_backend":"machine-id"}',
        '{"schema_version":1,"service_mode":"other","credential_backend":"machine-id"}',
        '{"schema_version":1,"service_mode":"user","credential_backend":"env"}',
    ],
)
def test_bad_manifest_fails_closed(tmp_path: Path, contents: str) -> None:
    context = make_context(tmp_path)
    context.config_dir.mkdir(parents=True)
    context.manifest_path.write_text(contents)
    with pytest.raises(deployment.DeploymentError):
        context.load_manifest()


def test_user_probe_encrypts_and_consumes_in_same_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    calls: list[list[str]] = []

    monkeypatch.setattr(deployment.shutil, "which", lambda name: f"/usr/bin/{name}")

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(deployment.subprocess, "run", run)
    result = deployment.probe_systemd_credentials(context)

    assert result.viable
    encrypt = calls[0]
    consumer = calls[1]
    assert encrypt[:4] == [
        "systemd-creds",
        "encrypt",
        "--name=panic-monitor-probe",
        "--no-ask-password",
    ]
    assert "--user" in encrypt
    assert consumer[:2] == ["systemd-run", "--user"]
    assert "--wait" in consumer and "--collect" in consumer
    assert any(item.startswith("--property=LoadCredentialEncrypted=") for item in consumer)
    assert any(
        "${CREDENTIALS_DIRECTORY}/panic-monitor-probe" in item
        for item in consumer
    )
    assert consumer[-1] == "/bin/true"
    assert calls[2][:3] == ["systemctl", "--user", "stop"]


def test_system_probe_omits_user_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, system=True)
    calls: list[list[str]] = []
    monkeypatch.setattr(deployment.shutil, "which", lambda name: f"/usr/bin/{name}")

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(deployment.subprocess, "run", run)
    assert deployment.probe_systemd_credentials(context).viable
    assert "--user" not in calls[0]
    assert "--user" not in calls[1]


def test_system_probe_supports_pre_no_ask_password_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path, system=True)
    calls: list[list[str]] = []
    monkeypatch.setattr(deployment.shutil, "which", lambda name: f"/usr/bin/{name}")

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        calls.append(command)
        if "--no-ask-password" in command:
            return subprocess.CompletedProcess(
                command,
                1,
                stdout=b"",
                stderr=b"systemd-creds: unrecognized option '--no-ask-password'",
            )
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(deployment.subprocess, "run", run)

    assert deployment.probe_systemd_credentials(context).viable
    assert "--no-ask-password" in calls[0]
    assert calls[1][0:2] == ["systemd-creds", "encrypt"]
    assert "--no-ask-password" not in calls[1]
    assert calls[2][0] == "systemd-run"


def test_probe_reports_credential_consumer_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    monkeypatch.setattr(deployment.shutil, "which", lambda name: f"/usr/bin/{name}")
    count = 0

    def run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        nonlocal count
        count += 1
        if command[0] == "systemd-run":
            return subprocess.CompletedProcess(
                command, 243, stdout=b"", stderr=b"Failed at step CREDENTIALS"
            )
        return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(deployment.subprocess, "run", run)
    result = deployment.probe_systemd_credentials(context)
    assert not result.viable
    assert "243/CREDENTIALS" in result.reason
    assert count == 4  # encrypt, consumer, stop, reset-failed


def test_render_quotes_spaces_dollars_and_specifiers(tmp_path: Path) -> None:
    context = make_context(tmp_path)
    content = service_install._render_unit(
        exec_start=context.executable_argv,
        config_dir=context.config_dir,
        data_dir=context.data_dir,
        runtime_dir=context.runtime_dir,
        password_backend="machine-id",
        credential_file=None,
        system=False,
    )

    assert f'ExecStart="{tmp_path}/bin space%%dir/panic-monitor" --daemon' in content
    assert f'WorkingDirectory={tmp_path}/config\\x20space%%dir' in content
    assert (
        f'Environment="PANIC_MONITOR_CONFIG_DIR={tmp_path}/config space%%dir"'
        in content
    )
    assert f'ReadWritePaths={tmp_path}/config\\x20space%%dir ' in content
    assert f' {context.runtime_dir}' in content
    assert f"RuntimeDirectory={context.runtime_dir.name}" in content
    assert service_install._systemd_quote('/tmp/$state%name') == '"/tmp/$state%%name"'
    assert (
        service_install._systemd_quote('/tmp/$state%name', exec_argument=True)
        == '"/tmp/$$state%%name"'
    )


def test_system_unit_allows_iroh_interface_discovery(tmp_path: Path) -> None:
    context = make_context(tmp_path, system=True)

    content = service_install._render_unit(
        exec_start=context.executable_argv,
        config_dir=context.config_dir,
        data_dir=context.data_dir,
        runtime_dir=context.runtime_dir,
        password_backend="machine-id",
        credential_file=None,
        system=True,
    )

    assert "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK" in content


@pytest.mark.parametrize("backend", ["env", "stdin", "pinentry"])
def test_direct_backend_is_rejected_before_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    backend: str,
) -> None:
    context = make_context(tmp_path)
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    assert service_install.install_service(password_backend=backend) == 1
    assert not context.unit_path.exists()
    assert not context.config_dir.exists()


def test_explicit_systemd_probe_failure_is_closed_before_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    monkeypatch.setattr(
        service_install,
        "probe_systemd_credentials",
        lambda _context: deployment.CredentialProbeResult(False, "manager bus unavailable"),
    )
    monkeypatch.setattr(
        service_install, "_prompt_password", lambda *_args: pytest.fail("prompted")
    )

    assert service_install.install_service(password_backend="systemd-creds") == 1
    assert not context.unit_path.exists()
    assert not context.config_dir.exists()


def _successful_systemctl(*args: str, **kwargs: object) -> subprocess.CompletedProcess:
    command = ["systemctl", *args]
    return subprocess.CompletedProcess(command, 0)


def test_automatic_probe_failure_falls_back_and_persists_machine_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    context = make_context(tmp_path)
    identity_password = "a sufficiently long password"
    init_sealed_identity(
        identity_password, context.identity_path, context.identity_meta_path
    )
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    monkeypatch.setattr(
        service_install,
        "probe_systemd_credentials",
        lambda _context: deployment.CredentialProbeResult(False, "user manager bus denied"),
    )
    monkeypatch.setattr(service_install, "_prompt_password", lambda *_args: identity_password)
    monkeypatch.setattr(service_install, "_systemctl", _successful_systemctl)
    monkeypatch.setattr(service_install, "_validate_unit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(service_install, "_wait_for_health", lambda *_args, **_kwargs: (True, "healthy"))
    monkeypatch.setattr(
        password_module,
        "_machine_id",
        lambda: b"0123456789abcdef0123456789abcdef",
    )

    assert service_install.install_service() == 0

    manifest = context.load_manifest()
    assert manifest is not None
    assert manifest.credential_backend == "machine-id"
    assert "--password-from \"machine-id\"" in context.unit_path.read_text()
    assert "user manager bus denied" in capsys.readouterr().err


def test_force_preserves_manifest_backend_without_probe_or_prompt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    context.unit_path.parent.mkdir(parents=True)
    context.unit_path.write_text("ExecStart=/bin/true --password-from machine-id\n")
    context.save_manifest("machine-id")
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    monkeypatch.setattr(service_install, "_systemctl", _successful_systemctl)
    monkeypatch.setattr(service_install, "_validate_unit", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(service_install, "_wait_for_health", lambda *_args, **_kwargs: (True, "healthy"))
    monkeypatch.setattr(
        service_install,
        "probe_systemd_credentials",
        lambda _context: pytest.fail("backend probe should not run"),
    )
    monkeypatch.setattr(
        service_install, "_prompt_password", lambda *_args: pytest.fail("prompted")
    )
    (context.config_dir / "password.enc").write_text("existing")

    assert service_install.install_service(force=True) == 0
    assert context.load_manifest().credential_backend == "machine-id"  # type: ignore[union-attr]


def test_wrong_identity_password_fails_before_credential_or_unit_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = make_context(tmp_path)
    init_sealed_identity(
        "the correct long password", context.identity_path, context.identity_meta_path
    )
    monkeypatch.setattr(
        service_install.DeploymentContext, "create", lambda **_kwargs: context
    )
    monkeypatch.setattr(
        service_install,
        "probe_systemd_credentials",
        lambda _context: deployment.CredentialProbeResult(False, "not viable"),
    )
    monkeypatch.setattr(
        service_install, "_prompt_password", lambda *_args: "the wrong long password"
    )

    assert service_install.install_service() == 1
    assert not (context.config_dir / "password.enc").exists()
    assert not context.unit_path.exists()
