from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest


INSTALLER = Path(__file__).resolve().parent.parent / "install.sh"


def write_executable(path: Path, contents: str) -> None:
    path.write_text(contents)
    path.chmod(0o755)


@pytest.fixture
def installer_environment(tmp_path: Path) -> tuple[dict[str, str], Path, Path, Path]:
    fake_bin = tmp_path / "fake-bin"
    bindir = tmp_path / "install dir"
    candidate = tmp_path / "candidate"
    command_log = tmp_path / "systemctl.log"
    fake_bin.mkdir()
    bindir.mkdir()

    write_executable(
        candidate,
        """#!/bin/sh
case "${1:-}" in
  --version) echo 'panic-monitor test'; exit 0 ;;
  --selftest) echo 'selftest OK'; exit 0 ;;
  --healthcheck) exit "${FAKE_CANDIDATE_HEALTH_RC:-0}" ;;
esac
exit 0
""",
    )
    write_executable(
        fake_bin / "curl",
        """#!/bin/sh
out=''
url=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) url="$1"; shift ;;
  esac
done
case "$url" in
  */checksums.txt)
    [ "${FAKE_CHECKSUM_MISSING:-0}" = 0 ] || exit 22
    if [ "${FAKE_CHECKSUM_BAD:-0}" = 1 ]; then
      hash='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    else
      hash="$(sha256sum "$FAKE_CANDIDATE" | awk '{print $1}')"
    fi
    printf '%s  panic-monitor-linux-x86_64\n' "$hash" > "$out"
    ;;
  *) cp "$FAKE_CANDIDATE" "$out" ;;
esac
""",
    )
    write_executable(
        fake_bin / "systemctl",
        """#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_SYSTEMCTL_LOG"
case " $* " in
  *' is-active '*) [ "${FAKE_SERVICE_ACTIVE:-0}" = 1 ] ;;
  *' restart '*) [ "${FAKE_RESTART_FAIL:-0}" = 0 ] ;;
  *) exit 0 ;;
esac
""",
    )
    write_executable(fake_bin / "journalctl", "#!/bin/sh\nexit 0\n")
    write_executable(fake_bin / "sleep", "#!/bin/sh\nexit 0\n")

    environment = os.environ.copy()
    environment.update(
        {
            "PATH": f"{fake_bin}:/usr/bin:/bin",
            "PANIC_MONITOR_BINDIR": str(bindir),
            "PANIC_MONITOR_VERSION": "v-test",
            "FAKE_CANDIDATE": str(candidate),
            "FAKE_SYSTEMCTL_LOG": str(command_log),
        }
    )
    return environment, bindir, candidate, command_log


def run_installer(environment: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", str(INSTALLER)],
        check=False,
        capture_output=True,
        text=True,
        env=environment,
    )


def test_verified_fresh_install_is_atomic_and_prints_absolute_commands(
    installer_environment: tuple[dict[str, str], Path, Path, Path]
) -> None:
    environment, bindir, candidate, command_log = installer_environment

    result = run_installer(environment)

    destination = bindir / "panic-monitor"
    assert result.returncode == 0, result.stderr
    assert destination.read_bytes() == candidate.read_bytes()
    assert destination.stat().st_mode & 0o111
    assert "Checksum verified." in result.stderr
    assert f'"{destination}" --init' in result.stderr
    assert f'"{destination}" --install-service' in result.stderr
    log = command_log.read_text()
    assert "restart" not in log
    assert not list(bindir.glob(".panic-monitor.*"))


@pytest.mark.parametrize("failure", ["missing", "mismatch"])
def test_checksum_failure_never_touches_installed_binary(
    installer_environment: tuple[dict[str, str], Path, Path, Path],
    failure: str,
) -> None:
    environment, bindir, _candidate, command_log = installer_environment
    destination = bindir / "panic-monitor"
    destination.write_bytes(b"known old binary")
    destination.chmod(0o755)
    if failure == "missing":
        environment["FAKE_CHECKSUM_MISSING"] = "1"
    else:
        environment["FAKE_CHECKSUM_BAD"] = "1"

    result = run_installer(environment)

    assert result.returncode != 0
    assert destination.read_bytes() == b"known old binary"
    assert not command_log.exists()


def test_bad_candidate_selftest_never_replaces_or_restarts(
    installer_environment: tuple[dict[str, str], Path, Path, Path]
) -> None:
    environment, bindir, candidate, command_log = installer_environment
    write_executable(
        candidate,
        """#!/bin/sh
[ "${1:-}" = --version ] && exit 0
[ "${1:-}" = --selftest ] && exit 1
exit 0
""",
    )
    destination = bindir / "panic-monitor"
    destination.write_bytes(b"known old binary")
    destination.chmod(0o755)
    environment["FAKE_SERVICE_ACTIVE"] = "1"

    result = run_installer(environment)

    assert result.returncode != 0
    assert destination.read_bytes() == b"known old binary"
    assert "restart" not in command_log.read_text()


def test_active_upgrade_restarts_and_verifies_candidate(
    installer_environment: tuple[dict[str, str], Path, Path, Path]
) -> None:
    environment, bindir, candidate, command_log = installer_environment
    destination = bindir / "panic-monitor"
    destination.write_bytes(b"old")
    destination.chmod(0o755)
    environment["FAKE_SERVICE_ACTIVE"] = "1"

    result = run_installer(environment)

    assert result.returncode == 0, result.stderr
    assert destination.read_bytes() == candidate.read_bytes()
    assert "--user restart panic-monitor.service" in command_log.read_text()
    assert "passed its healthcheck" in result.stderr


def test_failed_active_upgrade_restores_old_binary_and_verifies_recovery(
    installer_environment: tuple[dict[str, str], Path, Path, Path]
) -> None:
    environment, bindir, _candidate, command_log = installer_environment
    destination = bindir / "panic-monitor"
    old_binary = """#!/bin/sh
case "${1:-}" in
  --healthcheck) exit 0 ;;
  *) exit 0 ;;
esac
"""
    write_executable(destination, old_binary)
    environment["FAKE_SERVICE_ACTIVE"] = "1"
    environment["FAKE_CANDIDATE_HEALTH_RC"] = "1"

    result = run_installer(environment)

    assert result.returncode != 0
    assert destination.read_text() == old_binary
    assert command_log.read_text().count("--user restart panic-monitor.service") == 2
    assert "previous binary was restored and its service is healthy" in result.stderr
    assert not list(bindir.glob(".panic-monitor.*"))


def test_inactive_upgrade_leaves_service_inactive(
    installer_environment: tuple[dict[str, str], Path, Path, Path]
) -> None:
    environment, bindir, _candidate, command_log = installer_environment
    destination = bindir / "panic-monitor"
    write_executable(destination, "#!/bin/sh\nexit 0\n")

    result = run_installer(environment)

    assert result.returncode == 0, result.stderr
    assert "restart" not in command_log.read_text()
    assert "was inactive and remains inactive" in result.stderr


def test_installer_uses_mandatory_checksum_and_atomic_rename() -> None:
    source = INSTALLER.read_text()
    assert "refusing to install an unverified release" in source
    assert 'mv -f "$STAGED" "$DEST"' in source
    assert "--install-service --force" not in source
    assert "--rotate-credential" not in source
