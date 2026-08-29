#!/usr/bin/env bash
set -euo pipefail

: "${EXPECTED_SYSTEMD_MAJOR:?expected systemd major is required}"
: "${EXPECTED_USER_BACKEND:?expected user backend is required}"
: "${EXPECTED_SYSTEM_BACKEND:?expected system backend is required}"

BINARY=/usr/local/bin/panic-monitor
SERVICE=panic-monitor.service
TEST_USER=panic-ci
PASSWORD='correct horse battery staple'
NEW_PASSWORD='correct horse battery staple changed'

actual_major="$(systemctl --version | awk 'NR == 1 { print $2 }')"
if [[ "$actual_major" != "$EXPECTED_SYSTEMD_MAJOR" ]]; then
  echo "expected systemd ${EXPECTED_SYSTEMD_MAJOR}, found ${actual_major}" >&2
  exit 1
fi
# Docker starts the container's mount tree as private. systemd's credential
# helper passes a read-only tmpfs into the service through mount propagation,
# so model a booted host's shared root before any manager or probe is used.
mount --make-rshared /
[[ "$(findmnt -no PROPAGATION /)" == shared ]]
# --privileged exposes host device nodes. Remove TPM nodes inside the disposable
# container before any credential probe so every case exercises host-key/no-TPM
# behavior.
rm -f /dev/tpm0 /dev/tpmrm0
[[ ! -e /dev/tpm0 && ! -e /dev/tpmrm0 ]]

useradd --create-home --shell /bin/bash "$TEST_USER"
user_uid="$(id -u "$TEST_USER")"
loginctl enable-linger "$TEST_USER"
systemctl start "user@${user_uid}.service"

user_cli() {
  runuser -u "$TEST_USER" -- env \
    HOME="/home/${TEST_USER}" \
    XDG_RUNTIME_DIR="/run/user/${user_uid}" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${user_uid}/bus" \
    "$@"
}

mode_cli() {
  if [[ "$1" == user ]]; then
    shift
    user_cli "$@"
  else
    shift
    "$@"
  fi
}

config_dir_for() {
  if [[ "$1" == user ]]; then
    printf '/home/%s/.config/panic-monitor\n' "$TEST_USER"
  else
    printf '/etc/panic-monitor\n'
  fi
}

unit_path_for() {
  if [[ "$1" == user ]]; then
    printf '/home/%s/.config/systemd/user/%s\n' "$TEST_USER" "$SERVICE"
  else
    printf '/etc/systemd/system/%s\n' "$SERVICE"
  fi
}

scope_flag_for() {
  if [[ "$1" == user ]]; then
    printf '%s\n' --user
  else
    printf '%s\n' --system
  fi
}

assert_backend() {
  local mode="$1" expected="$2" config
  config="$(config_dir_for "$mode")"
  grep -q "\"credential_backend\": \"${expected}\"" "${config}/deployment.json"
}

assert_healthy() {
  local mode="$1"
  local _
  for _ in {1..30}; do
    mode_cli "$mode" "$BINARY" --healthcheck >/dev/null 2>&1 && return 0
    sleep 1
  done
  mode_cli "$mode" "$BINARY" --healthcheck
}

exercise_scope() {
  local mode="$1" expected="$2" config unit scope current
  config="$(config_dir_for "$mode")"
  unit="$(unit_path_for "$mode")"
  scope="$(scope_flag_for "$mode")"
  current="$PASSWORD"

  printf '%s\n%s\n' "$current" "$current" | mode_cli "$mode" "$BINARY" --init
  printf '%s\n' "$current" | mode_cli "$mode" "$BINARY" --install-service "$scope"
  assert_backend "$mode" "$expected"
  assert_healthy "$mode"

  if [[ "$mode" == user ]]; then
    user_cli systemctl --user restart "$SERVICE"
  else
    systemctl restart "$SERVICE"
  fi
  assert_healthy "$mode"

  # A forced re-render preserves the manifest backend without prompting.
  mode_cli "$mode" "$BINARY" --install-service "$scope" --force
  assert_backend "$mode" "$expected"
  assert_healthy "$mode"

  # Dedicated rotation and the deprecated alias share the same transaction.
  printf '%s\n' "$current" | mode_cli "$mode" "$BINARY" --rotate-credential "$scope"
  assert_backend "$mode" "$expected"
  assert_healthy "$mode"
  printf '%s\n' "$current" | mode_cli "$mode" "$BINARY" \
    --install-service --rotate-password "$scope"
  assert_backend "$mode" "$expected"
  assert_healthy "$mode"

  # Password reset commits identity and unattended credential together.
  if [[ "$expected" == systemd-creds ]]; then
    printf '%s\n%s\n%s\n' "$current" "$NEW_PASSWORD" "$NEW_PASSWORD" | \
      mode_cli "$mode" "$BINARY" --reset-password "$scope"
  else
    printf '%s\n%s\n' "$NEW_PASSWORD" "$NEW_PASSWORD" | \
      mode_cli "$mode" "$BINARY" --reset-password "$scope"
  fi
  current="$NEW_PASSWORD"
  assert_healthy "$mode"

  if [[ "$expected" == systemd-creds ]]; then
    # Explicit transactional switch away and back.
    printf '%s\n' "$current" | mode_cli "$mode" "$BINARY" \
      --rotate-credential "$scope" --password-from machine-id
    assert_backend "$mode" machine-id
    assert_healthy "$mode"
    printf '%s\n' "$current" | mode_cli "$mode" "$BINARY" \
      --rotate-credential "$scope" --password-from systemd-creds
    assert_backend "$mode" systemd-creds
    assert_healthy "$mode"
  else
    # An explicit unavailable backend must fail before changing live files.
    local unit_hash manifest_hash
    unit_hash="$(sha256sum "$unit")"
    manifest_hash="$(sha256sum "${config}/deployment.json")"
    if printf '%s\n' "$current" | mode_cli "$mode" "$BINARY" \
      --rotate-credential "$scope" --password-from systemd-creds; then
      echo "explicit systemd-creds unexpectedly succeeded in ${mode} scope" >&2
      exit 1
    fi
    [[ "$(sha256sum "$unit")" == "$unit_hash" ]]
    [[ "$(sha256sum "${config}/deployment.json")" == "$manifest_hash" ]]
    assert_backend "$mode" machine-id
    assert_healthy "$mode"
  fi

  # Unit validation failure is injected before activation; live state stays up.
  install -d -m755 /tmp/panic-fail-bin
  printf '#!/bin/sh\nexit 1\n' >/tmp/panic-fail-bin/systemd-analyze
  chmod 755 /tmp/panic-fail-bin/systemd-analyze
  if PATH="/tmp/panic-fail-bin:${PATH}" mode_cli "$mode" "$BINARY" \
    --install-service "$scope" --force; then
    echo "injected unit validation failure unexpectedly succeeded" >&2
    exit 1
  fi
  assert_backend "$mode" "$expected"
  assert_healthy "$mode"

  mode_cli "$mode" "$BINARY" --uninstall-service "$scope"
  [[ ! -e "$unit" ]]
  [[ ! -e "${config}/deployment.json" ]]
  [[ -e "${config}/secret.key" ]]
}

# The user service is stopped and removed before system mode starts, avoiding
# dashboard/control-port conflicts while still exercising both real managers.
exercise_scope user "$EXPECTED_USER_BACKEND"
exercise_scope system "$EXPECTED_SYSTEM_BACKEND"

echo "systemd integration matrix case passed"
