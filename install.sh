#!/bin/sh
# panic-monitr installer — downloads the prebuilt binary for this machine.
#
#   curl -fsSL https://raw.githubusercontent.com/Pallav0099/panicmonitr/main/install.sh | sh
#
# No Python required. Honors these environment variables:
#   PANIC_MONITOR_VERSION   release tag to install (default: latest)
#   PANIC_MONITOR_BINDIR    install directory (default: /usr/local/bin,
#                           or ~/.local/bin when /usr/local/bin isn't writable)
set -eu

REPO="Pallav0099/panicmonitr"
VERSION="${PANIC_MONITOR_VERSION:-latest}"

err()  { printf 'error: %s\n' "$*" >&2; exit 1; }
info() { printf '%s\n' "$*" >&2; }

# --- platform detection ----------------------------------------------------
[ "$(uname -s)" = "Linux" ] || err "panic-monitr only supports Linux (got $(uname -s))."

case "$(uname -m)" in
  x86_64 | amd64)  ARCH="x86_64" ;;
  aarch64 | arm64) ARCH="aarch64" ;;
  *) err "unsupported architecture: $(uname -m) (only x86_64 and aarch64 are built)." ;;
esac

ASSET="panic-monitor-linux-${ARCH}"

# --- download helper -------------------------------------------------------
if command -v curl >/dev/null 2>&1; then
  dl() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
  dl() { wget -qO "$2" "$1"; }
else
  err "need curl or wget to download."
fi

# --- resolve release URL ---------------------------------------------------
if [ "$VERSION" = "latest" ]; then
  BASE="https://github.com/${REPO}/releases/latest/download"
else
  BASE="https://github.com/${REPO}/releases/download/${VERSION}"
fi

TMP="$(mktemp -d)"
STAGED=""
ROLLBACK_STAGED=""
cleanup() {
  [ -z "$STAGED" ] || [ ! -e "$STAGED" ] || rm -f "$STAGED"
  [ -z "$ROLLBACK_STAGED" ] || [ ! -e "$ROLLBACK_STAGED" ] || rm -f "$ROLLBACK_STAGED"
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

info "Downloading ${ASSET} (${VERSION})..."
dl "${BASE}/${ASSET}" "${TMP}/${ASSET}" || err "download failed: ${BASE}/${ASSET}"

# --- mandatory checksum verification --------------------------------------
command -v sha256sum >/dev/null 2>&1 \
  || err "sha256sum is required; refusing to install an unverified release."
dl "${BASE}/checksums.txt" "${TMP}/checksums.txt" \
  || err "checksums.txt is required; refusing to install an unverified release."
EXPECTED="$(awk -v asset="$ASSET" '$2 == asset || $2 == "*" asset { print $1 }' "${TMP}/checksums.txt")"
case "$EXPECTED" in
  *[!0-9A-Fa-f]* | "")
    err "checksums.txt has no valid SHA-256 entry for ${ASSET}."
    ;;
esac
[ "${#EXPECTED}" -eq 64 ] \
  || err "checksums.txt has a malformed SHA-256 entry for ${ASSET}."
EXPECTED="$(printf '%s' "$EXPECTED" | tr 'A-F' 'a-f')"
ACTUAL="$(sha256sum "${TMP}/${ASSET}" | awk '{print $1}')"
[ "$EXPECTED" = "$ACTUAL" ] \
  || err "checksum mismatch (expected ${EXPECTED}, got ${ACTUAL})."
info "Checksum verified."

# --- choose install directory ----------------------------------------------
if [ -n "${PANIC_MONITOR_BINDIR:-}" ]; then
  BINDIR="$PANIC_MONITOR_BINDIR"
elif [ "$(id -u)" = "0" ]; then
  BINDIR="/usr/local/bin"
elif [ -w /usr/local/bin ]; then
  BINDIR="/usr/local/bin"
else
  BINDIR="${HOME}/.local/bin"
fi

mkdir -p "$BINDIR" || err "cannot create ${BINDIR}"
DEST="${BINDIR}/panic-monitor"

# Detect an existing install at the target path so we can report (and restart)
# an upgrade rather than a fresh install.
UPGRADE=0
[ -e "$DEST" ] && UPGRADE=1

# Snapshot service activity before changing the executable. Inactive services
# stay inactive; an upgrade never re-renders a unit or changes its credentials.
ACTIVE_USER=0
ACTIVE_SYSTEM=0
if command -v systemctl >/dev/null 2>&1; then
  systemctl --user is-active --quiet panic-monitor.service >/dev/null 2>&1 \
    && ACTIVE_USER=1 || :
  if [ "$(id -u)" = "0" ]; then
    systemctl is-active --quiet panic-monitor.service >/dev/null 2>&1 \
      && ACTIVE_SYSTEM=1 || :
  fi
fi
if [ "$UPGRADE" = "0" ] \
  && { [ "$ACTIVE_USER" = "1" ] || [ "$ACTIVE_SYSTEM" = "1" ]; }; then
  err "an active service uses ${DEST}, but no rollback binary exists there; stop the service and repair the installation first."
fi

# Stage on the destination filesystem, then smoke-test before replacement.
STAGED="$(mktemp "${BINDIR}/.panic-monitor.new.XXXXXX")" \
  || err "cannot create an upgrade candidate in ${BINDIR}."
install -m755 "${TMP}/${ASSET}" "$STAGED" \
  || err "cannot stage the verified binary in ${BINDIR}."
"$STAGED" --version >/dev/null \
  || err "the verified candidate failed its --version smoke test."
"$STAGED" --selftest >/dev/null \
  || err "the verified candidate failed its --selftest smoke test."

if [ "$UPGRADE" = "1" ]; then
  cp -p "$DEST" "${TMP}/panic-monitor.old" \
    || err "cannot retain the installed binary for rollback."
fi

mv -f "$STAGED" "$DEST" \
  || err "cannot atomically install to ${DEST}; check directory permissions."
STAGED=""

wait_for_health() {
  attempts=0
  while [ "$attempts" -lt 30 ]; do
    "$DEST" --healthcheck >/dev/null 2>&1 && return 0
    attempts=$((attempts + 1))
    sleep 1
  done
  return 1
}

restart_active_services() {
  if [ "$ACTIVE_USER" = "1" ]; then
    info "Restarting the active user service..."
    systemctl --user restart panic-monitor.service || return 1
  fi
  if [ "$ACTIVE_SYSTEM" = "1" ]; then
    info "Restarting the active system service..."
    systemctl restart panic-monitor.service || return 1
  fi
  if [ "$ACTIVE_USER" = "1" ] || [ "$ACTIVE_SYSTEM" = "1" ]; then
    wait_for_health || return 1
  fi
  return 0
}

show_service_diagnostics() {
  if [ "$ACTIVE_USER" = "1" ]; then
    systemctl --user status --no-pager panic-monitor.service >&2 || :
    journalctl --user -u panic-monitor.service -n 30 --no-pager >&2 || :
  fi
  if [ "$ACTIVE_SYSTEM" = "1" ]; then
    systemctl status --no-pager panic-monitor.service >&2 || :
    journalctl -u panic-monitor.service -n 30 --no-pager >&2 || :
  fi
}

restore_previous_binary() {
  [ "$UPGRADE" = "1" ] || return 1
  ROLLBACK_STAGED="$(mktemp "${BINDIR}/.panic-monitor.rollback.XXXXXX")" \
    || return 1
  install -m755 "${TMP}/panic-monitor.old" "$ROLLBACK_STAGED" \
    || return 1
  mv -f "$ROLLBACK_STAGED" "$DEST" || return 1
  ROLLBACK_STAGED=""
  restart_active_services || return 1
  return 0
}

if ! restart_active_services; then
  info "Candidate restart/readiness failed; collecting service diagnostics."
  show_service_diagnostics
  if restore_previous_binary; then
    err "upgrade failed; the previous binary was restored and its service is healthy."
  fi
  err "upgrade failed and automatic recovery could not be verified; inspect the diagnostics above."
fi

info ""
if [ "$UPGRADE" = "1" ]; then
  info "Updated panic-monitor -> ${DEST}"
else
  info "Installed panic-monitor -> ${DEST}"
fi

# --- PATH hint -------------------------------------------------------------
ON_PATH=1
case ":${PATH}:" in
  *":${BINDIR}:"*) ;;
  *)
    ON_PATH=0
    info "Note: ${BINDIR} is not on your PATH. Add it with:"
    info "  export PATH=\"${BINDIR}:\$PATH\""
    ;;
esac

info ""
if [ "$UPGRADE" = "1" ]; then
  info "Upgrade complete. State (identity, trust log, history) is preserved in your"
  info "config/data dirs and deployment backend were not touched."
  if [ "$ACTIVE_USER" = "1" ] || [ "$ACTIVE_SYSTEM" = "1" ]; then
    info "The previously active service was restarted and passed its healthcheck."
  else
    info "The service was inactive and remains inactive."
  fi
else
  info "Next steps:"
  if [ "$ON_PATH" = "1" ]; then
    info "  panic-monitor --init              # create your cryptographic identity"
    info "  panic-monitor --install-service   # run it as a background service"
  else
    info "  \"${DEST}\" --init"
    info "  \"${DEST}\" --install-service"
  fi
fi
