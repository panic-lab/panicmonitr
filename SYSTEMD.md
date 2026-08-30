# Systemd deployment

Current Panic Monitor releases treat the unit, credential, deployment metadata,
and password-dependent identity state as one recoverable deployment. A
successful `systemctl start` is not enough: installation commits only after the
daemon's control socket answers `panic-monitor --healthcheck`. This deployment
model was introduced in v0.1.4 and remains the v0.1.5 behavior.

## Binary install versus service provisioning

The public installer only installs or upgrades the executable:

```sh
curl -fsSL https://raw.githubusercontent.com/panic-lab/panicmonitr/main/install.sh | sh
```

It requires a release checksum, runs the candidate's `--version` and
`--selftest`, and atomically replaces the binary. It does not create an
identity, install a unit, or choose a credential backend. Those are separate,
explicit steps:

```sh
panic-monitor --init
panic-monitor --install-service
```

For a root-owned system deployment, install the binary globally and keep every
state-changing command in the same scope:

```sh
curl -fsSL https://raw.githubusercontent.com/panic-lab/panicmonitr/main/install.sh | sudo sh
sudo /usr/local/bin/panic-monitor --init
sudo /usr/local/bin/panic-monitor --install-service --system
```

Re-running `install.sh` never renders a unit or changes the installed backend.
The service lifecycle supports exactly two unattended credential backends:
`systemd-creds` after a successful scoped consumer probe, and host-bound
`machine-id` as the automatic fallback. It does not depend on a graphical login
session or desktop credential service.

## Scope and state

Run one of these ownership-consistent forms:

```sh
panic-monitor --install-service          # non-root user service
sudo panic-monitor --install-service     # root-owned system service
```

Root `--user` and non-root `--system` requests fail before files are staged.
The deployment context fixes the config, data, runtime, unit, executable, and
systemctl scope for the whole operation. Run later rotation, reset, health, and
uninstall commands as that same owner; system deployments therefore use
`sudo ... --system`.

`deployment.json` is stored beside the identity in the config directory:

```json
{
  "schema_version": 1,
  "service_mode": "user",
  "credential_backend": "machine-id"
}
```

An upgrade or password reset from an older generated unit bootstraps this
manifest from its `--password-from` argument. Old systemd-credential units that
reference `password.cred` are transactionally migrated to the correctly named
`panic-monitor-password` source. `--install-service --force` preserves the
recorded backend unless `--password-from` explicitly requests a switch.

The config directory is forced to mode `0700`; credentials, identity files, and
the manifest are written atomically with mode `0600`. The generated unit is
mode `0644` in the selected manager's unit directory.

### Upgrading from earlier releases

- The first forced install, rotation, backend switch, or deployed password
  reset creates `deployment.json` from the backend recorded in the old unit.
- Legacy machine-ID `password.enc` plus `password.salt` remains readable. The
  next successful rotation or password reset writes the single-file version-2
  envelope and removes the old salt.
- A legacy systemd credential stored as `password.cred` is moved to
  `panic-monitor-password` only as part of a successful unit transaction.
- Re-running `install.sh` changes only the binary; it does not bootstrap the
  manifest, re-render the unit, or change the backend.

## Credential selection

Automatic selection does not trust a version number. It performs a real
capability probe in the requested scope:

1. Encrypt random throwaway data with `systemd-creds encrypt
   --no-ask-password` (`--user` for user mode). System managers whose older
   CLI does not expose that flag are retried with password agents disabled;
   user-manager probes remain fail-closed.
2. Start a transient `systemd-run` unit in the same scope with
   `LoadCredentialEncrypted=`, verify the expected credential is non-empty in
   `$CREDENTIALS_DIRECTORY`, and then run `/bin/true` as its consumer.
3. Remove the transient unit and files regardless of the result.

If both steps succeed, installation uses `systemd-creds`. Encryption errors,
manager-bus failures, and `243/CREDENTIALS` fall back to machine-ID with the
concrete reason printed. An explicit `--password-from systemd-creds` request
fails closed before deployment files change.

The tested no-TPM integration matrix currently produces these outcomes:

| Distribution | systemd | User manager | System manager |
|---|---:|---|---|
| Ubuntu 22.04 | 249 | `machine-id` | `machine-id` |
| Ubuntu 24.04 | 255 | `machine-id` | `systemd-creds` |
| Debian 13 | 257 | `machine-id` | `systemd-creds` |
| Fedora 43 | 258 | `systemd-creds` | `systemd-creds` |

This table is verification coverage, not selection logic. TPM availability,
credential broker policy, and manager scope can change the result on another
host, so the live consumer probe is authoritative.

The machine-ID backend stores one atomic version-2 `password.enc` envelope with
the KDF parameters, salt, host-ID digest, and ciphertext. Legacy
`password.enc` plus `password.salt` credentials remain readable and migrate on
the next successful rotation or password reset. Machine-ID is host binding,
not a defense against same-user processes or root; `/etc/machine-id` is not a
secret.

The direct-only `env`, `stdin`, and `pinentry` providers are useful for manual
daemon/container runs. Service installation rejects them because they cannot
provide a reliable unattended boot credential.

## Transaction ordering

Fresh installation performs these steps:

1. Validate that the supplied password unlocks `secret.key`.
2. Stage the credential, unit, and manifest beside their destinations.
3. Verify the staged unit with `systemd-analyze`.
4. Atomically activate the candidates and reload systemd.
5. Start the service and wait up to 30 seconds for `--healthcheck`.
6. Enable it only after readiness succeeds.

Upgrade, forced re-render, rotation, backend switch, and password reset retain
the prior bytes and modes. On failure they stop the rejected service, restore
every prior file, reload systemd, restart the previous service, and verify its
control socket. Credentials from a previous backend are deleted only after the
new deployment commits.

`--reset-password` stages the re-sealed `secret.key`/`secret.meta` and service
credential together. It can never commit one without the other. The old
`--install-service --rotate-password` spelling remains as a deprecated alias
for the same credential-rotation transaction.

Command semantics:

| Command | Installed backend | Result |
|---|---|---|
| `--install-service` | none | Probe, install, health-check, then enable |
| `--install-service --force` | preserved | Re-render and restart transactionally |
| `--install-service --force --password-from BACKEND` | explicit | Re-render and switch transactionally |
| `--rotate-credential` | preserved | Re-encrypt and verify without changing backend |
| `--rotate-credential --password-from BACKEND` | explicit | Switch backend and delete the old credential only after commit |
| `--reset-password` | preserved | Re-seal identity plus credential and commit them together |

Common user-service operations:

```sh
panic-monitor --rotate-credential
panic-monitor --rotate-credential --password-from machine-id
panic-monitor --reset-password
panic-monitor --install-service --force
panic-monitor --healthcheck
```

For a system service, run the corresponding commands with `sudo` and
`--system`, for example:

```sh
sudo panic-monitor --rotate-credential --system
sudo panic-monitor --reset-password --system
sudo panic-monitor --healthcheck
```

Without an installed service, `--reset-password` uses the direct identity-only
path. `--rotate-credential` instead reports that there is no deployment to
rotate.

## Cold startup

The unit has no fixed pre-start sleep. Iroh node creation retries at the
application layer up to three times with bounded 1- and 2-second delays, which
covers transient cold-network initialization without hiding permanent
configuration failures. Failure after the final attempt is fatal to that daemon
process and leaves the unit's bounded restart policy in control.

## Diagnostics and recovery

Activation/readiness failures include selected fields from `systemctl show`
and the last 40 journal entries. The installer translates common setup codes:

| Result | Meaning | Action |
|---|---|---|
| `243/CREDENTIALS` | Credential is unusable in this manager scope | Inspect the probe reason; explicitly rotate to machine-ID or repair the scoped credential setup |
| `218/CAPABILITIES` | Manager cannot apply a capability restriction | Confirm user/system scope and re-render |
| `226/NAMESPACE` | State path is absent or blocked by namespace setup | Verify printed config/data paths and permissions |
| exit `78` | Daemon identity, password, control socket, or configuration is unrecoverable | Correct configuration before restarting; systemd will not loop |

The unit has `RestartPreventExitStatus=78 243`. Control-socket bind failure is
fatal, preventing a process from appearing active without its management and
readiness endpoint.

## Binary upgrades

`install.sh` requires a matching entry in the release `checksums.txt`, verifies
the candidate SHA-256, runs `--version` and `--selftest` before replacement, and
stages it on the destination filesystem for an atomic rename. It never
re-renders the unit or changes `deployment.json`. Set
`PANIC_MONITOR_VERSION=vX.Y.Z` on the installer process to select an exact
published tag; `PANIC_MONITOR_BINDIR` selects the destination directory.

If the service was active, the installer restarts it and waits up to 30 seconds
for `--healthcheck`. Failure restores the retained old binary, restarts it, and
verifies recovery before returning an error. A service that was inactive before
the upgrade remains inactive.

## Sandbox directives

All modes use `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`,
`RestrictRealtime`, a private manager-created runtime directory, explicit
`ReadWritePaths`, resource limits, and a bounded restart policy. System mode
additionally applies `ProtectHome`, kernel/control group protection,
address-family restrictions, SUID/SGID restrictions, native system-call
architecture, and the `@system-service` call filter. The address-family
allowlist includes `AF_NETLINK`, which Iroh uses to enumerate local interfaces.
These privileged directives are omitted from user units.

Paths and environment assignments are rendered with systemd quoting, path
escaping, and literal-percent handling, including paths containing spaces or
`%`.

## Uninstall

```sh
panic-monitor --uninstall-service
sudo panic-monitor --uninstall-service --system
```

Uninstall reports stop/disable/reload failures and removes only the unit and
`deployment.json`. Identity, monitoring state, and encrypted credentials remain
available for recovery or reinstall.
