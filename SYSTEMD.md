# Systemd deployment

Panic Monitor v0.1.4 treats its unit, credential, deployment metadata, and
password-dependent identity state as one recoverable deployment. A successful
`systemctl start` is not enough: installation commits only after the daemon's
control socket answers `panic-monitor --healthcheck`.

## Scope and state

Run one of these ownership-consistent forms:

```sh
panic-monitor --install-service          # non-root user service
sudo panic-monitor --install-service     # root-owned system service
```

Root `--user` and non-root `--system` requests fail before files are staged.
The deployment context fixes the config, data, runtime, unit, executable, and
systemctl scope for the whole operation.

`deployment.json` is stored beside the identity in the config directory:

```json
{
  "schema_version": 1,
  "service_mode": "user",
  "credential_backend": "machine-id"
}
```

An upgrade from an older generated unit bootstraps this manifest from its
`--password-from` argument. `--install-service --force` preserves the recorded
backend unless `--password-from` explicitly requests a switch.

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

Common operations:

```sh
panic-monitor --rotate-credential
panic-monitor --rotate-credential --password-from machine-id
panic-monitor --reset-password
panic-monitor --install-service --force
panic-monitor --healthcheck
```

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
```

Uninstall reports stop/disable/reload failures and removes only the unit and
`deployment.json`. Identity, monitoring state, and encrypted credentials remain
available for recovery or reinstall.
