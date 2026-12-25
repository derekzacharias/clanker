# Endpoint patch capability and managed service readiness

This document records the Prompt 11 work package (tracker #38 platform
prerequisite, P0): establish machine-level patch capability and a safe,
least-privilege agent service path for managed patching. It is a capability and
service-readiness change; real platform installation adapters and live
disposable-host validation remain for later prompts.

## Problem

An endpoint previously advertised only a boolean `managed_patching` opt-in.
The server treated that boolean as install eligibility, even when the watcher
was a Linux user unit, a root foreground process, or a Windows per-user logon
task/Startup shortcut that could not guarantee elevated unattended execution.
The patch status count therefore counted opt-in rather than actual readiness,
and there was no separate evidence for service identity, effective privilege,
native adapter availability, source reachability or update-data freshness.

## Capability contract

`internal/vuln/patchwire/capability.go` defines protocol version 1 and a
`patch_capability` document advertised by the agent on ordinary check-ins and
reprobed immediately before an install. Each check carries its own
`status`/`ok`, `reason` (when blocked or unknown) and `observed_at` timestamp:

- `service`: protected machine-level service identity (`systemd-system` or
  `windows-system-task`); user units, launchd, foreground, Windows logon tasks
  and Startup shortcuts are blocked.
- `privilege`: effective root/administrator privilege (`os.Geteuid() == 0` on
  Unix, elevated Windows token check via `golang.org/x/sys/windows`).
- `adapter_check`: supported platform/native manager pair and adapter version
  (`apt` on Debian/Ubuntu, `dnf` on RHEL-family, `windows_update` on Windows).
- `source_reachability`: bounded read-only probe of trusted native repository
  configuration/connectivity. The default probe dials the first configured
  native repository host with a 2-second timeout; it never downloads or
  modifies repository configuration.
- `update_data_freshness`: local package metadata age (`/var/lib/apt/lists`,
  `/var/cache/dnf`, Windows Update data store); metadata older than seven days
  is `stale_update_data`, missing metadata is `unavailable_update`.

The document also carries `protocol_version`, `service_identity`, `elevated`,
`platform`, `adapter`, `adapter_version`, `ready`, overall `blocked_reason` and
`observed_at`. Stable machine-readable blocked reasons are:
`agent_opt_out`, `old_agent_protocol`, `missing_privilege`,
`unsupported_os`, `unsupported_manager`, `stale_source`, `source_unreachable`,
`stale_update_data`, `unavailable_update`, `pending_conflict`,
`unknown_status`, `service_not_privileged`, `interactive_service` and the
server-side `patch_disabled_server` (with `endpoint_not_opted_in` preserved as
the existing API code for a plain opt-out request).

Old agents that omit `patch_capability` or advertise a lower protocol are
treated as assessment-only (`old_agent_protocol`) and still work for scans,
rescan requests and manual remediation guidance. A check-in from an old agent
clears stale capability storage, and heartbeat-only messages do not refresh or
fabricate capability evidence.

## Agent and server behavior

- `internal/vuln/agent/capability.go` builds the capability from injectable
  probes for tests and fixed native checks in production. `RunPatchOperation`
  accepts a `CapabilityProbe`; the watcher passes a probe that always re-runs
  immediately before an installer, rejecting missing, stale, blocked or
  platform/manager-mismatched capability before any command executes.
- `internal/vuln/fleet` adds the additive
  `agents.patch_capability_json` column (default empty) and stores the typed
  document with `Checkin`. The dashboard `/api/agents` view exposes
  `patch_capability`, `managed_patch_ready` and
  `managed_patch_blocked_reason`; Fleet renders a read-only Ready/Blocked column
  with the service identity or blocked reason.
- `/api/fix-verify/plan` and action detail expose `agent_patch_ready`,
  `agent_patch_blocked_reason` and `agent_patch_capability` alongside the
  compatibility `agent_managed_patching` (now true only when capability is
  ready). The Fix Plan UI shows the specific blocked label and does not offer
  automated patching for blocked endpoints, while keeping manual commands and
  rescan functional.
- `/api/patch/status` reports actual `participating_endpoints` (capability
  ready), separate `opted_in_endpoints` (raw opt-in count) and
  `blocked_endpoints` by reason. The automation panel shows eligible endpoints
  and blocked reason counts.
- Managed campaign creation, `CreateCampaign`, retry, queueing, scheduler
  sweep and claim all re-read the stored agent row and validate capability for
  the exact platform/manager. A server/agent disagreement (for example, the
  endpoint loses privilege or reports stale source after a campaign was created)
  fails closed and delivers no patch task. Capability is never cached across
  requests or treated as authorization by itself: existing attempt/window,
  admin approval, opt-in, revocation and campaign checks still apply.

## Privileged service path and protection

Scan-only installations keep the existing user service/ONLOGON/Startup
behavior. Nothing automatically converts or elevates an existing scan-only
agent. The privileged path is explicit and requires prior opt-in plus
`service install --managed` (or installer `--managed`/`-Managed`) as root or an
administrator; failure returns an actionable error and never silently falls
back to an unprivileged path.

### Linux

- `service install --managed` refuses non-root execution and writes the
  root-owned systemd **system** unit
  (`/etc/systemd/system/clanker-guard-agent.service`, mode `0644`,
  `WantedBy=multi-user.target`, `Restart=always`,
  `ExecStart=... watch --config ... --service-identity=systemd-system`).
  It never silently uses `systemctl --user`, and a simulated reboot/restart
  reads the persisted unit without requiring an interactive login.
- Before installing, it requires the config/token file and its directory to be
  owner-only (`0600`/`0700`), rejects an executable writable by group/others
  (setting `0755` when root), and creates/protects the patch outcome journal
  directory with `0700` (files remain atomically written `0600`). The unit
  contains only the executable/config paths and identity, never the enrollment
  token.
- A user service unit reports identity `systemd-user` and is not
  `managed_capable`; a user watcher cannot patch because its capability probe
  reports `missing_privilege` and preflight fails before any command.

### Windows

- `service install --managed` requires an elevated token and creates an
  `ONSTART` task running as `SYSTEM` with `/RL HIGHEST`, passing
  `--service-identity=windows-system-task`. It does not create a logon task or
  Startup shortcut when the protected task fails. The normal `ONLOGON` task and
  Startup fallback remain unprivileged and report identities
  `windows-logon-task`/`windows-startup`, which capability blocks even if a
  human later uses an elevated interactive session.
- Executable, config/token and patch outcome directory are restricted with
  locale-independent `icacls` `/inheritance:r` grants to SYSTEM and built-in
  Administrators. A failure to apply protection fails the managed install.
- Native Windows CI runs the Windows package tests. Locally in this Linux
  session, the Windows installer was cross-built and its service/agent paths
  were exercised with fake runners; actual Windows Task Scheduler/NTFS ACL
  startup remains BLOCKED for native Windows CI/disposable Windows host
  validation.

### Installer and onboarding instructions

`scripts/install-agent.sh` (`--managed`) and `scripts/install-agent.ps1`
(`-Managed`) add an explicit opt-in path. Both require root/elevated context,
reject `--no-service`/`--watch` combinations, and pass `--managed` to
`service install`; release signature verification and SHA-256 checks are
unchanged.

Recommended onboarding on a test device:

```bash
# 1. Install and enroll normally (scan-only), verify diagnostics.
clanker-guard-agent enroll --server https://guard.example --enroll-token TOKEN
clanker-guard-agent doctor
# 2. Explicit local opt-in.
clanker-guard-agent managed-patching enable --config <path>
# 3. Install the privileged service as root/administrator.
sudo clanker-guard-agent service install --managed --config <path>
clanker-guard-agent doctor   # expect managed patching: ready
```

On Windows use an elevated PowerShell and `service install --managed` (or the
installer `-Managed` switch). `managed-patching status` and `doctor` print
service identity, privilege, adapter, observed timestamp and blocked reason
without changing state. Scan-only agents remain functional if any managed check
is blocked.

### Credential/permissions migration and rollback

- The enrollment file format, agent ID/hostname binding, token and signed
  self-update trust path do not change. Moving to the managed service keeps the
  same config path and credential; no credential is embedded in the unit/task
  or logged.
- On Linux, back up the old user unit (`~/.config/systemd/user/...`) before the
  migration if desired, then disable/remove it with
  `systemctl --user disable --now clanker-guard-agent.service` to avoid two
  watchers contending for the lock. Roll back with
  `sudo clanker-guard-agent service uninstall --managed`, then
  `clanker-guard-agent service install` (user service) and optionally
  `managed-patching disable`. Restore the config file permissions/ownership
  from backup if needed.
- On Windows, roll back by removing the managed task with elevated
  `schtasks /Delete /TN clanker-guard-agent /F` (or
  `service uninstall --managed`), then `service install` for the ordinary
  logon service. The old credential remains valid; `icacls` grants can be
  restored from the pre-migration ACL backup (`icacls <path> /save`) if a
  different service account is required.
- Migration is additive at the database layer: old agent rows have an empty
  capability column and fail closed as assessment-only; old servers ignore the
  new JSON field/column. Rolling back the server code leaves the additive
  column in place and does not remove data or rewrite identities.

## Tests and verification

- `internal/vuln/patchwire/capability_test.go`: fail-closed eligibility and
  reason coverage for old protocol, missing privilege, platform/manager
  mismatch, user/logon identities, source/freshness failures, pending conflict
  and unknown status.
- `internal/vuln/agent/capability_test.go`: Linux user watcher blocked before
  runner; Linux system-managed path preflights and applies; unsupported
  platform visible; Windows logon/startup/foreground blocked; protected Windows
  machine task reports ready capability and applies; opt-out reason.
- `internal/vuln/service/managed_test.go`: unprivileged managed installs fail
  without fallback; Linux system unit contents, modes, journal protection and
  simulated post-reboot status; Windows SYSTEM task flags, ACLs, protected
  status; Startup fallback remains non-managed.
- `internal/vuln/api/patch_capability_test.go`: old agent assessment-only and
  scan-only scan request remains accepted; blocked/mismatch capability rejects
  campaigns with stable codes and no leaked operations; status/fleet signals;
  capability downgrade after campaign creation fails closed at claim.
- Web: `agents-fleet.test.tsx` verifies Ready/Blocked read-only capability
  rendering. Existing FixVerify tests cover managed UI gating; the new blocked
  labels are covered by the component change and build/lint checks.

Local verification is recorded in the Prompt 11 handoff: Linux/Go unit suites,
targeted race tests, docs consistency, web lint/build/Vitest, Windows
cross-build and installer script checks. Native Windows service/ACL startup and
live Windows/Linux package installation remain BLOCKED for disposable lab
execution (Prompt 14).
