# Linux APT and DNF adapter hardening

This document records the Prompt 13 work package (tracker #38 Linux OS patch
gate): harden APT and DNF preflight, exact version/architecture handling,
dependency preview, bounded execution and post-install health reporting. Live
Linux package installation remains for Prompt 14.

## Supported behavior and precise limitations

The native adapters support Debian/Ubuntu `apt` upgrades/rollbacks and
RHEL-family `dnf` upgrades/downgrades for an explicitly approved package,
exact target version, and optional architecture (`pkg:arch` / NEVRA suffix).
They use only fixed allowlisted executables and argv arrays; no shell is
invoked and no repository, key, hold, lock or policy is modified. Package
names, versions and architectures are validated before any command. Versions
are compared with the native Debian (`dpkg`) and RPM (`rpmvercmp`) semantics
from `internal/vuln/version`, including epochs, Debian revisions and RPM
epoch-version-release.

Preflight deliberately fails closed for:

- non-root execution or incompatible/blocked capability (`id -u` and the
  Prompt 11 capability check);
- an existing pending system restart (`/var/run/reboot-required`,
  `/run/reboot-required`, or injected probe) before another package change;
- active package-manager locks (nonblocking `flock` on the standard lock files;
  locks are never removed or killed);
- insufficient free disk space (<256 MiB on the package cache filesystem by
  default; injectable for tests);
- held APT packages (`apt-mark showhold`), APT pin/exclude candidate mismatch
  or `(none)` (`apt-cache policy`), and RPM exclude/version-lock configuration
  or dry-run output;
- unavailable exact candidate or wrong version/architecture returned by the
  native transaction simulation;
- repository signature/trust failures reported by apt/dnf;
- package removal, downgrade outside an approved rollback, or any other
  package change outside the approved package scope;
- authorization expiry/cancellation or capability becoming incompatible during
  preflight, rechecked immediately before the mutating command.

Apache APT simulation (`apt-get -s install [--only-upgrade] pkg=target`) is
parsed for the exact `Inst` target version/architecture and any `Remv`, `Purg`,
`Conf` or other `Inst` package changes. DNF simulation
(`dnf -y --assumeno upgrade|downgrade pkg-target[.arch]`) is parsed for the
exact target transaction and rejects removal, downgrade outside rollback,
excluded/versionlocked packages, signature errors and other package changes.
Because this work package has no separate "approve dependency diff" wire
field, **all** dependency changes outside the approved package are rejected;
an operator must feed the updated evidence/plan through a new preview and
authorization rather than silently accepting dependency churn. A future
approval can extend the wire scope explicitly.

## Bounded execution and result evidence

- Every native command runs under a bounded context (`CommandTimeout`, default
  30 minutes for install, 10 minutes for preflight/dry-run) and checks context
  cancellation. A timeout during simulation or install is reported explicitly;
  it never proceeds to a mutating command after a failed preflight/timeout.
- Immediately before the mutating install the adapter revalidates the current
  time against the attempt authorization window and, when configured,
  recomputes the endpoint capability (service/privilege/source/freshness).
  Failed revalidation returns `stage=authorization` with no mutating command.
- `patchwire.Result` now records additive audit fields: `changed`,
  `change_state` (`noop`, `installed`, `installed_unhealthy`, `partial`,
  `uncertain`, `failed`), `dependency_changes`, and per-command `commands`
  entries (`phase`, fixed command, `ok`, error and bounded output).
- Before/after versions are always queried; a package that changed but did not
  reach the target or whose installer returned an error is reported as
  `partial`, an unreadable post-state as `uncertain`, and an unchanged failure
  as `failed`. Already-current/already-satisfied targets return `noop` /
  `already_applied` without invoking the package manager.
- Post-install health is checked with the native package database: Debian
  `dpkg-query -W -f=${Status}` plus `dpkg --audit`, and DNF/RPM `dnf -q check`.
  Broken/half-configured/dependency-problem states return
  `change_state=installed_unhealthy`, `healthy=false`, retaining the observed
  after version for diagnosis instead of claiming success.
- Reboot needs are reported when the operation advertises restart requirement
  or the host reports a new pending-restart marker after installation; the
  result remains `done`/healthy with `restart_pending=true` and
  `reboot_required=true` for the server's reboot-required/verification flow.
  Service-level restart orchestration and real service health remain platform
  follow-up work; the health checks here cover native packaging/dependency
  consistency without restarting services.
- Durable journal delivery, independent post-boot/assessment verification and
  rollback verification remain from Prompts 05–07 and are unchanged.

## Tests and local verification

`internal/vuln/agent/patch_linux_test.go` uses fake runners to cover APT and
RPM exact offered versions including epochs/revisions and architecture,
already-current no-ops, held/pin/exclude, unavailable source, lock, disk,
pending restart, dependency removal, unexpected dependency/downgrade,
simulation/install timeouts, version mismatch, apply failure, partial change,
unhealthy package status/dpkg audit/dnf check, reboot requirements, and expired
approval/capability revalidation with no mutating invocation. Existing
adapter/authorization tests were updated for the stricter simulation contract.

The native command sequences are simulated; no package was installed or
removed on the host during this work package. **Actual APT/DNF installation,
rollback, repository signature and service-health validation on disposable
Ubuntu/Debian and Rocky/RHEL hosts remains PENDING/BLOCKED until Prompt 14.**
