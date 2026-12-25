# Supervised platform patch pilot runbook and evidence matrix

This document is the Prompt 14 deliverable (tracker #38, P0 validation):
a repeatable supervised pilot runbook and platform/evidence matrix for real
Debian, Ubuntu, Rocky/RHEL and Windows patching. **No live host, disposable lab
VM or authorized test fleet was available in this coding session, so no live
patch was attempted and every live platform row below is BLOCKED.** Nothing in
this document is a claim of real installation or platform support. Existing
simulated tests are labeled separately and do not replace live evidence.

## Current platform evidence matrix

Status values: `PASSED` (live evidence below), `FAILED` (live run failed) or
`BLOCKED` (not attempted / prerequisite unavailable). No row has PASSED.

| Candidate combination | Adapter | Live status | Evidence / blocker |
| --- | --- | --- | --- |
| Debian 12 | APT (`debian`) | BLOCKED | No authorized disposable/snapshot-backed Debian 12 host, console recovery or lab credentials in session; live patch not attempted. |
| Debian 13 | APT (`debian`) | BLOCKED | No authorized disposable Debian 13 host in session. |
| Ubuntu 22.04 LTS | APT (`debian`) | BLOCKED | No authorized disposable Ubuntu 22.04 host in session. |
| Ubuntu 24.04 LTS | APT (`debian`) | BLOCKED | No authorized disposable Ubuntu 24.04 host in session. |
| Rocky Linux 9 | DNF (`rhel`) | BLOCKED | No authorized disposable Rocky 9 host in session. |
| RHEL 9 | DNF (`rhel`) | BLOCKED | No authorized RHEL 9 host/subscription lab in session. |
| Windows 11 | Windows Update (`windows`) | BLOCKED | No authorized disposable Windows 11 host with snapshot/console in session; native Windows CI is not an interactive install proof. |
| Windows Server 2019 | Windows Update (`windows`) | BLOCKED | No authorized disposable Server 2019 host in session. |
| Windows Server 2022 | Windows Update (`windows`) | BLOCKED | No authorized disposable Server 2022 host in session. |

Machine-readable status matrix and evidence schema:
`docs/quality/patch-management-pilot-evidence-template.json`.
Validate a completed bundle with:

```bash
python3 scripts/validate-patch-pilot-evidence.py <evidence.json>
```

The validator rejects a `PASSED` record unless it contains live evidence class,
an authorized disposable/snapshot host reference, console recovery, a signed
and hash-verified agent artifact, server/agent commits, privileged service
identity, unique enrollment/capability, trusted configured update source,
operation/attempt/run/receipt IDs, recorded commands/timestamps, native
before/after/health evidence and a recovery method. Simulated/fake-fault
evidence cannot become a live platform `PASSED` record.

## Prerequisites and safety controls

Before any live run, confirm and record all of the following in the evidence
bundle:

1. **Authorization**: explicit owner approval for the specific disposable or
   snapshot-backed lab hosts, including console/out-of-band recovery. Never
   use production hosts, Docker4 deployment, production credentials or the
   production fleet. Do not modify GitHub issues/releases or deploy server
   changes to production.
2. **Artifacts and identity**: record `server_commit`, `agent_commit`, agent
   version, release artifact SHA-256 and signature verification status (install
   via signed `install-agent.sh`/`install-agent.ps1` or equivalent verified
   binary). Use a fresh one-use enrollment token; record the unique agent ID
   and host binding. Endpoint identity must stay unchanged through service
   migration/opt-in.
3. **Isolated server**: run a temporary Clanker Guard server/store for the lab
   (temporary cache path, local or lab-only address, TLS if non-loopback).
   Enable managed patch execution explicitly (`--enable-managed-patch-execution`
   or lab config; never use production settings). Record server/agent
   versions and policy values. Default policy: manual reboot, bounded window,
   concurrency 1, no automatic retry, canary 1 unless a specific scenario says
   otherwise.
4. **Trusted update source**: record the configured native source (Ubuntu/Debian
   repository, Rocky/RHEL repo, WSUS or Microsoft Update); confirm signature
   verification is enabled and not bypassed. Never add an untrusted repo or
   disable security settings.
5. **Host snapshot/recovery**: take a VM snapshot or documented restore point
   and confirm console access before changing anything. Record the recovery
   method (including snapshot ID/name) in the evidence bundle.
6. **Explicit opt-in and privileged service**: on the host, run
   `clanker-guard-agent managed-patching enable --config <path>` and install the
   privileged service explicitly as root/administrator with
   `clanker-guard-agent service install --managed --config <path>`. Verify
   `clanker-guard-agent doctor` reports managed patching ready, service
   identity `systemd-system` / `windows-system-task` and privileged=true. Scan-only
   agents remain assessment-only.
7. **Redaction**: never record enrollment tokens, bearer/session tokens,
   passwords or full credentials in commands/logs/evidence. Replace with
   `<redacted>` and set `redaction_confirmed` only after review.

## Supervised run procedure per OS path

Run one scenario at a time on one host. Record timestamps, exact commands,
native output before/after, operation/attempt/run/receipt IDs, logs with
secrets redacted, and PASSED/FAILED/BLOCKED plus blocker text.

### Shared flow

1. Record baseline native evidence and server/agent state:
   - Server API `GET /api/health`, `GET /api/agents`, `GET /api/patch/status`
     (with the operator's own session/token supplied via environment, never
     embedded in evidence).
   - Enroll the host with a fresh single-use token, confirm explicit opt-in,
     privileged service install, `doctor` ready, and an initial assessment
     report with `boot_id` and update-source evidence.
2. Identify one low-impact update available from the trusted source and record
   exact package/KB, target version/build, installed version, and candidate
   preview. For Linux choose a low-impact package (for example a timezone or
   utility package with no kernel/glibc/reboot impact) and confirm
   `apt-cache policy <pkg>` / `dnf repoquery --qf '%{epoch}:%{version}-%{release}.%{arch}' <pkg>`.
   For Windows choose a currently offered cumulative security update from the
   configured source and record `UpdateID`/`RevisionNumber` when available.
3. Create/approve one managed operation with bounded window, concurrency 1,
   manual reboot and no automatic retry (use the Fix Plan UI or API:
   `POST /api/fix-verify/actions/{id}/operations`, then
   `POST /api/patch/operations/{id}/approve` with `window_start`,
   `window_end`, `reboot_policy`). Record operation ID and attempt ID.
4. Let the approved endpoint claim and execute. Capture `GET
   /api/patch/operations/{id}` and `/attempts`, agent logs (redacted), native
   pre/post evidence, and health check.
5. Queue/perform an independent post-change assessment scan; confirm a
   matching verification receipt exists (`GET /api/fix-verify/receipts`), with
   the expected attempt/task/sequence/boot provenance. For a staged/reboot
   update, confirm the operation stays `reboot_required` before the restart and
   only becomes verified after a changed boot marker plus fresh post-boot
   report. `HostBootID` now returns `WINBOOT-<filetime>` on Windows and the
   kernel boot UUID on Linux; confirm the marker changes across the restart.
6. Record recovery evidence: if a supported rollback is available and
   reversible, follow the approved rollback flow and record its independent
   verification receipt; otherwise restore the VM snapshot and record that
   tested recovery method. Do not claim rollback where the platform reports it
   unavailable.

### Native evidence commands

Linux (APT/Debian/Ubuntu):

```bash
dpkg-query -W -f='${Package} ${Version} ${Architecture} ${Status}\n' <package>
apt-cache policy <package>
apt-mark showhold
dpkg --audit
cat /proc/sys/kernel/random/boot_id
test -f /var/run/reboot-required && echo reboot-required || echo no-reboot-required
systemctl is-system-running || true
```

Linux (DNF/Rocky/RHEL):

```bash
rpm -q --qf '%{NAME} %{EVR}.%{ARCH}\n' <package>
dnf -q check
dnf repoquery --qf '%{epoch}:%{version}-%{release}.%{arch}' <package>
cat /proc/sys/kernel/random/boot_id
test -f /var/run/reboot-required && echo reboot-required || echo no-reboot-required
systemctl is-system-running || true
```

Windows (elevated PowerShell):

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' |
  Select-Object ProductName, DisplayVersion, CurrentBuild, UBR
Get-HotFix -Id KB<number> -ErrorAction SilentlyContinue
Get-CimInstance Win32_OperatingSystem | Select-Object LastBootUpTime, Version
Get-CimInstance Win32_Service | Where-Object { $_.Name -match 'wuauserv|TrustedInstaller' } |
  Select-Object Name, State, StartMode
```

Record the agent-reported `boot_id` before and after a controlled restart;
Windows may require a second restart for a staged cumulative update, so record
`reboot_required`/`restart_pending` across both boots.

### Scenario coverage

Live scenarios to execute on each available candidate host (record each row in
the evidence bundle):

1. Successful install/change exactly once with service healthy, scoped
   verification, receipt, and restart-pending cleared only after verified new
   boot.
2. No-op / already current (no mutating package-manager call, `already_applied`
   / `noop`, no false receipt).
3. Unavailable/wrong exact candidate from configured source (safe failure,
   no change).
4. Package-manager lock held (safe failure; lock owner unaffected).
5. Expired authorization window before claim/install (no execution/restart).
6. Disconnect / lost acknowledgement during install; durable result replay on
   reconnect; late result does not execute installer twice.
7. Failed post-install health check (reported unhealthy/uncertain, no false
   success).
8. Staged install requiring restart (pending reboot recorded; not verified
   until new boot + fresh evidence).
9. Recovery: approved rollback where supported with independent receipt, or
   documented snapshot/VM restore where reversal is unavailable/unsupported.
10. Lease expiry/reconciliation with late reconnect: no duplicate task
    execution; uncertain state reconciled independently.

### Fake-fault coverage already in the repository (simulated only)

These tests exercise logic with fake runners/stores and must be cited as
simulated evidence, never as live platform proof:

- APT/DNF preflight, exact version/architecture, lock/disk/held/pin/exclude,
  dependency rejection, timeout/partial/unhealthy/reboot:
  `internal/vuln/agent/patch_linux_test.go`.
- Windows WUA exact identity/offered/hidden/superseded/partial/staged/rollback
  and staged result/post-boot verification:
  `internal/vuln/agent/patch_windows_test.go`,
  `internal/vuln/api/patch_windows_staged_test.go`.
- Authorization windows, result durability/lost ack/lease recovery, safe
  rollback, canary batches, pagination and 300-endpoint simulated campaign
  scale: `internal/vuln/api/patchops_*_test.go`,
  `internal/vuln/agent/patch_outcome_test.go`,
  `cmd/clanker-guard-agent/patch_outcome_delivery_test.go`.
- 300-endpoint simulated campaign gate:
  `CLANKER_GUARD_CAMPAIGN_LOAD_TEST=1 CLANKER_GUARD_CAMPAIGN_SIZES=300 go test -run '^TestPatchCampaignScale$' ./internal/vuln/api`.
  It verifies simulated fixture creation and delivery logic only.

## Current blockers and next actions

1. **No authorized disposable/snapshot-backed lab hosts** for Debian 12/13,
   Ubuntu 22.04/24.04, Rocky/RHEL 9, Windows 11 or Windows Server 2019/2022
   were provided in this session. All live rows are therefore BLOCKED; do not
   mark a platform supported based on enrollment, fake runners or unit tests.
2. **No live Windows host/console or pwsh in this Linux workspace**. The
   Windows boot-marker implementation (`WINBOOT-<filetime>`) cross-builds but
   has not been exercised on a real Windows boot; native Windows CI and a
   disposable Windows lab host are required before claiming Windows live proof.
3. **Signed release artifact/lab server**: record the specific signed artifact
   used for each live run; local development builds are not release proof.
4. **Recovery method**: confirm the snapshot/console restore path on each lab
   host before starting; document any platform where rollback is unavailable.

When lab infrastructure is available, execute the shared flow and scenarios
above, fill `docs/quality/patch-management-pilot-evidence-template.json` with
redacted live records, validate it with
`scripts/validate-patch-pilot-evidence.py`, and only then change a matrix row
from BLOCKED to PASSED/FAILED. This prompt does not deploy to Docker4 or patch
the production fleet.
