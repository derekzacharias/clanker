# Supervised platform patch pilot runbook and evidence matrix

This document is the Prompt 14 deliverable (tracker #38, P0 validation):
a repeatable supervised pilot runbook and platform/evidence matrix for real
Debian, Ubuntu, Rocky/RHEL and Windows patching.

**Live supervised pilot executed December 26, 2026 against the isolated lab
environment** (temporary server `192.168.20.77:18787` and unsigned-public /
lab-signed artifacts at `http://192.168.20.77:18788/`; no Docker4 production
deployment, production credentials or public release was changed). Complete
redacted evidence is in
`docs/quality/patch-management-pilot-evidence-2026-12-26.json` and validates
with `scripts/validate-patch-pilot-evidence.py`:
`evidence bundle valid: passed=6 blocked=3`.

Live results were collected on source commit `9e7e1b569e79b48ad3cc88337f670654f6c48d94` plus the fixes
listed below; signed lab agent artifacts used per row are recorded in the
evidence bundle (final Windows agent
`362406b3a0ef88bfbc6c7f0bb0ed2362f1b3de80c05910b95369a4f327b0325f`).
This is lab evidence, not a public release or broad-fleet proof.

## Current platform evidence matrix

Status values: `PASSED` (live evidence below), `FAILED` (live run failed) or
`BLOCKED` (not attempted / prerequisite unavailable).

| Candidate combination | Adapter | Live status | Live evidence / blocker |
| Debian 12 | APT (`debian`) | BLOCKED | No Debian 12 VM exists in the available vSphere lab inventory; only Debian 13 (`Debian13Clanker`) is available. |
| Debian 13 | APT (`debian`) | PASSED | `Debian13Clanker` (`192.168.65.11`), agent `AGT-9f6dfcdc2506`, privileged `systemd-system` service. Patched `gzip 1.13-1` → `1.13-1+deb13u1` (CVE-2026-41991/41992). Op `POP-dd956cdc5aa063c7`, attempt `PAT-1ef6c5d1cc4d1694`, task `TASK-7333af730cb8f7d0`; independent scan `SCAN-20261226T034823Z-cc7e312b` receipt `VR-1e172eb0a0cff8ba` (`packages`); boot `36fa2d5d-079a-4f41-86f2-9d61baece0bc` unchanged (no restart); `dpkg --audit` clean, no reboot-required, service active/running. |
| Ubuntu 22.04 LTS | APT (`debian`) | PASSED | `ubuntu2204clankertest` (`192.168.65.23`), agent `AGT-0bd37f196cbd`, `systemd-system` service. Patched `libexpat1 2.4.7-1ubuntu0.13` → `2.4.7-1ubuntu0.14`. Op `POP-0f507b509bf84a40`, attempt `PAT-b45aca798c4d8fc9`, task `TASK-fa05bf7a1e26a755`; scan `SCAN-20261226T034622Z-d76e10d7` receipt `VR-f14fbeee305633c5` (`packages`); boot `822762fb-42a0-40c7-86be-274c8b6c7c1f` unchanged; `dpkg --audit` clean, service active/running. |
| Ubuntu 24.04 LTS | APT (`debian`) | BLOCKED | No Ubuntu 24.04 VM exists in the available vSphere lab inventory; only Ubuntu 22.04 (`ubuntu2204clankertest`) is available. |
| Rocky Linux 9 | DNF (`rhel`) | PASSED | `Rocky9Clanker` (`192.168.65.20`), agent `AGT-4b07898396ff`, `systemd-system` service. `gzip` was first brought to base `1.12-1.el9` so configured repos offered a real update; patched `1.12-1.el9` → `1.12-2.el9_8`. Op `POP-8cfe5fd2ce9c0ab1`, attempt `PAT-f7ab6c6f40ac0d52`, task `TASK-f71f3cc992bf3485`; scan `SCAN-20261226T035543Z-55771132` receipt `VR-a3567de33b54f0f2` (`packages`); `dnf -q check` clean, service active/running; boot `a9240e98-68de-4b69-bde0-fe87cac88a52` unchanged. |
| RHEL 9 | DNF (`rhel`) | BLOCKED | No RHEL 9 host or Red Hat subscription is available in the lab; Rocky 9 exercised the same DNF adapter path. |
| Windows 11 | Windows Update (`windows`) | PASSED | `Windows11ClankerTest` (23H2 build `10.0.22631.6199`), agent `AGT-8e8521bc3010`, privileged `windows-system-task` service (`SYSTEM`). Installed Microsoft Defender definition update `KB2267602` (`UpdateID b984bd63-9bf7-425b-9b97-767fa66bb6cb`, rev 200) via WUA (`download_result=2`, `install_result=2`, `hresult=0x0`). Op `POP-c47ab3c73fc95f6a`, attempt `PAT-c9c4221e4e199a08`, task `TASK-d16f74cffad5d518`; post-change scan `SCAN-20261226T050446Z-c4624200` receipt `VR-78e2b02c882e3983` (`windows_update_history`); WUA installed-update search now matches exact update and WUA history shows install success; boot `WINBOOT-1dd93c3f3ccaf00` unchanged (no restart); service healthy. |
| Windows Server 2019 | Windows Update (`windows`) | PASSED | `Server2019Clanker` (build `10.0.17763.737`), agent `AGT-5901e0164c7e`, `windows-system-task` (`SYSTEM`). Installed .NET cumulative `KB5139772` (`UpdateID b583461d-6581-404c-a58d-bc240f5727c8`, rev 200); op `POP-7b4b47a867d573d2`, attempt `PAT-e3f1a5209f21dc36`, task `TASK-4be61d4d8502b609`. Staged install → `reboot_required` with pre-change boot `WINBOOT-1dd93d45adad9ff`; controlled restart at `2026-12-26T05:06:42Z` produced new boot `WINBOOT-1dd94f6e58be840`; independent post-boot scan `SCAN-20261226T051913Z-f7ff966d` (task `TASK-27e2b2d8ce4d`) produced receipt `VR-4679c6e388958a88` (`windows_update_history`); WUA installed-search/history confirm KB5139772; CBS/WU pending flags cleared; service healthy. |
| Windows Server 2022 | Windows Update (`windows`) | PASSED | `Server2022Clanker` (21H2 build `10.0.20348.587`), agent `AGT-f9f2ebd17352`, `windows-system-task` (`SYSTEM`). Installed .NET cumulative `KB5010475` (`UpdateID f79e3de9-b030-4984-a5ac-fcaa5dab7e8d`, rev 200); op `POP-65111535bcb76e54`, attempt `PAT-bd16772a3de260d3`, task `TASK-7f7e84de3dcceac2`. Staged install → `reboot_required` with pre-change boot `WINBOOT-1dd93d70c35504c`; controlled restart at `2026-12-26T05:19:36Z` (see exact timestamp in evidence JSON) auto-started the fixed SYSTEM boot task after 30s; new boot `WINBOOT-1dd94f8b2e2ef40`; server detected the changed boot, queued `TASK-45a3c6b69e26`, and scan `SCAN-20261226T052024Z-f51214b8` produced receipt `VR-20255433b4903bd3` (`windows_build`); Get-HotFix KB5010475 present, pending flags cleared, service healthy. |

Machine-readable live evidence bundle:
`docs/quality/patch-management-pilot-evidence-2026-12-26.json`.
Empty template remains at
`docs/quality/patch-management-pilot-evidence-template.json`.
Validate any completed bundle with:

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

## Live pilot environment and authorization

- **Authorization**: user explicitly authorized proceeding with the supervised
  lab pilot on snapshot-backed disposable lab VMs (`Yes, proceed now`).
- **Isolation**: temporary Clanker Guard server on `192.168.20.77:18787`
  (SQLite at `~/clanker-pilot14/intel.db`, lab token, managed patch execution
  explicitly enabled, background jobs disabled); no Docker4 production server,
  production credentials, public releases or GitHub issues were modified.
- **Snapshots**: vSphere snapshot `pilot14-pre-20261226T033054Z` was created on
  all eight lab VMs before changes. Snapshot revert was exercised on the three
  Windows VMs during defect remediation and clean re-enrollment; this is the
  documented recovery method for platforms where OS rollback is unavailable.
- **Artifacts**: locally built agent 0.5.1 binaries were signed with the
  workstation Ed25519 release key and served over HTTP with `SHA256SUMS` and
  `SHA256SUMS.sig`. Linux agents verified the signature and hash with
  `openssl pkeyutl -verify` + `sha256sum -c` during install; Windows agents
  pinned the signed release hashes in their install script. Final Windows
  `SHA256SUMS.sig` signature verification succeeded locally. These are lab
  artifacts, not a public signed release.
- **Authoritative update sources**: Debian/Ubuntu vendor APT repos, Rocky 9
  vendor DNF repos, and Microsoft Update / live Windows Update Agent; native
  signature verification remained enabled throughout.

## Live validation defects found and fixed

The live pilot discovered defects that fixture/fake-runner tests had not
exposed. All were fixed with regression coverage where testable:

1. **Windows live WUA target build** — live WUA updates inherited the installed
   build as `TargetBuild`; the planner then rejected a real offered cumulative
   update as already installed. Live WUA observations now leave `TargetBuild`
   unset; offline catalog metadata remains unchanged.
2. **Manifest-bound update verification** — update-centric manifest operations
   never settled because no remediation action row existed. Added independent
   post-change scan verification (`ManifestOperationsPendingVerification*`,
   `MarkManifestVerified`, `RecordManifestReceipt`) with exact package version,
   Windows build/KB, and WUA history matching.
3. **DNF dry-run table parsing** — DNF 9 printed transaction rows as
   space-separated columns (`gzip x86_64 1.12-2.el9_8 ...`); the parser missed
   them. Added space-column parsing and exact target validation.
4. **Windows capability source reachability** — `windows_update` had no known
   source hosts, so capability stayed blocked. Added Microsoft Update hosts.
5. **Windows SYSTEM headless PowerShell** — launching PowerShell from the
   managed SYSTEM task's `conhost --headless` console failed with
   `0xc0000142` (`STATUS_DLL_INIT_FAILED`). Adapter children are now launched
   detached with `CREATE_NO_WINDOW`/hidden window.
6. **Single-KB WUA JSON** — PowerShell collapsed a one-element KB array to a
   string, making the Go decoder report “unreadable output” after a successful
   install. Split WUA script now emits an array and the decoder accepts both.
7. **Definition-update post-install observation** — Defender definition updates
   are not listed by `Get-HotFix` and do not change the OS build. WUA outcome
   now re-searches `IsInstalled=1` for the exact update, and independent scan
   verification accepts exact-KB WUA history install success after the
   operation.
8. **Windows boot identity** — `NtQuerySystemInformation(SystemTimeOfDayInformation)`
   requires an exact 48-byte buffer (64 bytes returns
   `STATUS_INFO_LENGTH_MISMATCH`), and the scan package had a Unix-only boot-ID
   helper. Both now return `WINBOOT-<filetime>` on Windows; post-boot scans and
   receipts carry the changed marker.
9. **Revoked hostname collision** — after following the server's own
   revoke-and-reinstall guidance, deployment preview blocked the new active
   agent as a hostname collision with the revoked historical endpoint. Active
   collisions still block and legacy host routes remain ambiguous, but a
   revoked/decommissioned historical endpoint no longer blocks explicit active
   agent deployment.
10. **Managed Windows boot task** — Task Scheduler stored a quoted `Execute`
    path and ran the ONSTART action before/without retry, failing once with
    `0x80070003`. The task now stores the unquoted `conhost.exe` path and uses a
    30-second boot delay; Server 2022 auto-started and verified after reboot.
11. **Zero-package Windows scan** — a minimal Windows Server with no registry
    packages was rejected by the generic empty-inventory guard even though
    Windows servicing state was present. Windows state now satisfies the scan
    requirement.
12. **Windows report reconciliation latency** — full Windows scans produced
    2,873–4,537 NVD findings; per-finding remediation lookups without matching
    expression indexes held SQLite for minutes and stalled agent requests.
    Added additive expression indexes for lower-cased asset/logical lookups.

## Live scenario coverage and simulated-only evidence

Live exercised: real installs exactly once on six available platforms above;
changed-boot staged install and automatic service restart (Server 2022);
changed-boot verification with post-boot scan (Server 2019); no-reboot
definition update path (Windows 11); independent post-change verification
receipts on every PASSED row; preview staleness rejection (`409 preview_stale`)
and duplicate active target rejection (`409 operation_exists`) during live
control-plane races; snapshot revert/re-enrollment recovery on the Windows VMs.

Safety controls and fault scenarios that were not run live are covered by
existing fake-runner/fault-injection tests and are labeled simulated, not live:
no-op/already current, unavailable/wrong candidate, package-manager lock,
expired authorization window, disconnect/lost acknowledgement durable replay,
failed health check, and rollback-independent receipt logic. See
`internal/vuln/agent/patch_linux_test.go`,
`internal/vuln/agent/patch_windows_test.go`,
`internal/vuln/agent/patch_outcome_test.go`,
`cmd/clanker-guard-agent/patch_outcome_delivery_test.go`,
`internal/vuln/api/patchops_*_test.go` and
`internal/vuln/scan/scan_test.go`. The 300-endpoint campaign gate is also a
simulated load fixture only.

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

## Remaining blockers and follow-up

1. **Debian 12, Ubuntu 24.04 and RHEL 9** lack lab VMs/subscription hosts in
   the available inventory; their matrix rows stay BLOCKED. Add disposable
   snapshot-backed hosts if those combinations must be claimed.
2. **Live scenario gaps**: no-op, lock, expired-window, disconnect/lost-ack and
   failed-health scenarios remain simulated-only on real hosts; run them on
   disposable lab VMs (with snapshots) before making broader support claims.
3. **Native Windows artifact install path**: the lab Windows agent was installed
   with a hash-pinned signed-release equivalent rather than the published
   `install-agent.ps1` signature-verification path; validate that installer on a
   disposable Windows host before public release claims.
4. **Unrelated Windows scan completeness**: NVD CVE data was unavailable in the
   lab agent cache, so full Windows reports were marked incomplete for the
   installed-applications scope. Update evidence and receipts for the Windows
   update paths were complete and verified; refresh NVD/OSV feeds and confirm a
   fully complete Windows assessment before broad release claims.
5. **Detached server task signing and broader release qualification** remain
   separate gates (Prompt 31); this pilot is not a release readiness claim.

When additional lab hosts are available, execute the shared flow and scenarios
above, update `docs/quality/patch-management-pilot-evidence-2026-12-26.json` (or
a new dated bundle), validate it with
`scripts/validate-patch-pilot-evidence.py`, and only then change a matrix row
from BLOCKED to PASSED/FAILED. This prompt does not deploy to Docker4 or patch
the production fleet.
