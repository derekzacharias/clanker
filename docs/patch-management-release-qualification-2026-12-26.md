# Patch-focused release qualification (Prompt 31)

**Date:** 2026-12-26 UTC  
**Repository:** `derekzacharias/clanker`  
**Baseline merge:** `026fd946272123f11ae0320716a777ff441a3518`  
**Implementation branch:** `feat/finish-patch-management`  
**Server / agent version:** 0.16.5 / 0.5.1  
**Decision:** **PASS for the supported lab-scoped release candidate** with the
explicit open items recorded below. Production rollout and broad unattended
activation remain separate authorization decisions.

This is the acceptance record for the patch-management pivot: prompts 00–31,
the shared metric/reporting completion, isolated fleet simulation, live
snapshot-backed lab validation, migration/backup recovery, and the release gate
matrix. It does not claim support for platforms or third-party applications
that were not tested.

## Published support matrix for this candidate

| Combination | Adapter | Qualification status | Scope / limitation |
| Linux Debian 13 | APT (`debian`) | Live PASSED | Real install + independent package receipt + unchanged boot/no restart. |
| Linux Ubuntu 22.04 LTS | APT (`debian`) | Live PASSED | Safe preflight refusal then real gzip install + independent receipt; libexpat1 pair intentionally refused as out of scope. |
| Linux Rocky Linux 9 | DNF (`rhel`) | Live PASSED | Real gzip install + independent package receipt + unchanged boot/no restart. |
| RHEL 9 | DNF (`rhel`) | Not qualified | No RHEL 9 host/subscription in the available lab; Rocky 9 exercises the same DNF adapter. |
| Debian 12 | APT (`debian`) | Not qualified | No Debian 12 VM in lab inventory; Debian 13 is the supported APT row. |
| Ubuntu 24.04 LTS | APT (`debian`) | Not qualified | No Ubuntu 24.04 VM in lab inventory; Ubuntu 22.04 is the supported APT row. |
| Windows 11 | WUA + curated Edge app | Live PASSED (application); OS re-run no-op | Edge Stable x64 machine MSI 159.0.4402.55 → 159.0.4402.78 installed, signature Valid, independent application receipt. WUA refresh returned fresh_complete zero; Windows 11 Defender-definition live proof remains in the Prompt 14 evidence bundle. |
| Windows Server 2019 | WUA (`windows_update`) | Live PASSED | KB5139772 .NET cumulative installed via WUA, controlled reboot, changed boot marker, independent WUA-history receipt. |
| Windows Server 2022 | WUA (`windows_update`) | Live PASSED | KB5010475 .NET cumulative installed via WUA, controlled reboot, SYSTEM boot task restart, changed boot marker, independent WUA/build receipt. |
| Windows Server 2025 | WUA (`windows_update`) | Not qualified | Available in vCenter but not enrolled/patched in this run; not advertised as supported. |
| Other Windows third-party applications | Curated adapter | Not supported | Only Microsoft Edge Stable x64 machine Enterprise MSI is allowlisted; WinGet/per-user/Beta/Dev/Canary/ARM64/automated rollback are out of scope. |

## Automated gates

All commands were run from the repository root on Linux x86_64, 8 vCPU,
7.2 GiB RAM, Go 1.27.5, Node 22.22.0.

| Gate | Command | Result |
| --- | --- | --- |
| Formatting/static analysis | `gofmt -s -l cmd/clanker-guard-agent internal/vuln internal/securefile internal/secretbox` / `go vet ./...` | PASS (clean, vet exit 0). |
| Go full regression | `go test -count=1 -timeout=8m ./internal/vuln/... ./cmd/clanker-guard-agent` | PASS, all packages. |
| Race (changed/reporting/API selection) | `go test -race ./internal/vuln/patchmetrics ./internal/vuln/updates ./internal/vuln/patchops ./internal/vuln/remediate`; targeted API report/qualification/rollout/security selection | PASS. |
| Security analysis | `gosec -exclude=G104 -severity=medium -confidence=medium ./internal/vuln/... ./internal/securefile/... ./internal/secretbox/...` | PASS, 0 issues. |
| Docs/version consistency | `bash scripts/check-docs-consistency.sh` | PASS (server 0.16.5, agent 0.5.1). |
| Workflow governance | `bash scripts/workflows.test.sh` | PASS (3 checks). |
| Linux installer checks | `bash scripts/install-agent.test.sh` | PASS (9 checks). |
| Cross-builds | `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build .` and agent; Darwin arm64 server/agent | PASS. |
| Web typecheck/lint | `cd web && npm run lint` | PASS. |
| Web build | `cd web && npm run build` | PASS. |
| Web unit tests | `cd web && npx vitest run --maxWorkers=2` | PASS, 53 files / 231 tests. |
| Browser qualification/report suites | `cd web && npx playwright test --project=chromium e2e/reports.spec.ts` and `e2e/qualification.spec.ts` | PASS (11 report tests; usability walkthrough passed). |
| CI native Windows + three-browser matrix | GitHub Actions CI/Security workflows required by branch protection | Run on the final PR head; all required checks must be green before merge. Native Windows runs `scripts/install-agent.test.ps1` under both pwsh and Windows PowerShell plus Windows-package tests; Playwright runs Chromium, Firefox and WebKit. |

### 300-endpoint lifecycle simulation and latency

Command:
`go test ./internal/vuln/api -run TestPatchQualification300EndpointSimulation -count=1 -v`

Result: PASS. The isolated simulation covered 300 canonical endpoints, three
update candidates per host across varied fresh/stale/partial/unsupported/
unassessed states, 300 operations created through the real campaign path,
five paginated pages + cursor completion (exact 300 no duplicates), 30 failed
operations with the oldest failure retrievable outside the normal first page,
15 missed windows, 20 pending-reboot, 10 still-present, 15
needs-reconciliation, a paused campaign and an 80-row attention report. The
dashboard/report totals reconciled to 300 endpoints.

Measured one-sample p50/p95 at 300 endpoints on 8 vCPU/7.2 GiB (SQLite fixture
7.05 MB): operations list p50 4.7 ms / p95 11.3 ms; failed filter p50 2.3 ms /
p95 3.2 ms; campaigns p50 3.7 ms / p95 4.4 ms; endpoints needs-attention p50
36.0 ms / p95 45.3 ms; persisted compliance report p50 94.9 ms / p95 128.0 ms.
Every p95 is below the reference-fleet target of 2 s.

### 300 / 1,000 / 5,000 / 10,000 read-model scale harness

Commands used `TestReadModelScale` with `CLANKER_GUARD_LOAD_TEST=1` and sizes
300, 1,000, 5,000 and 10,000 (one sample each; hardware as above):

- 300 endpoints / 3,000 findings: ingest 254 ms, project 811 ms; API p95 overview 39.4 ms, assets 9.1 ms, vulnerabilities 9.3 ms, filtered page 7.8 ms, asset detail 4.1 ms, finding detail 1.7 ms.
- 1,000 / 10,000: ingest 768 ms, project 3,015 ms; overview 53.8 ms, assets 24.3 ms, vulnerabilities 17.1 ms, filtered page 13.7 ms, details 3.3/1.6 ms.
- 5,000 / 50,000: ingest 3,864 ms, project 19,322 ms; overview 144.1 ms, assets 101.1 ms, vulnerabilities 66.8 ms, filtered page 54.9 ms, details 3.8/1.5 ms.
- 10,000 / 100,000: ingest 7,949 ms, project 44,179 ms; overview 270.6 ms, assets 206.7 ms, vulnerabilities 143.4 ms, filtered page 118.4 ms, details 4.0/2.4 ms.

## Live supervised lab evidence

Isolated temporary Clanker Guard server on `192.168.20.77:18787` (SQLite
`~/clanker-qualification/intel.db`, lab token, managed execution enabled,
background jobs disabled), locally signed lab artifacts served at
`http://192.168.20.77:18788/` (SHA-256: Linux agent
`b1b2698b229b785613af19a0ef921bc2b1d1de76f701fab58ca136655724c`; Windows
agent `6fe82fa940437e432c6897aaaebac6b9536dfd21cd887152092ca12d9fb66abe`).
No Docker4 production server, production credentials, public release, external
ticket or notification recipient was touched. All lab VMs were reverted from
snapshot `pilot14-pre-20261226T033054Z` before enrollment (snapshot revert was
also exercised as recovery).

| Platform | Host / agent | Update | Attempt / task / campaign | Independent verification | Native post-state |
| --- | --- | --- | --- | --- | --- |
| Debian 13 | `debian13clanker` / `AGT-b017220bd025` | gzip `1.13-1` → `1.13-1+deb13u1` | `POP-3795889fc28e90c5` / `PAT-fda112ad58f49d27` / `TASK-bc5686f80ca74781` / `CAMP-3883fe90e57a6df0` | `VR-628a1deb17677d58` (`packages`, scan `SCAN-20261226T214446Z-ef2fbe8a`) | `dpkg --audit` clean, no reboot-required, service active, boot unchanged `36fa2d5d-079a-4f41-86f2-9d61baece0bc`. |
| Ubuntu 22.04 | `ubuntu2204clankertest` / `AGT-51c4681588a0` | Safe refusal: libexpat1 dry-run included libexpat1-dev outside approved scope (`POP-8dcf83261ebed42a`, `PAT-33acad5b2f75ec66`, failed at simulate, no mutation). Then gzip `1.10-4ubuntu4` → `1.10-4ubuntu4.2` (`POP-da1bb39af4968521`, `PAT-f901bcef6e89ede2`, `TASK-b2f5e5c83c08b662`, `CAMP-2c8fbb66fc9ef56d`). | Failed op + successful attempt | `VR-2bd220168bb8c2db` (`packages`, scan `SCAN-20261226T214615Z-f3a45e2b`) | libexpat1 remained `2.4.7-1` after refusal; gzip now `1.10-4ubuntu4.2`; boot unchanged, no reboot-required, service active. |
| Rocky 9 | `rocky9clanker` / `AGT-f8aac987c675` | gzip `1.12-1.el9` → `1.12-2.el9_8` | `POP-d384d5fc7db242e9` / `PAT-05a59630d1441128` / `TASK-d3435c6a8383e4bb` / `CAMP-06b9ddc854295bed` | `VR-1d822d3f3b808e65` (`packages`, scan `SCAN-20261226T214547Z-2f4f891a`) | gzip upgraded, boot unchanged `a9240e98-68de-4b69-bde0-fe87cac88a52`, service active. SELinux binary context correction was required for the lab's home-directory binary path (`bin_t`). |
| Windows Server 2019 | `Server2019Clanker` / `AGT-02fe172351e0` | KB5139772 .NET cumulative via WUA | `POP-11ad2908aa3f762a` / `PAT-8789183c03ae0e13` / `TASK-2c76749afc1dc7b8` / `CAMP-963b50b2d073bdb0`; staged `reboot_required`, controlled reboot. | `VR-3d8b488178b8c75d` (`windows_update_history`, scan `SCAN-20261226T215105Z-c307244c`, verification task `TASK-b5d1d7c8c058`) | WUA history install succeeded, `installed_update_details` wua_history install_succeeded, KB no longer missing; boot changed `WINBOOT-1dd945ef75271f4` → `WINBOOT-1dd95831ca7db40`; pending flags false; service task present. |
| Windows Server 2022 | `server2022clanker` / `AGT-5579f30ad730` | KB5010475 .NET cumulative via WUA | `POP-bace1fd4d5cb1e53` / `PAT-216bf71b2ad688aa` / `TASK-2dda0a2b8b96ffec` / `CAMP-24af7c0d821f3452`; staged `reboot_required`, controlled reboot; boot task auto-restarted. | `VR-2304b203e437e87e` (`windows_build`, scan `SCAN-20261226T215705Z-bb696480`, verification task `TASK-b51ea2ae1cc8`) | KB5010475 installed (WUA history succeeded, CBS/hotfix present, KB absent from missing and offered lists); boot changed `WINBOOT-1dd946190dc268d` → `WINBOOT-1dd9583f171bbc0`; pending flags false; service task present. |
| Windows 11 (curated app) | `windows11clankertest` / `AGT-5a285df9f015` | Microsoft Edge Stable x64 machine Enterprise MSI `159.0.4402.55` → `159.0.4402.78` | `POP-6a5fba4db4106f4b` / `PAT-be86879a479f5502` / `TASK-f15023923bd276d9` / `CAMP-867bca5c8da1179d` | `VR-45111834210e51c7` (`applications`, scan `SCAN-20261226T221025Z-65b30ebe`, verification task `TASK-db837c3af3d1`) | Edge binary version `159.0.4402.78`, Authenticode `Valid` signed by Microsoft Corporation; installer cache cleaned; boot unchanged `WINBOOT-1dd944eaf342160`; service task present. |

Additional live checks:

- The re-run discovered one live defect: on Windows Server 2019 without
  Microsoft Edge, the optional `windows_app` adapter's `unsupported` ("not
  installed") source was aggregated above the healthy WUA source, marking the
  whole endpoint unsupported and blocking OS compliance/patching. Fixed
  `aggregateSourceStatus` to ignore an optional application adapter's
  unsupported status when a fresh OS source is present, with module regression
  test `TestAggregateSourceStatusDoesNotLetOptionalAppUnsupportedPoisonFreshOSSource`
  and live re-refresh confirming `fresh_complete` for Server 2019.
- Scale evidence is also stored in
  [patch-management-qualification-scale-2026-12-26.txt](quality/patch-management-qualification-scale-2026-12-26.txt).

- Post-patch update refresh showed the patched gzip/KB/Edge targets no longer
  offered, demonstrating independent detection/no-op convergence.
- Rollback of verified Edge was refused (`409 invalid_patch_state`, automated
  rollback unsupported for `edge_enterprise`; documented manual/snapshot
  recovery). A Debian rollback request created an operation that then failed
  closed with `deployment manifest authorization expired before dispatch`
  without changing gzip; this also exercises late/expired authorization refusal.
- Auto-approval policy activation was refused live with
  `409 auto_approval_unverified`; policy holds, revision gates, blackout/missed
  windows and rollout ring promotion/hold are covered by the passing
  `TestPatchPolicy*` and `TestRolloutRings*` tests.
- Post-change Windows scans reported an incomplete NVD application-CVE scope
  (`installed applications were not evaluated because NVD CVE data is
  unavailable`); independent receipts were based on exact native WUA/version
  evidence, not CVE absences. This is disclosed rather than hidden.

## Security and failure-path isolation

Full passing suite plus targeted security tests cover:

- unapproved/expired window at claim and during execution:
  `TestReviewWindowAtClaim`, `TestWindowClosesDuringRunningInstallerRecordsOverrunAndReleasesCapacity`,
  `TestSchedulerExpiresQueuedTaskAndFreesCapacity`, `TestManagedApprovalRequiresFutureWindow`;
- tampered/expired/replayed manifest and payload:
  `TestDeploymentPreviewConfirmRolesIdempotencyTamperExpiryAndKillSwitch`,
  `TestAgentManifestBoundAuthorizationDigestTargetAndExpiry`,
  `TestDeploymentPreviewDirectLegacyRoutesCannotBypassManifestGateAndFindingFlowStillWorks`;
- lost/duplicate/wrong-attempt results:
  `TestLateResultAfterLeaseExpiryAcceptedExactlyOnce`,
  `TestReportReplayProtection`, `TestReplayRejectionReportsTheServerSequence`;
- role/CSRF isolation: `TestEveryRegisteredRouteHasExpectedPermission`,
  `TestAdminMutationsRequireAdminRole`, `TestCrossSiteStateChangeIsRefused`,
  `TestCrossSiteLogoutIsRefused`;
- safe rollback boundaries: `TestReviewRollbackAlreadyApplied`,
  `TestRollbackActualUpgradeVerifiesAndPreservesOriginal`,
  `TestRollbackRejectsInterveningUnknownAndFailedRecovery`;
- safe Linux preflight/dry-run boundary: live Ubuntu libexpat1 refusal plus
  `TestAptPreflightRejectsHeldPinnedUnavailableLockDiskPendingRestart`,
  `TestAptExpiredApprovalDuringPreflightBlocksMutation`,
  `TestRPMExpiredApprovalAndPreflightChecksBlockMutation`;
- Windows adapter identity/staged-restart tests and Edge tamper/signature tests.

No production Jobs/tasks, real external tickets, or webhook deliveries were
created during qualification: lab traffic used the temporary server; webhook
tests use loopback httptest receivers; production Docker4 was untouched.

## Migration, backup and restore

- `scripts/backup-intel.py` on the sanitized fixture database created
  `oldqual-20261226T221656Z.db` with mode 0600 and `PRAGMA integrity_check=ok`
  (281 runs, 1 receipt preserved).
- A fixture database generated by the pre-report baseline (`026fd94`) was
  opened by the new server: additive migration created
  `patch_report_snapshots`; 281 runs, 1 verification receipt, 302 operations
  and 3 policies were preserved; legacy `/api/reports`, `/api/assets/{host}`,
  `/api/fleet`, and new persisted report routes all returned 200.
- `TestPatchQualificationBackupRestorePreservesEvidenceAndLegacyRoutes` passed,
  verifying 0600 backup mode, restored operation/receipt reports, legacy routes
  and stored integration/config settings after reopening a fresh server.

## Usability walkthrough

`cd web && npx playwright test --project=chromium e2e/qualification.spec.ts`
passed with four logged observations:

- Identify urgent updates from the default dashboard (4 KPI cards): **0.928 s** (threshold 15 s).
- Reach a specific missing update in **2 view transitions** (Updates → detail drawer): **0.845 s**.
- Select an update and reach the immutable deployment preview in **3 short steps**: **2.074 s**.
- Find a failed/attention target from the dashboard Needs-attention KPI and open its endpoint detail: **1.068 s / 2 transitions**.

Representative external engineer observation is **not run**; this automated
walkthrough is recorded as the available usability evidence, with the human
study explicitly pending as a non-code follow-up. Light/dark, mobile overflow,
keyboard focus, max four KPI cards, compact default columns, optional
AI/ticketing-off behavior and axe checks are covered by the passing Vitest and
Playwright suites.

## Open items / release notes

1. **Human representative usability study pending** (automated walkthrough passed; recommended before broad rollout).
2. **Platform expansion**: Debian 12, Ubuntu 24.04, RHEL 9 and Server 2025 are outside this candidate's supported matrix; no support claim is made.
3. **Windows 11 OS update re-run**: this lab run refreshed fresh-complete zero and exercised the Windows 11 Edge application path; Windows 11 OS Defender-definition evidence remains the prior live pilot record on the same adapter (the OS adapter and Windows tests passed automated gates). Server 2019/2022 provided fresh live WUA/reboot validation.
4. **Curated Edge catalog**: pinned to 159.0.4402.78 with 60-day freshness; reviewed metadata refresh and signed agent release publication remain release operations, not automatic code changes.
5. **Native evidence coverage gap disclosed**: temp lab had no NVD API key/feed; Windows post-change scans disclosed incomplete application-CVE evaluation while exact WUA/Edge receipts verified the installed outcome.
6. **Detached server task signing** remains the recorded security gate from Prompt 23; existing authenticated transport + manifest/payload digest binding remains in force.
7. Close roadmap/issues #28–#38 after merge with this evidence matrix; do not imply support for untested platforms or applications.
