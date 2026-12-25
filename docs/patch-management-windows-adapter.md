# Windows Update execution, identity and reboot behavior

This document records the Prompt 12 work package (tracker #38 Windows OS patch
gate, prerequisite to Prompt 14): correct the Windows Update Agent (WUA)
execution path, bind approved update identity conservatively, and represent
staged updates with pending reboot honestly. Real Windows 11/Server validation
remains pending Prompt 14.

## Problem

The previous Windows adapter:

- assigned `IUpdateInstaller.RebootRequiredBehavior`, a property not listed in
  Microsoft's documented `IUpdateInstaller` interface;
- accepted `IInstallationResult.ResultCode` 2 **or** 3 (succeeded with errors)
  as success;
- selected the first search result matching a KB without checking hidden,
  superseded, ambiguous, wrong-build, or exact `UpdateID`/`RevisionNumber`
  identity;
- returned a bare `installed` string without inspecting download results,
  per-update download results or `HRESULT`s; and
- called `wusa.exe /uninstall` for rollback even when Windows Update reports an
  update as not uninstallable.

A staged cumulative update can return success and require a restart while the
reported build and `Get-HotFix` state are still unchanged. Treating that as
failed or verified (or as a no-op) is wrong; it is staged success awaiting
reboot verification.

## Implementation

### Documented WUA execution

`internal/vuln/agent/patch.go` now uses one fixed allowlisted PowerShell script
(`psWUAScript`) that reads all operation parameters from environment variables:
`CLANKER_GUARD_WUA_ACTION` (`install` or `uninstall`),
`CLANKER_GUARD_WUA_KB`, `CLANKER_GUARD_WUA_UPDATE_ID` and
`CLANKER_GUARD_WUA_REVISION`. No KB, UpdateID, revision, build or other
operation content is interpolated into PowerShell source; invalid KB/UpdateID/
build identities are rejected in Go before any command runs.

The script uses documented Windows Update Agent interfaces:

1. `Microsoft.Update.Session` with `CreateUpdateSearcher` and the configured
   default update service (so Windows Update/WSUS policy is respected; no
   source URL or server selection is overridden and no security setting is
   changed).
2. Search criteria `IsInstalled=0 and Type='Software'` for installation, or
   `IsInstalled=1 and Type='Software'` for removal. It evaluates all returned
   entries, not just the first one.
3. Exact identity matching: `Identity.UpdateID` plus `Identity.RevisionNumber`
   when supplied; otherwise a validated `KB` match. Multiple matches are
   rejected as ambiguous and require exact identity; hidden, superseded,
   not-offered, wrong-build-line, and uninstallable=false cases fail with
   explicit reasons. Already-present evidence is conservative: matching target
   build, installed KB, or WUA `IsInstalled=1` for the exact identity returns
   done/already-applied; absent proof of supersedence is not treated as success.
4. `IUpdateDownloader.Download()` is checked via `IDownloadResult.ResultCode`,
   `IDownloadResult.HResult`, `GetUpdateResult(0)`'s per-update
   `IUpdateDownloadResult.ResultCode` and `HResult`. Partial download
   (`ResultCode == 3`), failures, and error HRESULTs fail explicitly at stage
   `download`.
5. `IUpdateInstaller.Install()` (or `.Uninstall()`) is inspected via
   `IInstallationResult.ResultCode` and `HResult`, plus
   `IInstallationResult.RebootRequired` and `IUpdateInstaller.RebootRequired`.
   Only `ResultCode == 2` with a zero/empty HRESULT is success. Partial success
   (`3`), failed (`4`), aborted (`5`), missing results, or error HRESULTs fail
   explicitly at stage `install` with the observed result code/HRESULT in the
   note and structured result fields. The undocumented
   `RebootRequiredBehavior` assignment is gone.
6. Rollback uses `IUpdateInstaller.Uninstall()` only when WUA reports the
   update as uninstallable (`IsUninstallable`); otherwise it fails explicitly
   and does not promise or invoke WUSA uninstall.

### Staged success, reboot and verification

The adapter still runs existing preflight checks (installed build, KB presence,
pending-reboot/servicing state) and validates that a target build belongs to
the same Windows build line as the installed build before querying WUA. After
a successful operation it re-reads the build, KB state and servicing pending
reboot flags.

- If the target build or KB is now observed, the result is `done`/healthy
  (with `restart_pending` if a reboot is still required).
- If WUA reported success and `RebootRequired`/pending-reboot state is true but
  the build/KB has not changed yet, the result is `done`/healthy with
  `restart_pending=true`, `reboot_required=true`, `after_build` recording the
  still-observed build, and a note that the update is staged awaiting restart.
  It is **not** marked already-applied and does not claim the new build.
- If WUA reported success with no observable target/KB change and no pending
  restart, the operation fails verification rather than inventing success.

`patchwire.Result` now carries additive fields: `reboot_required`,
`prior_pending_reboot`, `update_id`, `revision_number`, `download_result_code`,
`download_hresult`, `install_result_code` and `install_hresult`; `Operation`
carries optional `update_id` and `revision_number`. These are persisted in the
existing result JSON (no schema migration in this prompt). The server's
`observeChangeOutcome` treats staged success with equal before/after builds as
`uncertain`, not `noop`, until independent post-boot verification proves the
change.

Existing attempt/window authorization remains authoritative: `RunPatchOperation`
validates authorization before any WUA call, records `window_overrun` if the
installer completes after the window, and `CanAutoReboot` still withholds an
automatic restart once the attempt window has ended. The durable agent outcome
queue and server lease reconciliation from Prompt 06 are unchanged.

### Compatibility and exact-identity migration

Older plans have a validated KB and target build; the adapter binds them only
when WUA returns one unambiguous offered match. Exact `UpdateID` plus
`RevisionNumber` is supported on the wire now and takes precedence when supplied.
Prompt 16's Windows Update discovery migration remains responsible for populating
exact update identity through the server and plan/patch operations; no DB column
or plan field is fabricated in this prompt. The new wire/result fields are
additive and tolerate older peers. The adapter still never executes arbitrary
commands, URLs or shell strings, and does not modify Windows Update policies,
sources, security settings or repository trust.

## Tests and evidence

`internal/vuln/agent/patch_windows_test.go` uses a fake PowerShell/WUA COM
runner to cover:

- successful offered exact `UpdateID+RevisionNumber` install using documented
  interfaces, with environment-passed parameters and no interpolation;
- multiple matching KBs (ambiguous), missing/not-offered, hidden and superseded
  updates rejected with explicit reasons;
- already-present target build, installed KB and WUA `already_installed`;
- wrong Windows build line rejected before WUA invocation;
- malformed/injected KB, UpdateID, missing identity and invalid target build
  rejected before any runner call;
- failed download, partial download, partial install, failed install, aborted
  install and success-with-error-HRESULT all explicit failures with
  stage/code/HRESULT;
- prior pending reboot plus required restart recorded as staged success and
  pending reboot, with valid authorized restart allowed and expired
  authorization withheld;
- rollback not-uninstallable explicit failure with no `wusa.exe`, and staged
  uninstall pending restart.

Existing `TestWindowsPatchValidatesKBAndUsesFixedUpdateAgentScript` and
`TestWindowsRollbackRemovesKB` were updated to the structured WUA contract and
assert `RebootRequiredBehavior` never appears and `wusa.exe` is never invoked.
`internal/vuln/api/patch_windows_staged_test.go` exercises end-to-end server
result delivery: a staged Windows result persists `reboot_required`, equal
before/after build, `reboot_required`/`restart_pending` evidence and attempt boot
marker; a pre-boot clean report does not verify it; reconnect with a changed
boot marker queues the post-boot verification scan; the fixed-build report
marks the operation verified with an attempt/boot-bound receipt.
`internal/vuln/patchops/windows_outcome_test.go` pins the staged `uncertain`
change outcome.

## Blockers and live validation

Simulated fake-COM tests and the controlled staged/post-boot server fixture are
the local evidence. Native Windows execution was not run in this Linux session
(no `pwsh`/Windows host), so **Windows 11 and Windows Server real WUA install,
uninstall, WSUS source behavior and reboot placement remain PENDING/BLOCKED
until Prompt 14**. Windows cross-build (`GOOS=windows`) and the existing
Windows CI workflow remain the compile/native gate; unsupported real-host cases
to record in Prompt 14 include WSUS-offered updates, superseded updates not
returned by search, staged updates needing two reboots, and non-uninstallable
cumulative updates.
