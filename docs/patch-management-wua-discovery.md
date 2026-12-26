# Windows WUA available-update discovery

This document records the Prompt 16 work package (tracker #38, update catalog
Windows collector; prerequisites Prompts 12 and 15). It enriches the existing
read-only Windows Update Agent collector, feeds normalized update snapshots
through the Prompt 15 protocol, and adds stable exact update identity to the
Windows adapter path. Native Windows live collection remains pending Prompt 14
lab validation.

## Implementation

### Enriched read-only collector

`internal/vuln/inventory/windows_state.go` extends the existing read-only WUA
query instead of adding a divergent query:

- `windowsUpdateScript` searches `IsInstalled=0 and Type='Software'` through
  the configured `Microsoft.Update.Session` (honoring WSUS/Windows Update
  policy and administrator hidden/superseded states). It never calls
  Download/Install/Hide/Uninstall and never contacts an arbitrary URL.
- Each observation includes stable `UpdateID` and `RevisionNumber`, all KB
  identifiers, title, MSRC severity, classifications, reboot behavior, release
  / metadata date, installed/hidden/superseded flags, and the configured source
  label (`windows_update` or `wsus:<server>`). `windowsStateScript` also
  reports the configured source and product/build/architecture identity.
- Legacy shape is preserved: `WindowsState.MissingUpdates` contains only
  offered, non-hidden, non-superseded, non-installed updates (existing Windows
  finding detection/precedence is untouched); `WindowsState.ObservedUpdates`
  retains every observed state (offered/hidden/superseded/installed);
  `HiddenUpdates` remains populated; `UpdateSource`, `UpdateSourceKind`,
  `UpdateCollectedAt`, `UpdateLastError` and `LiveWUAOK` expose source/status
  evidence. New `model.WindowsUpdate` fields are additive.
- `ApplyOfflineCatalog` merges WSUSSCN2 candidates for assessment
  compatibility but records them separately in
  `WindowsState.OfflineCatalogUpdates` with source kind `offline_catalog` and
  does not claim live WUA success (`LiveWUAOK` stays false).

### Normalized snapshots and independent refresh

`UpdateSnapshotsFromWindowsState` converts the collector state into Prompt 15
`model.UpdateSnapshot`s:

- Live WUA success → `fresh_complete` snapshot sourced from the configured
  WSUS/vendor source, including all observed update states and multiple KBs;
  complete zero updates is an explicit fresh-complete zero.
- WUA unavailable/error/timeout → `unreachable` snapshot with reason (never
  zero missing).
- Offline catalog → a separate `offline_catalog` snapshot with `stale`
  status/freshness and a reason that offline applicability is not a deployable
  online target. Live and offline evidence never collapse into one deployable
  source.

`WindowsStateCollector.CollectUpdateSnapshots` runs the existing state and WUA
scripts only, with context timeout, and returns typed errors/status for
timeouts, unavailable source and unreadable output. The agent watcher handles
the Prompt 15 `update_refresh` task by calling this collector independently of
a vulnerability scan (`runUpdateRefreshTask`), building an
`update_refresh`-mode report carrying only update observations and delivering
it through the existing task-bound durable report/queue path. The server
derivation outbox applies the snapshots and intentionally skips remediation,
trend, absence and read-model assessment projection for `update_refresh`
reports; intelligence/report-history queries also exclude that mode so a
refresh can never resolve findings or appear as a clean assessment. Linux
refresh reports `unsupported` until Prompts 17–18 add native discovery.

`internal/vuln/scan` now includes Windows snapshots in normal assessment
reports when the enriched collector ran; older reports without typed
observations still map to `unknown` on the server (assessment-only).

### Optional CVE correlation and exact adapter identity

- Server derivation (`enrichWindowsUpdateObservations`) fills product/build/
  architecture context from report Windows state and maps CVEs only from
  validated MSRC advisory rows matched by product family, release derived from
  build, and architecture. Wrong-product, ARM-only or ambiguous associations
  do not map; unmapped/no-security/non-CVE updates keep unknown severity and
  empty CVEs.
- `patchplan.Input`/`Plan` carry `UpdateID` and `UpdateRevision`; the
  update-centric planner input sets them from the concrete candidate.
  `patchops.Operation.Wire()` projects the exact identity from the stored plan
  into `patchwire.Operation.UpdateID`/`RevisionNumber`.
- The Windows adapter searches by exact `UpdateID`+`RevisionNumber` when
  supplied (already in Prompt 12) and now also verifies the WUA result identity
  against the approved identity after download/install/uninstall; wrong or
  missing result identity fails `eligibility` before verification/restart.
  KB+target build remains only an unambiguous fallback when no exact identity
  was supplied; selection is never by title or missing historical KB alone.
- Update catalog rows preserve `kbs` (multiple identifiers), `product` and
  `build` alongside native identity; store migration is additive/idempotent.

## Tests and evidence

- `internal/vuln/inventory/windows_updates_test.go`: WUA fixture duplicate title
  different revision, multiple KBs, hidden/superseded states, no-KB feature
  update/unknown severity, live complete zero vs unavailable vs offline stale
  distinction, read-only collector seam (no download/install/hide), source
  precedence and timeout/unavailable errors.
- `internal/vuln/api/windows_updates_test.go`: report ingestion/catalog mapping
  for multiple KBs and product/build/arch context, MSRC CVE correlation
  (matching product maps two CVEs; wrong-product and ARM-only do not),
  no-CVE update preserved unknown severity, hidden/superseded state
  distinguishability, offline catalog stale/non-deployable source and endpoint
  aggregate status.
- `internal/vuln/agent/patch_win_adapter_test.go`: Prompt 12 WUA matrix
  (actually compiled on non-Windows after renaming from the accidental
  `_windows_test.go` suffix) plus exact UpdateID/revision mismatch result
  preflight failures.
- `cmd/clanker-guard-agent/update_refresh_test.go`: end-to-end independent
  update_refresh task collector → report delivery → endpoint update read API;
  refresh report is absent from assessment report history.
- Existing Windows assessment tests (Edge/cumulative precedence, false
  positive suites, `go test ./internal/vuln/...`) continue to pass.

All fixtures are simulated. Native Windows collector/regression execution and
live WUA/WSUS collection remain BLOCKED until Prompt 14 disposable Windows
hosts/native CI; no live collection or installation is claimed here.
