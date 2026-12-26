# Curated Windows application updates — Microsoft Edge Stable x64

Prompt 29 (tracker #38) adds the first trusted third-party Windows application
patch adapter. It intentionally supports **one** narrow application path rather
than general WinGet or desktop-software distribution:

- **Application:** Microsoft Edge Stable, 64-bit (`x64`).
- **Installer/context:** machine-wide Microsoft Edge Enterprise MSI
  (`MicrosoftEdgeEnterpriseX64.msi`), stable channel.
- **Supported OS:** Windows x64.
- **Not supported:** per-user Edge installs, Beta/Dev/Canary channels, ARM64,
  Windows Servers without the supported machine Edge install, general WinGet
  packages, arbitrary installer URLs/scripts/arguments, silent process
  termination, and automated rollback.

Microsoft Edge was selected because it is already detected on the Windows 11
lab host by the existing application/vulnerability pipeline, ships a
vendor-supported enterprise MSI with Authenticode signing, and Microsoft
publishes exact versioned MSI metadata (URL, SHA-256, size, release date,
CVEs) from its official Edge Enterprise update API. Chrome was evaluated as
the alternative, but Edge was present and verifiable on the live lab endpoint
and has a deterministic Microsoft-published Enterprise MSI metadata source.

## Vendor verification and provenance

Verified December 26, 2026 against official Microsoft sources:

- Official Enterprise metadata API:
  `https://edgeupdates.microsoft.com/api/products?view=enterprise`
  (stable x64 release **159.0.4402.78**, published `2026-12-21T17:55:00Z`,
  artifact URL
  `https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/ebc5f4e8-0890-4f7a-9c48-c2bc1da1507f/MicrosoftEdgeEnterpriseX64.msi`,
  SHA-256 `6790c7b0e428dae4900a1d140a5385f780217386eecf3afa1f5ae34a46adbd26`,
  size `295714816` bytes, vendor severity `Important` → normalized `high`,
  CVEs `CVE-2027-1080`, `CVE-2027-1082`).
- Release notes:
  `https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-stable-channel`
  (Stable 159.0.4402.78, December 21, 2026).
- Enterprise rollback documentation:
  `https://learn.microsoft.com/en-us/deployedge/edge-learnmore-rollback`
  (manual MSI rollback requires disabling Edge Update and
  `ALLOWDOWNGRADE=1`; documented as manual recovery only).
- Product download/licensing page:
  `https://www.microsoft.com/en-us/edge/business/download`.

No Edge installer binary is stored in this repository. The curated metadata
lives in `internal/vuln/winapps/edge_catalog.json` with schema version 1; the
catalog is validated at load time (HTTPS host/path shape, exact SHA-256, size,
version, channel, architecture, signer, CVEs). The release is only accepted
while its publication date is within 60 days (`MaxReleaseAge`); older metadata
is reported stale and blocked instead of treated as a current target.

## Architecture and safety behavior

- **Shared typed catalog (`internal/vuln/winapps`)** — exact app/channel/
  architecture/version identity, URL validation (only
  `msedge.sf.dl.delivery.mp.microsoft.com` HTTPS artifact path), SHA-256,
  Authenticode signer expectations, numeric version comparison, and update
  snapshot enrichment/validation. No URL or installer arguments travel over
  the wire; the agent resolves the release from its embedded allowlist and the
  server validates the same release identity before preview and confirmation.
- **Read-only detection** — `inventory.DetectEdge` runs a fixed PowerShell
  probe (no downloads, installs, policy changes, or process termination) that
  reads installed Edge path/version/publisher, channel, machine vs per-user
  scope, running `msedge.exe` processes, and binary Authenticode validity. Full
  Windows assessments also emit a `windows_app`/`edge_enterprise` observation
  snapshot with the installed version, so already-current endpoints report
  `fresh_complete` with zero offered candidates and independent verification
  can prove the installed version.
- **Catalog/read model** — provider `windows_app`, source `edge_enterprise`,
  update identity `microsoft-edge:stable:x64`, revision/target
  `159.0.4402.78`, product `Microsoft Edge`, vendor `Microsoft Corporation`,
  CVEs/severity from the vendor metadata (optionally augmented by validated
  remediation findings for the exact product/target version), kind `app`.
  Unknown/unallowlisted agent targets fail closed (`app_release_not_allowlisted`);
  unsupported channel/arch/scope or missing Edge is an explicit `unsupported`
  source.
- **Capability and UI** — `PatchCapability.application_adapters` advertises the
  curated Edge adapter independently of Windows Update freshness, with separate
  adapter-tool, Microsoft download source, and metadata freshness checks plus
  a stable blocked reason. Fleet and Endpoint detail show supported vs
  blocked/unknown adapter states; Updates observations and detail show
  `adapter_supported`/`adapter_blocked_reason` and mark ineligible when the
  adapter is unknown/blocked. Deployment preview confirms the exact
  app/channel/architecture/version and blocks stale metadata, unsupported
  capability, running app, or missing privilege.
- **Execution adapter (`internal/vuln/agent/patch_edge.go`)** — validates the
  typed identity and catalog release; requires the protected Windows SYSTEM
  service and administrator/SYSTEM privilege; refuses running Edge (no silent
  termination); downloads the exact vendor MSI over HTTPS with redirects
  refused, exact Content-Length/size and SHA-256 verification, to a new file in
  the protected `C:\ProgramData\clanker-guard\installer-cache` directory
  (ACL-restricted to SYSTEM/Administrators by managed service install);
  verifies Authenticode `Valid` and signer organization/CN Microsoft
  Corporation; revalidates authorization window and live capability immediately
  before install; runs the fixed command
  `msiexec.exe /i <verified-msi> /qn /norestart` with no `ALLOWDOWNGRADE`,
  no user-supplied args, no scripts; observes before/after installed version
  and binary signature/publisher health; removes the temporary MSI on every
  path; treats `3010`/`1641` as restart-required success, other non-zero codes
  as failed; no-op if already at the target; refuses downgrade if the installed
  version is newer than the catalog target.
- **Same workflow and receipts** — preview → immutable manifest digest →
  admin confirmation → patchops operation/attempt → agent result journaling →
  independent post-change assessment → verification receipt with scope
  `applications`. The manifest operation is verified only when the independent
  report proves Microsoft Edge installed at the target version (either app
  inventory package or the read-only `windows_app` detection snapshot).
- **Recovery limitation** — automated rollback is explicitly unsupported
  (`invalid_patch_state` with manager `edge_enterprise`). Documented recovery is
  VM snapshot restore or Microsoft's manual Enterprise MSI rollback procedure
  under change control (which can expose users to known security issues and may
  require Edge Sync for profile data). No fake rollback command or claim is
  produced.

## Live supervised trial (December 26, 2026)

Performed on the existing snapshot-backed lab VM `Windows11ClankerTest`
(Windows 11 23H2 build `10.22631.6199`, agent `AGT-8e8521bc3010`) against the
isolated temporary lab server; no production/Docker4 changes. To create a real
upgrade fixture, the official Microsoft Enterprise MSI for Edge
`159.0.4402.55` (SHA-256
`9c8bfc0a2b32eb8843732d334fae4de72fb6801b5e0f8d45461d4a6244a2ab9c`) was
installed as SYSTEM test setup with `msiexec /i ... /qn /norestart
ALLOWDOWNGRADE=1`; the adapter itself never uses `ALLOWDOWNGRADE`.

1. **Read-only detection/catalog:** update refresh (`TASK-8c499755a03c`) produced
   a `windows_app`/`edge_enterprise` `fresh_complete` observation for Edge
   `159.0.4402.55` offered `159.0.4402.78`, with vendor CVEs
   `CVE-2027-1080`/`CVE-2027-1082`, severity `high`, and adapter capability
   `ready: true` (signed lab agent build `2be9d29e…`).
2. **Running-app failure (safe, no installer):** with 19 `msedge.exe` processes
   running, confirmed operation `POP-c59a0adc4d24f39a` / attempt
   `PAT-671a060ce140ea7a` / task `TASK-ee62fc701ca156b5` failed in `preflight`
   with “Microsoft Edge is running; close all Edge browser processes before
   applying the update (silent app termination is not authorized)”. Edge stayed
   at `159.0.4402.55`; no download or `msiexec` invocation occurred.
3. **Live upgrade:** after closing Edge, confirmed operation
   `POP-217a8e61809b6eca` / attempt `PAT-11544e5311765dea` / task
   `TASK-77cb270fac153356` (campaign `CAMP-207122cbd3c8a001`) completed
   `done`/healthy at `2026-12-26T15:02:38Z`: before `159.0.4402.55`, after
   `159.0.4402.78`, `change_state=installed`; adapter downloaded the exact
   295,714,816-byte MSI to protected cache, verified SHA-256 and Authenticode
   signer `CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond,
   S=Washington, C=US`, ran fixed `msiexec /i <msi> /qn /norestart`, and
   removed the temporary file (cache file count 0 afterward; Edge binary
   signature remained Valid).
4. **Independent verification:** post-change scan
   `SCAN-20261226T151452Z-d8992871` (task `TASK-a48102d6d69e`) reported Edge
   `159.0.4402.78` via the read-only detection snapshot; operation settled
   `verified` with receipt `VR-33d7e4642e33e3a5` (`outcome=verified`,
   `evidence_scope=applications`) at `2026-12-26T15:17:34Z`, attempt outcome
   `changed`. Final lab agent build after the inventory hardening was `ed2d083e…`; the
   verification scan ran on `b1676f30…`, and the install task ran on
   `2be9d29e…` (all signed lab builds; subsequent changes were observation,
   inventory-parser, and encoding fixes only).
5. **Already-current no-op:** update refresh after the upgrade
   (`TASK-14f84af717a0`) reported `windows_app` source `fresh_complete` with
   `candidate_count=0`; no Edge catalog item was offered/deployable and no
   installer ran. The adapter's idempotent already-current no-op is also
   covered by `TestEdgeCuratedAdapterAlreadyCurrentNoop`.
6. **Recovery limitation:** live rollback request on the verified operation was
   rejected `409 invalid_patch_state`: “automated rollback is not supported for
   manager \`edge_enterprise\`; use the documented recovery path”.

This is a live supervised lab proof on one available Windows 11 endpoint, not
a claim of broad Windows application support or release qualification.
Unrelated NVD application-CVE coverage remains incomplete because NVD data is
not synchronized in the lab agent cache; the Edge update evidence and receipt
are complete and independent of that scope. The Edge adapter uses its dedicated
read-only detection probe. During live validation a generic Windows registry
inventory bug was also exposed and fixed (PowerShell function-scope output
dropping, UTF-8/base64 output framing, and a numeric `DisplayVersion` value
failing the whole array); a follow-up live rescan
(`SCAN-20261226T154101Z-9587d1bd`, final agent `ed2d083e…`) then reported 22
installed packages including `Microsoft Edge 159.0.4402.78`. That follow-up
scan reported an unrelated transient WUA PowerShell exit and incomplete
application-CVE scope; the earlier verification receipt above remains valid
for the Edge installed-version proof.

## Tests and limitations

Simulated/fake tests cover catalog validation, version/identity/signer checks,
detection parsing/snapshot states, server-side forged-release rejection,
preview/wire verification, adapter success/no-op/running/channel/arch/scope/
newer-version/expired-window/unsigned/tampered/redirect/checksum/wrong-signer/
missing-privilege/msiexec-failure/post-install-health/restart codes, and UI
supported vs blocked/unknown rendering. They are labeled simulated; the live
trial above is the only live Edge install proof. The curated catalog is pinned
to Edge 159.0.4402.78 as of December 26, 2026; refreshing it requires a reviewed
metadata update and a new signed release. Native Microsoft Edge Update remains
enabled; the adapter does not disable or alter Edge Update policies.
