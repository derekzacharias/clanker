# Immutable deployment preview and authorized confirmation (Prompt 23)

## What this adds

The deployment preview turns a selection of offered updates and endpoints into
a read-only, immutable **manifest** before anything is allowed to run. Creating
a preview never creates a patch operation, campaign or agent task, and never
changes an update disposition, endpoint or assessment record.

A separate administrator-only confirmation accepts the manifest digest and the
exact maintenance window from the manifest. It re-resolves the stored selection
against current evidence, refuses any change with a field-level diff, atomically
reserves the preview, and translates the frozen eligible targets into the
existing `patchops` operation/campaign queue. There is no second execution
engine.

## Routes

| Route | Permission | Purpose |
| --- | --- | --- |
| `POST /api/patch/deployments/preview` | read (viewer/operator/admin) | Resolve a selection, compute exclusions/canaries/batches, persist a non-executable expiring preview and return the canonical manifest + digest. |
| `GET /api/patch/deployments/previews/{id}` | read | Return the stored immutable manifest, digest, expiry, confirmation state and committed deployment IDs if confirmed. |
| `POST /api/patch/deployments/previews/{id}/confirm` | administrator | Confirm with `manifest_digest`, explicit `window_start`/`window_end` (must match the manifest), optional `scheduled_for`/`reboot_policy`, and the authenticated actor. |
| `POST /api/patch/deployments/confirm` | administrator | Same confirmation with `preview_id` in the body. |

Confirmation is subject to the existing cookie CSRF guard: a cookie-authenticated
cross-site POST is rejected with `403 cross_site_request`. Viewer and operator
roles receive `403 approver_role_required` (and the route table rejects them
before the handler).

## Selection and manifest

Requests select updates with either `update_ids` or `update_filter`, and
endpoints with either `endpoint_ids` or `endpoint_filter` (combining IDs and a
filter on the same side is rejected as `invalid_selection`). `update_exclude_ids`
and `endpoint_exclude_ids` remove items. Filtered selections reuse the existing
update workbench filter and endpoint filter criteria/matcher; group filtering is
still rejected until Prompt 26.

The manifest is deterministic canonical JSON with a SHA-256 digest
(`sha256:<hex>`). It binds:

- preview ID, requester, requester role, creation time and expiry;
- the normalized selection criteria, selection mode, resolved selected update
  and endpoint IDs, and selection/update/endpoint snapshot versions;
- the current policy revision (patch policy + SLA policy);
- the proposed schedule defaults/overrides (UTC window, optional scheduled time,
  reboot policy, max concurrency, requested canary count, stop-on-failure, name);
- selected update metadata (revision, target version/build, KBs, architecture,
  CVEs if present, source, severity, classifications);
- selected endpoint snapshot facts (identity, lifecycle, connectivity, OS,
  capability readiness/digest, update source status, reboot pending);
- frozen eligible **targets** with exact endpoint/agent identity, update ID,
  revision, manager/kind/platform, package/name/architecture/KB/package target,
  installed baseline, offered version, source observation timestamp, effective
  disposition, restart impact, plan action/status/readiness, warnings and
  dependency/removal warnings;
- explicit **exclusions** (endpoint scope and target scope) with stable reason
  codes and detail;
- canary endpoint list, resolved canary count and shortfall message;
- ordered batches and per-target batch/canary assignment;
- summary counts and `exclusions_by_reason`.

Previews expire. `expires_in_minutes` may be 1–1440; the default is 30 minutes,
extended when needed to cover the proposed maintenance window end so a default
preview remains valid through its proposed window. If an explicit expiry is
shorter than the maintenance window, the preview is returned with
`maintenance_window_outlives_preview` blocker and confirmation rejects with
`409 window_exceeds_manifest_expiry`.

### Eligibility and exclusions

A target is eligible only when all of these hold at preview and confirmation
time:

1. The endpoint is an active, non-conflicted enrolled agent endpoint, online,
   with `managed_patching` explicitly enabled and a current agent record.
2. The exact offered observation exists for that endpoint, state `offered`, and
   its source snapshot is `fresh_complete`.
3. The effective scoped disposition is neither `held` nor `declined` (pending
   and approved decisions do not by themselves authorize deployment).
4. The update converts through the existing `patchplan` deterministic no-CVE /
   CVE path to a ready supported managed plan (Debian/Ubuntu apt, Rocky/RHEL
   dnf, Windows cumulative). A no-CVE update is valid.
5. The endpoint capability document is ready for that exact platform and native
   adapter (Prompt 11).
6. The target action ID has not already been claimed by an earlier target on
   the same endpoint in this manifest.

Stable exclusion reasons include endpoint-level reasons (`endpoint_revoked`,
`endpoint_decommissioned`, `endpoint_offline`, `endpoint_not_opted_in`,
`endpoint_identity_conflict`, `no_enrolled_agent`, `agent_record_missing`) and
target reasons (`not_offered`, `updates_unknown`, `source_stale`,
`source_partial`, `source_unsupported`, `source_unreachable`, `source_unknown`,
`update_excluded`, `update_hidden`, `update_superseded`, `update_installed`,
`disposition_held`, `disposition_declined`, `unsupported_target`,
`plan_not_ready`, capability reasons such as `old_agent_protocol`,
`missing_privilege`, `unsupported_os`, `unsupported_manager`, and
`duplicate_action_target`).

Dependency/removal note: the server preview does not run a package manager, so
it cannot invent a remote dependency graph. Targets carry `warnings`,
`dependency_warnings` and `removal_warnings` derived from the deterministic
plan. The manifest records that native adapter preflight (simulated by Prompt
13) runs immediately before mutation and rejects removal, downgrade outside
rollback, or out-of-scope dependency changes. This limitation is explicit
rather than reporting unverified dependencies as resolved.

## Revalidation, diff and confirmation

Confirmation:

1. Requires an authenticated administrator role, enabled managed execution kill
   switch, the stored manifest digest, and explicit `window_start`/`window_end`
   matching the frozen schedule exactly. A changed schedule returns
   `409 preview_stale` with a schedule diff. `scheduled_for`/`reboot_policy`
   overrides must also match the frozen values.
2. Verifies stored manifest integrity (`manifest_integrity_failed` on tamper) and
   rejects a wrong/tampered supplied digest (`409 manifest_digest_mismatch`).
3. Rejects expired previews (`preview_expired`), expired windows
   (`schedule_expired`), and windows outliving the manifest expiry
   (`window_exceeds_manifest_expiry`).
4. Re-checks the requester's active account and role; a demoted, disabled,
   deleted or inactive requester produces a `preview_stale` diff.
5. Re-runs the stored selection and manifest build against current catalog
   revisions, observations, dispositions, endpoint membership/connectivity,
   capability, policy revision and snapshot versions. Any difference returns
   `409 preview_stale` with `requires_fresh_preview: true` and a typed `diff`:
   requester/policy/snapshot flags and before/after values, selected endpoint
   and update ID additions/removals, added/removed targets, field-level target
   changes, added/removed exclusions, canary/batch changes and readable
   `changes` lines. No operations are created on a stale preview.
6. Atomically reserves the preview (`ready` → `confirming`) with a confirmation
   digest, so concurrent/replayed confirmations cannot create duplicate work.
   Repeated identical confirmation returns `200` with `idempotent: true` and the
   existing campaign/operation IDs. A different confirmation after confirmation
   returns `409 preview_already_confirmed`.
7. Creates awaiting operations through the existing `patchops.RequestOperation`,
   translates the frozen targets into an existing `patchops.CreateCampaign`
   (manifest-bound flag only, canaries/batches/concurrency/stop-on-failure
   preserved) and marks the preview `confirmed`. Failures cancel partial
   operations and release the reservation. A crash while `confirming` leaves a
   two-minute lease; a later confirmation cancels recorded operations and
   recovers the preview before retrying (`preview_confirmation_in_progress`
   within the lease).

Confirmation returns `preview_id`, `manifest_digest`, `deployment_id`,
`campaign_id`, `campaign_state`, committed `operation_ids`, window/reboot
attributes, canary count/shortfall, actor/time and `idempotent`.

## Legacy compatibility and fail-closed gates

Existing finding-derived flows still work: `/api/fix-verify/actions/{id}/operations`
creates awaiting operations and `/api/patch/operations/{id}/approve` or the old
campaign endpoints approve them with the same capability/opt-in/window gates.

Operations frozen from a deployment preview carry
`deployment_manifest_id`, `deployment_manifest_digest` and
`deployment_manifest_expires_at` in their plan. The legacy approve route and
legacy create-campaign route reject such operations with
`409 manifest_confirmation_required`; only the manifest confirmation path can
approve them. Retrying a manifest-bound operation is refused once the manifest
expires, and the scheduler refuses to queue an expired manifest. The scheduler
does not require CVE findings for a manifest-bound update-centric operation (a
no-CVE offered update is valid), while finding-derived operations keep the
existing open-finding guard.

## Cryptographic binding and remaining signing gate

Protected operation and authorization fields — operation/attempt/agent/asset
identity, platform/kind/manager, exact package/update/version/build/KB/
architecture/update revision, rollback/reboot flags, maintenance window, manifest
ID, manifest digest and manifest expiry — are canonicalized into a SHA-256
`payload_digest` on every wire authorization. The agent recomputes the digest
and rejects a tampered payload, a wrong endpoint, missing digest/expiry and an
expired manifest/window (`internal/vuln/patchwire/digest.go`,
`internal/vuln/agent/patch.go`). The manifest digest is verified server-side
before every confirmation and revalidation.

Full detached asymmetric signing of task payloads (a server task-signing key
with a separately pinned agent trust anchor) was not added in this work package:
the repository has no safe existing server task-signing key distribution
convention, and reusing release signing or agent secrets would be incorrect.
The current trust path is the existing authenticated agent transport plus the
immutable manifest digest, confirmation/revalidation and agent payload digest /
target / expiry checks. This is recorded as a **signing gate** for any future
deployment that requires independent offline verification of task payloads;
no arbitrary shell or unaudited execution path was added, and any unsupported
adapter remains blocked by the existing allowlist.

## Simulated evidence and limits

All tests use temporary SQLite stores and fake agents; no real host was patched.
The no-CVE end-to-end test confirms APT, DNF and Windows Update targets, claims
the queued tasks as fake agents, and verifies the exact wire identity and agent
validation; it does not install packages. Real Windows/Linux execution and
discovery validation remain BLOCKED pending the disposable lab hosts in Prompt
14. The `15-second` human usability trial belongs to the wizard/dashboard work,
not this API package.

## Tests and checks

- `go test ./internal/vuln/api -run TestDeploymentPreview` — includes:
  - 300-endpoint mixed eligible/held/stale/old-capability/offline/opt-out
    fixture with exact selected/eligible/excluded/target/exclusion counts,
    canary list, 55 deterministic batches, no-CVE target eligibility, read-only
    DB proof (zero operations/campaigns/tasks) and manifest digest;
  - filtered endpoint/update selection, snapshot drift rejection and membership
    change diff on confirmation;
  - viewer/operator confirmation refusal, qualified admin confirmation,
    idempotent replay, schedule/digest tamper, CSRF, requester-role change,
    disposition change, capability change, candidate revision change, policy
    revision change, preview expiry, schedule expiry and kill switch;
  - no-CVE APT/DNF/Windows preview → confirmation → fake agent task claim with
    exact target/architecture/KB/update revision and payload digest, expired/
    tampered/wrong-endpoint agent rejection, duplicate claim and repeated
    confirmation;
  - legacy manifest-bound approve/campaign bypass rejection and preserved
    finding-derived request/approve flow.
- `go test ./internal/vuln/agent -run TestManifestBoundAuthorizationDigestTargetAndExpiry`.
- `go vet ./...`, full `go test -count=1 ./internal/vuln/... ./cmd/clanker-guard-agent`,
  targeted race tests, docs consistency check, Windows/Darwin cross-builds and
  web lint/build/Vitest were run for this work package (see backlog row for
  results).

## Next dependency

Prompt 24 (review-and-deploy wizard) consumes this preview/confirm API. Prompt
25 adds the dedicated Deployments workspace. Group support remains Prompt 26;
recurring policies and unattended auto-dispatch remain later gated work.
