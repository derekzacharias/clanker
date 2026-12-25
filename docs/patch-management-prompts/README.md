# Clanker Guard | DeepSeek 4.1 Flash implementation prompt backlog

December 25, 2026 · Reviewed application commit [de35de3b](https://github.com/derekzacharias/clanker/tree/de35de3b1d004fb6792ddadb792085c02e394c88) · Server 0.16.5 · Agent 0.5.1

This is the executable implementation backlog for the Action1 alignment plan. It contains **32 standalone coding prompts**. The numbered sequence is intentional: resolve safety, durable attempt identity and reliable execution, then build independent missing-update discovery, simplify the UI, implement authorized deployment orchestration, add reusable policy and qualify supported platforms. The priority issue IDs and version sequence retain the existing backlog and [roadmap #38](https://github.com/derekzacharias/clanker/issues/38). These are planning milestones, not release dates or proof of completion.

## How to use this with DeepSeek 4.1 Flash

1. Start at Prompt 00. Give the coding agent repository access and the current checkout. It must read applicable repository guidance and the entire selected prompt, including its context, concrete code locations, requirements and acceptance tests.
2. Use a fresh session for each prompt or explicitly reset its task scope. Copy the whole file (each repeats the shared product and safety context), or instruct it: `Read docs/patch-management-prompts/01-attempt-identity.md in full and implement only that prompt. Inspect the current checkout, run its tests, and report the required handoff.` Replace the path for each work package. This is designed to keep context focused on one reviewable result; no assumptions about a model-specific context limit are needed.
3. Use the prior work package's actual handoff and commit evidence as additional context. Check required tests and acceptance evidence before moving to its dependents. If a task is already implemented at the current commit, verify it and skip redundant code changes. Do not feed the AI the whole original backlog as a single instruction.
4. Complete one implementation branch/change at a time and review diff, tests, security boundaries, compatibility and migration. Do not close #28-38 just because the model writes a plan or claims success. Commit/review with the maintainer's normal workflow. Mark results using the platform/issue backlog; prompts describe work and remain reusable.
5. Prompts 00-14 are the first stabilization train. Prompts 15-22 are read-only/catalog/UI work which can proceed if real lab availability blocks 14, as long as no unproven patch execution or auto-policy is enabled. Prompts 23-25 must enforce manual safety and remain gated where execution is unproven. Prompts 27-29 must not activate unattended or new application support until their validation prerequisites pass. Prompt 31 is the final release gate. Explicitly record unavailable real platform tests as BLOCKED.

## Intended product and design

**Operator flow:** discover native available updates > prioritize by security risk > select updates and endpoints > preview exact authorized work > deploy > independently verify > report. Use Action1 as a functional benchmark for update approval, endpoint groups, recurring patch policies, update rings, history, and reports. Keep Clanker's own theme and vulnerability intelligence.

| Primary destination | Main operator task | Existing functionality to preserve |
| --- | --- | --- |
| Dashboard | Four actionable KPIs, compliance trend, priority updates, recent deployments | Trustworthy coverage and drill-downs; vulnerability diagnostics remain accessible |
| Endpoints | One list, onboarding, groups, updates/device and history | Assets + Fleet identity, enrollment, scan history, installed inventory, per-asset vulnerability trends |
| Updates | Missing update catalog, approval/hold, severity, affected endpoints, Review & deploy | Fix Plan, technical guidance, Findings and Exceptions |
| Deployments | Active, scheduled and historical campaigns, per-endpoint status, restart, verify, retry | Existing patchops, agent tasks, receipts, retries and safe rollback |
| Policies | Scoped reusable patch policies, calendars and rings | Existing global defaults; explicit approval, windows and kill switch |
| Reports | Patch compliance, overdue, reboot, failures, proof and exports | Existing assessment reports and legacy report links |

Administration is secondary. Keep optional existing ticketing, AI, issue automation and continuous improvement available under advanced settings and retain enabled integrations/configuration. No need for an AI model, external ticket provider, full scan, custom software repository or new infrastructure in the routine supported patch workflow. Do not implement RMM remote access, arbitrary scripts, commercial UI copying, Kubernetes/hosting rewrites, new CI provider, or generalized third-party installer unless explicitly scoped to a later independently approved work item.

**Non-negotiable quality characteristics**

- Catalog uses trustworthy configured vendor/native update evidence independent of findings; no-CVE updates remain visible. Unknown/stale/unassessed do not imply compliant. Endpoint identity is stable, not raw hostname alone.
- All execution reuses the existing structured patch engine, exact immutable target/attempt authorization and bounded windows; preflight, role/scope, opt-in, capability and source remain enforced on both ends. Reboot and retries require authorization. No false success, no repeated install due to lost acknowledgment, no rollback of a no-op, no scope expansion after preview.
- Deployment state and compliance use fresh attempt-specific evidence, health, post-boot proof where required, and durable receipts. Preserve historical data and exact complete counts across all pages/exports.
- UI uses Clanker's semantic design system, compact tables, one clear primary action, progressive disclosure and a single deployment wizard, with real data and clickable drill-downs. Legacy routes preserve bookmarks. Proposed usability targets: identify urgent updates within 15 seconds, reach missing update in two view transitions, reach preview in three short steps after selection. Explicit safety review is retained.
- real OS patch evidence on authorized disposable hosts is required before claiming support. Candidate Windows, Debian/Ubuntu and Rocky/RHEL combinations are tested individually; other platforms are unsupported for managed patching until verified. No production deployment is part of these prompts.

Reference: [Action1 update approval](https://www.action1.com/documentation/review-and-approve-updates/), [Linux patching](https://www.action1.com/patch-management/linux/), [endpoint groups](https://www.action1.com/documentation/endpoint-groups/), [patch automation](https://www.action1.com/documentation/create-patch-management-policy/), [update rings](https://www.action1.com/documentation/update-rings/), [automation history](https://www.action1.com/documentation/viewing-automation-history/), [built-in reports](https://www.action1.com/documentation/built-in-reports/). Use the official documentation for functional understanding; preserve original Clanker interface rather than reproducing another product.

## Prompt sequence

Each file is complete and copyable. Existing defects #28-37 are mapped to one primary prompt each. Roadmap tasks extend #38. Prompt numbers refer to execution order; cross-cutting risks may be discussed in more than one prompt, but scope boundaries define the implementation owner.

### 0.17 | Baseline, safety and real platform proof

| Prompt | Work package | Priority | Prerequisite prompts | Tracker |
| --- | --- | --- | --- | --- |
| [00](./00-baseline.md) | Reconcile the current repository and establish the validation baseline | P0 | None | Existing backlog and [#38](https://github.com/derekzacharias/clanker/issues/38) |
| [01](./01-attempt-identity.md) | Create immutable patch attempt identity and preserve execution history | P1 prerequisite | 00 | [#34](https://github.com/derekzacharias/clanker/issues/34) (P1-14) |
| [02](./02-approved-windows.md) | Enforce approved patch windows at every execution boundary | P0 | 00, 01 | [#28](https://github.com/derekzacharias/clanker/issues/28) (P0-5) |
| [03](./03-retry-window.md) | Schedule retries using an independently approved attempt window | P0 | 01, 02 | [#31](https://github.com/derekzacharias/clanker/issues/31) (P0-8) |
| [04](./04-transactional-receipts.md) | Make manual and managed verification receipts durable and transactional | P1 prerequisite | 01 | [#35](https://github.com/derekzacharias/clanker/issues/35) (P1-15) |
| [05](./05-post-install-verification.md) | Require fresh scoped post-install and post-reboot evidence | P0 | 01, 02, 04 | [#29](https://github.com/derekzacharias/clanker/issues/29) (P0-6) |
| [06](./06-result-recovery.md) | Persist patch outcomes and reconcile interrupted task leases | P1 | 01, 02, 03, 04, 05 | [#32](https://github.com/derekzacharias/clanker/issues/32) (P1-12) |
| [07](./07-safe-rollback.md) | Restrict rollback to a verified change and available recovery target | P0 | 01, 02, 03, 05, 06 | [#30](https://github.com/derekzacharias/clanker/issues/30) (P0-7) |
| [08](./08-distinct-canaries.md) | Select canaries by endpoint identity and gate later batches | P1 | 01, 02, 05, 06 | [#33](https://github.com/derekzacharias/clanker/issues/33) (P1-13) |
| [09](./09-operation-pagination.md) | Make operation and campaign lists complete, filterable and accurately counted | P1 | 01, 06 | [#36](https://github.com/derekzacharias/clanker/issues/36) (P1-16) |
| [10](./10-bulk-lookup.md) | Optimize bulk campaign creation without weakening endpoint eligibility | P1 | 01, 02, 09 | [#37](https://github.com/derekzacharias/clanker/issues/37) (P1-17) |
| [11](./11-endpoint-capability.md) | Establish machine-level patch capability and safe agent service readiness | P0 | 00, 02, 06 | [#38](https://github.com/derekzacharias/clanker/issues/38); platform validation prerequisite |
| [12](./12-windows-adapter.md) | Correct Windows Update execution, identity and reboot behavior | P0 | 02, 05, 06, 07, 11 | [#38](https://github.com/derekzacharias/clanker/issues/38); Windows OS patch gate |
| [13](./13-linux-adapters.md) | Harden APT and DNF patch preflight, exact version and health handling | P0 | 02, 05, 06, 07, 11 | [#38](https://github.com/derekzacharias/clanker/issues/38); Linux OS patch gate |
| [14](./14-supervised-platform-pilot.md) | Prove one real supervised patch and recovery on each candidate OS | P0 validation | 01, 02, 03, 04, 05, 06, 07, 08, 09, 10, 11, 12, 13 | [#38](https://github.com/derekzacharias/clanker/issues/38); move first platform proof ahead of fleet automation |

### 0.18 | Update catalog and operator experience

| Prompt | Work package | Priority | Prerequisite prompts | Tracker |
| --- | --- | --- | --- | --- |
| [15](./15-update-domain.md) | Build the normalized available-update domain, protocol and read model | P1 | 00, 01, 05, 09, 10, 11 | [#38](https://github.com/derekzacharias/clanker/issues/38); independent update catalog |
| [16](./16-wua-discovery.md) | Collect Windows applicable updates using stable WUA identity and source evidence | P1 | 12, 15 | [#38](https://github.com/derekzacharias/clanker/issues/38); update catalog Windows collector |
| [17](./17-apt-discovery.md) | Discover applicable Debian and Ubuntu repository updates | P1 | 13, 15 | [#38](https://github.com/derekzacharias/clanker/issues/38); Linux APT update discovery |
| [18](./18-dnf-discovery.md) | Discover applicable Rocky and RHEL repository updates | P1 | 13, 15 | [#38](https://github.com/derekzacharias/clanker/issues/38); RPM/DNF update discovery |
| [19](./19-unified-endpoint-api.md) | Unify endpoint inventory and patch readiness in a canonical read API | P1 | 09, 10, 11, 15 | [#38](https://github.com/derekzacharias/clanker/issues/38); endpoint inventory consolidation |
| [20](./20-updates-workbench.md) | Build the central Updates workspace and scoped update disposition | P1 | 15, 16, 17, 18, 19 | [#38](https://github.com/derekzacharias/clanker/issues/38); first-class update and approval workspace |
| [21](./21-endpoints-workspace.md) | Replace overlapping Assets and Fleet views with one Endpoints workspace | P1 | 19, 20 | [#38](https://github.com/derekzacharias/clanker/issues/38); unified endpoints frontend |
| [22](./22-patch-dashboard.md) | Create a minimal operational patch dashboard and shared metric definitions | P1 | 09, 15, 19, 20, 21 | [#38](https://github.com/derekzacharias/clanker/issues/38); product UX alignment |
| [23](./23-deployment-preview-api.md) | Build an immutable, read-only deployment preview and authorized confirmation | P1 | 01, 02, 03, 04, 05, 06, 07, 08, 09, 10, 11, 15, 16, 17, 18, 19, 20 | [#38](https://github.com/derekzacharias/clanker/issues/38); controlled update-centric execution |
| [24](./24-deployment-wizard.md) | Implement one reusable review-and-deploy wizard | P1 | 20, 21, 23 | [#38](https://github.com/derekzacharias/clanker/issues/38); streamlined deployment workflow |
| [25](./25-deployments-navigation.md) | Create a dedicated Deployments workspace and switch to patch-first navigation | P1 | 09, 20, 21, 22, 23, 24 | [#38](https://github.com/derekzacharias/clanker/issues/38); deployment history and simplified UI |

### 0.19 | Groups, policies and rings

| Prompt | Work package | Priority | Prerequisite prompts | Tracker |
| --- | --- | --- | --- | --- |
| [26](./26-endpoint-groups.md) | Implement static and dynamic endpoint groups with scoped targeting | P1 | 19, 21, 23, 24, 25 | [#38](https://github.com/derekzacharias/clanker/issues/38); groups and targeting |
| [27](./27-recurring-policies.md) | Build reusable patch policies and maintenance calendars | P1 | 02, 03, 05, 11, 14, 23, 25, 26 | [#38](https://github.com/derekzacharias/clanker/issues/38); recurring policy automation |
| [28](./28-rollout-rings.md) | Implement staged rollout rings with controlled promotion and hold | P1 | 08, 14, 23, 25, 26, 27 | [#38](https://github.com/derekzacharias/clanker/issues/38); update rings |

### 0.20–0.21 | Applications and reports

| Prompt | Work package | Priority | Prerequisite prompts | Tracker |
| --- | --- | --- | --- | --- |
| [29](./29-curated-app-updates.md) | Deliver the first trusted Windows third-party application patch adapter | P2 | 12, 14, 15, 20, 23, 24, 25 | [#38](https://github.com/derekzacharias/clanker/issues/38); Windows application update scope |
| [30](./30-patch-reports.md) | Create patch compliance, overdue, reboot, failure and proof reports | P1/P2 | 04, 05, 09, 15, 19, 22, 25, 26, 27, 28 | [#38](https://github.com/derekzacharias/clanker/issues/38); reporting and evidence |

### 1.0 | Release qualification

| Prompt | Work package | Priority | Prerequisite prompts | Tracker |
| --- | --- | --- | --- | --- |
| [31](./31-release-qualification.md) | Qualify the complete patch-focused release with usability, security and fleet tests | P0 release gate | 14, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30 | [#38](https://github.com/derekzacharias/clanker/issues/38); final platform and product validation |

## Definition of done

A release candidate must pass the existing [patch release criteria](../../CLANKER_IMPROVEMENT_BACKLOG.md#release-criteria), the issue-specific regression tests, prompt acceptance tests, and the final platform/scale/usability qualification. Keep the baseline and original backlog findings intact. Record actual outcomes and open blockers in the corresponding issues/quality notes. No real patch, restart, production deployment or production mail/ticket action occurred while authoring this prompt backlog.

## Implementation status

This section is updated as work packages are implemented on branch `feat/patch-management-prompts`. A prompt is complete only when its applicable acceptance criteria, tests and handoff are recorded with evidence. Issues remain open until fixed and verified; a later release qualification prompt closes nothing by itself.

| Prompt | Status | Evidence / notes |
| --- | --- | --- |
| [00](./00-baseline.md) | Completed | [Baseline note](../../docs/quality/patch-management-baseline-2026-12-25.md): gates recorded, #28–#37 baseline probes reproduced red, dependency/migration inventory and disposable validation plan. No feature code or production target changed. |
| [01](./01-attempt-identity.md) | Completed | Immutable `patch_attempts` identity/authorization snapshot, additive legacy migration with ambiguous-association guards, attempt-scoped remediation actions/receipts, result/wire validation, and attempt history API. Invariants: [patch-management-attempt-identity.md](../../docs/patch-management-attempt-identity.md). Tests: `TestReviewActionReuse`, result/retry identity tests, legacy migration/idempotency, attempt-scoped receipt history; Go suite + targeted race + web lint/build passed (see commit/handoff). |
| [02](./02-approved-windows.md) | Completed | Attempt-scoped UTC window authorization in wire payload; scheduler/claim/agent enforcement; expiry to `missed_window` with reason/audit/capacity release; overrun recording; automatic reboot withheld after cutoff. Doc: [patch-management-window-authorization.md](../../docs/patch-management-window-authorization.md). Tests: `TestReviewWindowAtClaim`, payload/overrun/capacity tests, agent boundary/fail-closed/reboot tests; Go suite + race + web lint/build/test passed. Live Windows/Linux validation remains BLOCKED on disposable lab hosts (not required for this authorization package). |
| [03](./03-retry-window.md) | Completed | Fresh immutable retry attempts with their own approved window/scheduled time; retries scheduled independently of parent campaign window and excluded from campaign batch replay; eligibility/unknown-outcome/revoked-endpoint/successful-target guards; attempt_no/history API and retry UI summary; retry audit with actor/window/attempt. Doc: [patch-management-retry-windows.md](../../docs/patch-management-retry-windows.md). Tests: `TestReviewRetryNewWindow`, `TestReviewRescheduleExpiredCampaign`, expiry/conflict/uncertain/successful-target/canceled-parent tests; Go suite + targeted race + web lint/build/test + docs check passed. |
| [04](./04-transactional-receipts.md) | Completed | Manual verification now commits item transition, action-item outcome/counts and attempt-specific receipt in one SQLite transaction; managed receipt path already transactional inside report reconciliation, with failed derivation outbox visible and replay-repairable; idempotent receipt identity/retry behavior verified. Doc: [patch-management-receipt-transactions.md](../../docs/patch-management-receipt-transactions.md). Tests: `TestReviewReceiptWrite`, action-state failure rollback, managed receipt/outbox recovery; existing 77/2/1, incomplete-scope, retention and attempt-history tests remain green. |
| [05](./05-post-install-verification.md) | Completed | Fresh post-change/post-boot evidence causality: report task/attempt/sequence provenance from authenticated receipt, action task binding, boot-marker change gate, freshness fallback for external fixes, delayed still-present/clean reports ignored rather than closing/blocking later evidence, `reboot_required` state with post-boot scan binding, installed-unhealthy proof, receipt provenance fields. Doc: [patch-management-verification-causality.md](../../docs/patch-management-verification-causality.md). Tests: `TestReviewLateEvidence`, delayed still-present/clock-skew/task-bound tests, managed stale/task provenance, manual+automatic reboot flow, health-failure proof; full Go suite + race + web lint/build/test + docs check passed. Live Windows/Linux restart evidence remains BLOCKED on disposable lab hosts (Prompt 14). |
| [06](./06-result-recovery.md) | Completed | Durable bounded agent patch-outcome queue (0600 atomic writes, endpoint/task/attempt/operation/attempt binding, digest, no eviction, replay on reconnect/restart without rerunning installer); server lease expiry marks `needs_reconciliation` and audit, releases global capacity, holds endpoint/campaign, refuses automatic retry; late matching result accepted once, duplicates idempotent, wrong attempt rejected. Doc: [patch-management-result-recovery.md](../../docs/patch-management-result-recovery.md). Tests: `TestReviewLostReports`, late-result-after-lease-expiry, agent queue persistence/bounds/dedupe, watcher offline drain; existing scan lease tests and full Go suite pass. |
| [07](./07-safe-rollback.md) | Completed | Explicit observed `change_outcome` (changed/noop/uncertain) and before/after evidence; server-side exact-attempt rollback eligibility (reject no-op/uncertain/unknown, missing observed target, later intervening update, unsupported platform, existing rollback chain); fresh optional approval/window; new bounded rollback operation/attempt linked to original; independent post-reversal scan → own `rolled_back` receipt; original history immutable; UI disables rollback with field-driven no-op/uncertain explanations and shows observed recovery target. Doc: [patch-management-safe-rollback.md](../../docs/patch-management-safe-rollback.md). Tests: `TestReviewRollbackAlreadyApplied`, actual-upgrade reversal+receipt, intervening/unknown/failed-recovery tests, Vitest disabled-rollback UI test; Go suite/targeted race/web lint/build/test/docs check pass. Live platform rollback validation remains BLOCKED on disposable lab hosts (Prompt 14). |
| [08](./08-distinct-canaries.md) | Completed | Canary selection groups eligible approved operations by stable endpoint identity (agent ID, then normalized asset), chooses distinct endpoint groups deterministically, keeps all actions of a host in its stage, surfaces explicit shortfall/clamping, exposes server-calculated canary names/unique count/action count/reboot impact, and gates later batches on full verified/post-boot outcomes with concurrency preserved; UI labels updated to Canary endpoints. Doc: [patch-management-canary-batches.md](../../docs/patch-management-canary-batches.md). Tests: `TestReviewCanaryHostCount`, `TestCanaryShortfallAndAdvanceGating` (shortfall, verification hold/advance-once, pending-reboot hold), legacy canary/scope tests; full Go/web checks pass. |
| [09](./09-operation-pagination.md) | Completed | Complete keyset-paginated operation and campaign lists with immutable `(created_at DESC, id DESC)` cursors, filters (campaign, asset/endpoint, status/active, free text), full filtered totals, state counts, distinct endpoint counts, explicit nonterminal active count, additive page indexes, complete CSV/JSON export without silent truncation, and URL-persisted UI filters/selection with clickable status drilldowns. Doc: [patch-management-operation-pagination.md](../../docs/patch-management-operation-pagination.md). Tests: 300-operation API pagination/filter/export, 125-campaign store pagination/counts, Vitest refresh/selection/count drilldown; Go suite, targeted race, web lint/build/tests and docs consistency checked. |
| [10](./10-bulk-lookup.md) | Completed | Request-scoped fleet host index (one bulk `fleet.List` per campaign request), exact first-active resolution with no duplicate-host overwrite, batched action-item reads, shared analyst snapshot, bounded cleanup and claim/scheduler eligibility revalidation. Doc: [patch-management-bulk-fleet-lookup.md](../../docs/patch-management-bulk-fleet-lookup.md). Tests: `BenchmarkReviewFleetLookup300`, 300-action mixed eligibility/one-list test, explicit 300-action multi-action-per-endpoint completeness/no duplicate tasks test, changed-endpoint claim/revocation tests, canceled-context test, batched item parity. Full campaign benchmark at 300/1,000/5,000 endpoints: 2,256/15,925/346,699 ms before → 736/2,167/11,289 ms after; fleet reads 300/1,000/5,000 → 1; allocations 167/1,634/44,325 MiB → 14/47/236 MiB. Go suite + targeted/package race, web lint/build/Vitest (43 files/198 tests), and docs consistency all passed. |

[Back to prioritized improvement backlog](../../CLANKER_IMPROVEMENT_BACKLOG.md#deepseek-implementation-prompts)
