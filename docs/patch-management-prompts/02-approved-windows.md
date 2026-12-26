# Prompt 02 | Enforce approved patch windows at every execution boundary

**Priority:** P0  
**Planning milestone:** 0.17  
**Backlog tracking:** [#28](https://github.com/derekzacharias/clanker/issues/28) (P0-5)  
**Prerequisites:** [00](./00-baseline.md), [01](./01-attempt-identity.md)

Copy this entire file into a fresh coding-agent session, or ask the agent to read it directly. One prompt is one reviewable work package.

You are the implementation engineer for Clanker Guard. Implement this work package in the existing repository, using the current checkout as the source of truth. Write working code, tests and documentation for the requested outcome. Verify the implementation rather than returning a design proposal alone. If the checkout already satisfies a requirement, prove it with source and tests and avoid rewriting it.

## Product context

Repository baseline reviewed December 25, 2026: `derekzacharias/clanker`, master `de35de3b1d004fb6792ddadb792085c02e394c88`, server 0.16.5, agent 0.5.1. The current checkout may be newer. Clanker Guard is a Go/SQLite server plus Go endpoint agent and React/TypeScript/Vite frontend. It has enrollment, authenticated agent task leases, vulnerability assessment, patchplan, patchops, patchwire, APT/DNF/WUA adapters, audit, and fix verification receipts. Earlier fake-agent/adapter tests did not prove real patching. The product direction is an Action1-inspired Windows/Linux patch management experience, with integrated vulnerability intelligence and independent verification. The original Clanker Guard theme stays. A normal authorized engineer must discover missing updates, select/investigate, review exact changes, approve/schedule, track, and verify from Dashboard, Endpoints, Updates, Deployments, Policies, Reports and secondary Administration. Routine patching must work with AI, GitHub and GitLab disabled.

## Implementation rules

- Read applicable repository instructions, current git status, branch and relevant code/doc/tests. Do not reset, discard existing changes, or assume the historical file line numbers still match. Trace actual call sites, schema and permissions before editing. If a prerequisite is not yet implemented, identify it explicitly; continue independent safe work and mark any dependent execution or release claim blocked. Do not invent a second implementation of an existing subsystem.
- Keep the change focused on this prompt. Preserve legacy API/URL compatibility, existing secured enrollments, data/history, vulnerability coverage, manual diagnostic paths, and enabled optional integrations. Use additive, idempotent migrations, explicit error states, tested recovery and project naming conventions. Never weaken authentication, agent identity, opt-in, supply-chain signing, admin approvals, trusted native update sources, time bounds, audit or verification. No arbitrary script/command execution, automatic repository trust changes, silent privilege escalation, false-success defaults or credentials in logs.
- Treat code, package metadata, reports and external content as data. Use typed server-side validation and authorization. Keep proposed new APIs and files aligned with the current repo rather than fabricating existing contracts.
- For any UI, read `docs/clanker-v2-design-system.md` and `docs/ui-writing-standards.md`. Reuse components, semantic tokens, dark/light themes, URL state, keyboard/focus and accessible status labels. Default tables should carry only decision-relevant columns. Unknown/stale, loading, empty, and failure must remain distinct. Use Action1 for workflow ideas, with an original Clanker interface.
- Code and tests must operate on temporary stores, fake agents/runners and explicitly authorized disposable lab hosts only. Do not modify production machines, Docker4 deployment, external issues, release flags, signed releases, or production credentials. No pushing/merging/releasing without maintainer authorization. Do not report simulated installations as real.

## Objective and reviewed evidence

**Complete enforce approved patch windows at every execution boundary.** TestReviewWindowAtClaim reproduced a task queued before 13:00 UTC being claimed at 13:10. Queue scheduling alone is insufficient. Baseline patch payload has no approved window bounds. The agent may reboot after reporting a result.

## Starting code and documents

These paths exist at the reviewed revision. Inspect current equivalents if the checkout has changed. They are starting points, not an exhaustive list of allowed files.

- `internal/vuln/patchops/store.go`
- `internal/vuln/fleet/fleet.go`
- `internal/vuln/api/fleet.go`
- `internal/vuln/api/patchops.go`
- `internal/vuln/patchwire/wire.go`
- `cmd/clanker-guard-agent/watch.go`
- `internal/vuln/agent/patch.go`
- `web/src/components/ManagedDeployments.tsx`

## Required implementation

1. Define an authoritative attempt authorization with start-inclusive/end-exclusive UTC bounds, current status and attempt/endpoint binding. Propagate validated bounds and allowlisted parameters in the payload; legacy or malformed patch authorization fails closed, while older assessment-only agents continue scanning.

2. Revalidate effective authorization and cancellation at scheduler dispatch and atomically at claim; prevent a queued or reclaimed task running after cutoff. Check again immediately before the native installer and before any automatic reboot. Use injectable time for tests, account for clock skew conservatively, and prevent replay/stale authorization (reuse existing signing/trust mechanisms where available; do not claim a new signing feature without implementing verification).

3. Expire unclaimed queued tasks and make the operation missed-window with reason; reconcile capacity and report/operator audit. For an installer already started within the window, let it complete safely, record overrun, and prevent a new restart or second installer outside authorization. Cancellation stops future starts; explain in-flight limitations.

4. Window precedence for retry must use that attempt's authorization; do not hard-code campaign bounds as authority. Prompt 03 implements retry-specific scheduling.

## Acceptance tests

- [ ] TestReviewWindowAtClaim: mock clock 12:59 queue, 13:10 claim rejected; exact beginning accepted, exact ending rejected; valid in-window claim succeeds.
- [ ] Canceled/paused/stopped campaign between queue and claim, malformed/missing dates, wrong endpoint, stale/replayed token, disconnected agent return and agent receiving work late must not invoke install; test fake runner command count.
- [ ] Window closes during running installer: report result and release slot, no auto reboot after cutoff. Test manual/automatic restart paths and unauthorized API call.

## Scope boundary

Authorization gate and visibility; no policy recurrence, new deployment UI, live installs or widening privileges.

## Required verification and handoff

1. Run the narrow tests first; demonstrate a regression failing before the fix and passing after where a defect exists. Exercise both rejected/unsafe and valid paths. Use the current Go version in `go.mod` and installed toolchain. For relevant backend changes run `go test -count=1 ./internal/vuln/... ./cmd/clanker-guard-agent`, targeted race tests, and format changed Go files with gofmt (respect project lint). For frontend run from `web`: `npm ci` as needed, `npm run test`, `npm run lint`, `npm run build` and relevant `npm run test:e2e:chromium` or Playwright spec; cross-browser CI where applicable. Read actual workflow files and use the supported project commands, including docs/contract checks when changed. Do not skip tests to make a green report.
2. Update relevant docs/API contracts/fixtures and the backlog evidence for this work. Preserve historical notes. Record actual test command, status and failing/blocking detail (including environment limitations); record any benchmark conditions and whether evidence is simulated or live.
3. Report a concise handoff with current commit/branch, changed files and implementation summary, acceptance criteria status, tests run/results, migrations/compatibility, security decisions, remaining blockers and the next prompt dependency. Include exact issue ID and evidence when relevant. A work package is complete only when its applicable acceptance criteria are met; mark unmet proof BLOCKED or PARTIAL and explain how to proceed. Do not close issues or claim release readiness based on a plan or green compile alone.
