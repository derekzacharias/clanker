# Debian/Ubuntu APT offered-update discovery

This document records the Prompt 17 work package (tracker #38, Linux APT update
discovery; prerequisites Prompts 13 and 15). It adds bounded, read-only native
APT offered-update discovery feeding the Prompt 15 update domain and refresh
task channel.

## Implementation

`internal/vuln/inventory/apt_updates.go` adds `APTUpdateCollector`:

- **Controlled batch queries (read-only):** one `apt-mark showhold`, one
  `apt list --upgradable`, and bounded `apt-cache policy` batches (500 package
  names per invocation) run with a fixed controlled environment
  (`LC_ALL=C`, `LANG=C`, `LANGUAGE=C`, `DEBIAN_FRONTEND=noninteractive`). It
  never runs `apt-get update/install/upgrade`, never edits sources, holds, pins
  or locks, and never refreshes metadata implicitly. All commands have a
  context timeout and bounded output parsing.
- **OS support:** reads `/etc/os-release` (or the injected fixture). Ubuntu and
  Debian are supported (vendor preserved); other distributions return an
  explicit `unsupported` snapshot. Missing OS metadata fails closed as
  unsupported.
- **Native identity and exact versions:** candidates preserve base package,
  architecture, installed version and offered target version, using the
  repository implementation's native Debian comparison
  (`version.Compare("Debian", ...)`) including epochs, revisions, `~` and
  multiarch. Installed equal/newer packages are not offered. Multiarch entries
  remain separate package+architecture candidates.
- **Policy/hold/pin/phased/excluded handling:** `apt list` supplies candidate
  version, repository origin and architecture; `apt-cache policy` supplies
  installed/candidate, candidate origins/priorities and phased metadata; holds
  come from `apt-mark showhold`. Held, pinned/`(none)` candidate, phased and
  candidate-mismatch entries are preserved as `excluded` state with
  applicability (`held`, `pinned_or_excluded`, `phased`, `candidate_mismatch`)
  and are not deployment-eligible. A list/policy candidate mismatch makes the
  snapshot `partial` (candidate drift never silently selects a version).
- **Sources and classifications:** candidate `source` preserves the sanitized
  trusted repository origin (suite/component or URL). Security repositories
  are classified as `Security Updates`; other repositories as `Updates`.
  Severity is `unknown` and CVEs are empty unless existing validated assessment
  evidence matches the exact package/target version; no-CVE and unknown
  severity updates remain visible.
- **Freshness/outcomes:** metadata age comes from the newest file in the APT
  lists cache (default 7-day max age). Outcomes are distinct:
  - fresh metadata + valid output (including zero upgradable packages) →
    `fresh_complete` (zero is explicit clean);
  - metadata older than max age → `stale` (candidates retained but marked
    stale/non-deployable by the domain);
  - missing metadata cache → `unreachable` with no commands run;
  - lock errors (`Could not get lock`, `lock-frontend`, etc.) or failed/empty
    source listing → `unreachable` with a lock/source reason and no candidates;
  - malformed lines, candidate drift or partial policy failure → `partial`
    while retaining parsed candidates;
  - context timeout/cancel → `unreachable` with the typed error returned;
  - unsupported distro → `unsupported`.

The generated snapshot includes provider `apt`, platform `debian`, native
source kind, product/build/architecture context, collection time, metadata
time and typed candidates. The agent watcher's production refresh collector now
routes Linux to `APTUpdateCollector`, so the Prompt 15 read-only
`update_refresh` task delivers APT snapshots through the existing task-bound
durable report channel. DNF discovery remains Prompt 18.

### Server linkage and consistency

- `internal/vuln/api/update_enrich.go` links CVEs only from already validated
  assessment rows with an exact case-insensitive package name and fixed/target
  version match; unmatched updates keep empty CVEs/unknown severity.
- The Prompt 15 store applies the snapshot with fresh/stale/partial semantics,
  delayed-snapshot protection and exact endpoint identity; an assessment
  report without update observations no longer creates a lingering unknown
  placeholder after a fresh update source exists (it still records unknown for
  a host that has never reported update evidence).
- Candidate fields map directly to `patchplan.InputFromUpdateCandidate` and
  the native preflight/installer target (`pkg:arch=version`), so candidate
  drift or a host mismatch is rejected instead of installing a different
  version. Report host-binding rejects host-mismatched observations.
- Existing installed package inventory, vulnerability assessment, APT
  preflight/adapter behavior and report schema remain compatible; no database
  migration beyond the additive columns from Prompt 16 is required.

## Tests and benchmark

- `internal/vuln/inventory/apt_updates_test.go` covers Debian/Ubuntu epoch and
  revision targets, multiarch, installed-newer skip, holds, pins
  (`Candidate: (none)`), phased updates, security vs non-security/no-CVE
  classification, stale metadata, missing metadata/unavailable source, locks,
  unsupported distro, malformed/partial output, complete zero, timeout,
  candidate drift, and asserts only read-only batch commands run (three
  commands for a small inventory; no apt-get/mutating call).
- `internal/vuln/api/updates_apt_test.go` verifies an `update_refresh` report
  maps APT candidates into the catalog, links a validated CVE/severity from
  existing assessment evidence, preserves a no-CVE update as unknown severity,
  resolves the exact candidate ref, rejects host-mismatched reports and keeps
  endpoint read isolation.
- `BenchmarkAPTUpdateDiscovery5000` with 5,000 synthetic `apt list` +
  `apt-cache policy` package entries (fake Exec mirroring bounded 500-name
  policy chunks, excluding real subprocess startup) measured ~94 ms,
  19.3 MB allocated and ~12 total read commands on the local Go 1.27.5
  Linux/amd64 environment; output size and chunk count are bounded. No real
  package-manager state was mutated.

## Limitations and pending live validation

The collector is verified with simulated command/output fixtures; no live
restricted disposable Debian/Ubuntu host was available in this session, so real
APT repository signature/permission/pin behavior and live metadata timing
remain to be validated in Prompt 14. Metadata refresh remains an explicit
operator action outside this read-only discovery path.
