# Rocky/RHEL DNF offered-update discovery

This document records the Prompt 18 work package (tracker #38, RPM/DNF update
discovery; prerequisites Prompts 13 and 15). It adds bounded, read-only native
Rocky/RHEL DNF offered-update discovery feeding the Prompt 15 update domain and
read-only refresh task channel. Zypper (SUSE), APK (Alpine) and macOS
installers remain explicitly out of scope.

## Implementation

`internal/vuln/inventory/dnf_updates.go` adds `DNFUpdateCollector`, and
`internal/vuln/inventory/linux_updates.go` dispatches Linux refresh collection
by `/etc/os-release` (Ubuntu/Debian → APT; Rocky/RHEL/Alma/CentOS/Oracle →
DNF; Fedora and other distributions return an explicit `unsupported` snapshot
without running package-manager commands). The agent `update_refresh` task in
`cmd/clanker-guard-agent/watch.go` uses this dispatcher.

- **Bounded read-only native queries:** a controlled-locale `rpm -qa`
  installed identity query (name, epoch, version, release, architecture,
  vendor), one cache-only `dnf -C --color=never --quiet check-update` query
  (never refreshes metadata or contacts repositories), optional cache-only
  `dnf ... updateinfo list --updates` and module-list enrichment. It never runs
  `dnf install/upgrade/downgrade/remove/erase/makecache`, never adds/enables or
  disables repositories, never disables GPG checks, never changes module
  streams or entitlements, and never writes package state. All invocations are
  context time-bounded.
- **Documented check-update semantics:** exit 0 with no rows is an explicit
  fresh-complete zero; exit 100 means updates are available and is not a
  failure; exit 100 with no parseable rows is `partial` (never clean); other
  errors are classified into `unreachable`/`unsupported` with explicit reasons:
  lock held, repository/source unavailable, repository signature/GPG failure,
  subscription/entitlement unavailable, unsupported DNF command/variant, or
  generic command failure. Malformed rows yield `partial` while retaining
  parseable candidates. Context timeout/cancel returns `unreachable` plus the
  context error.
- **RPM EVR and architecture identity:** installed packages preserve name,
  epoch, version, release and architecture; installed EVR is normalized as
  `epoch:version-release` (omitting a zero epoch). Offered candidates are
  compared with RPM/Debian native EVR ordering (`version.Compare("Rocky
  Linux", ...)`), including epochs, tilde/revisions, and multi-installed
  kernels (highest installed EVR is the baseline). Equal or older offered
  versions are already current and are not emitted. Multiple repo candidates
  for the same package+architecture resolve deterministically to the highest
  EVR, preferring a security repository on equal EVR and then lexical source.
  Candidate `Architecture` is preserved (e.g. `x86_64`, `noarch`).
- **Trusted source, advisory and severity:** each candidate preserves its
  sanitized DNF repository name (`baseos`, `appstream`, etc.). Optional
  updateinfo output is correlated only by exact package + offered EVR + arch
  token (`RHSA`/`RHBA`/`RHEA`/`CESA`/`ALSA`/`ELSA`/`MFSA` advisory lines,
  including optional CVE IDs in the line); security advisories become
  `Security Updates` and map Critical/Important/Moderate/Low to
  critical/high/medium/low. Non-security updates stay visible as `Updates` with
  explicit `unknown` severity. Missing/unavailable updateinfo never invents a
  CVE or hides an update; existing validated assessment evidence maps CVEs
  only on exact package + target version via the shared Linux enrichment
  (already validated rows, no title guessing).
- **Per-package exclusion/module status:** DNF/YUM configuration
  (`/etc/dnf/dnf.conf`, `/etc/yum.conf`) `exclude=`/`excludepkgs=` patterns and
  `versionlock.list` entries mark matching candidates `excluded` with
  applicability `exclude`/`versionlock`; module configuration
  (`/etc/dnf/modules.d/*.module`) and optional read-only module list mark
  disabled module streams `excluded` (`module_disabled:<stream>`) and enabled
  streams `modular:<stream>` without changing streams. Excluded candidates are
  visible in catalog/endpoint `state=excluded` or `state=all` views, are never
  deployable, and are not counted in default offered-only catalog totals.
- **Freshness/outcome contract:** metadata freshness uses the newest file in
  `/var/cache/dnf` (default 7-day max age). Missing cache fails closed as
  `unreachable` before running commands; stale metadata keeps parsed
  candidates marked `stale` and non-deployable; fresh valid output, partial,
  stale, unsupported and unreachable are distinct snapshot statuses. The
  Prompt 15 store retains prior candidates and snapshot history for
  partial/stale/unsupported/unreachable snapshots, while fresh-complete zero
  clears prior current candidates (history remains). Host-mismatched reports
  are rejected by existing report host binding.
- **Exact execution target:** `patchplan.InputFromUpdateCandidate` now carries
  the candidate package architecture into `Plan.PackageArchitecture`
  (`package_architecture`), and `patchops.Operation.Wire` propagates it to
  `patchwire.Operation.PackageArchitecture` (also used by Windows update
  identity). The Prompt 13 native RPM preflight verifies the installed
  architecture and exact `pkg-EVR.arch` target, rejecting drift/ambiguous
  changes; DNF dry-run evidence is rechecked before mutation. A retained
  partial/stale candidate is rejected by `CandidateOperationRequest` until a
  fresh complete offered observation exists. This closes the shared
  architecture wiring for APT and DNF candidates.
- **Platform coverage:** Rocky Linux and RHEL 9 family (including Alma/CentOS/
  Oracle variants with explicit product identity; DNF4 `check-update --quiet`
  output is the validated variant). Fedora and unknown distributions return
  explicit `unsupported`; SUSE/Zypper, Alpine/APK and macOS are not implied or
  supported by this discovery path. DNF5-only output variants or unrecognized
  command output fail closed as unsupported/partial rather than guessing.

## Tests and benchmark

- `internal/vuln/inventory/dnf_updates_test.go` covers RPM epoch/EVR and
  architecture (including multi-installed kernel), multiple repo candidates,
  exit 0/100/error check-update semantics, updateinfo advisory vs missing
  advisory (security/no-CVE), exclusion/versionlock/module status, unsupported
  subscription and repository unavailable/signature/lock, stale metadata,
  already-current skip, malformed-partial, complete zero, exit-100-empty,
  timeout/cancel, unsupported Fedora/Alpine, missing metadata without commands,
  and asserts only read-only cache-only queries run.
- `internal/vuln/api/updates_dnf_test.go` covers DNF refresh → catalog,
  exact package/target mapping to validated CVE/severity, no-CVE unknown
  update visibility, excluded candidate visibility/non-deployability,
  host-mismatch rejection, partial snapshot retention + source history
  retention + candidate execution rejection, older agent explicit unknown,
  and a 300-endpoint aggregated read API check.
- `internal/vuln/patchplan/update_input_test.go` and
  `internal/vuln/patchops/wire_update_test.go` verify architecture and exact
  Windows/DNF update identity propagation into the wire payload.
- `BenchmarkDNFUpdateDiscovery5000` with 5,000 synthetic installed/offered RPM
  entries (fake Exec, parser/path only; no real subprocess startup) measured
  ~37 ms, 9.2 MB allocated and ~50,000 allocs per discovery on the local
  Go 1.27.5 Linux/amd64 environment (Intel Xeon X5650). Discovery uses two
  native package commands for a 5,000-package inventory (plus optional
  updateinfo/module queries), not per-package fleet RPCs.

## Limitations and pending live validation

Collector/API behavior is verified with simulated command/output fixtures; no
authorized disposable Rocky/RHEL lab host was available in this session. Real
DNF cache layout, repository signature enforcement, subscription-manager
entitlement errors, rollback/module edge cases on a live host remain pending
Prompt 14 platform validation (all live platform rows stay BLOCKED). No live
installation or repository change was performed.
