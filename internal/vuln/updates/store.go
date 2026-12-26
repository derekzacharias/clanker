// Package updates stores the normalized available-update domain: deduplicated
// catalog updates, per-endpoint observations with source freshness/provenance,
// and per-source collection snapshots. It is additive to the assessment store.
package updates

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

var (
	ErrNotFound            = errors.New("update not found")
	ErrNotEligible         = errors.New("update candidate is not eligible for deployment")
	ErrInvalidUpdateReport = errors.New("invalid update observation")
)

const schema = `
CREATE TABLE IF NOT EXISTS update_catalog (
  id TEXT PRIMARY KEY,
  identity_key TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL,
  platform TEXT NOT NULL,
  update_id TEXT NOT NULL,
  revision TEXT NOT NULL DEFAULT '',
  package_name TEXT NOT NULL DEFAULT '',
  architecture TEXT NOT NULL DEFAULT '',
  kb TEXT NOT NULL DEFAULT '',
  kbs_json TEXT NOT NULL DEFAULT '[]',
  product TEXT NOT NULL DEFAULT '',
  build TEXT NOT NULL DEFAULT '',
  target_version TEXT NOT NULL DEFAULT '',
  target_build TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  vendor TEXT NOT NULL DEFAULT '',
  classifications_json TEXT NOT NULL DEFAULT '[]',
  severity TEXT NOT NULL DEFAULT 'unknown',
  release_date TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  metadata_time TEXT NOT NULL DEFAULT '',
  supersedes_json TEXT NOT NULL DEFAULT '[]',
  superseded_by_json TEXT NOT NULL DEFAULT '[]',
  cves_json TEXT NOT NULL DEFAULT '[]',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_update_catalog_platform ON update_catalog(platform, severity);
CREATE INDEX IF NOT EXISTS idx_update_catalog_provider ON update_catalog(provider, source);
CREATE INDEX IF NOT EXISTS idx_update_catalog_vendor ON update_catalog(vendor);
CREATE INDEX IF NOT EXISTS idx_update_catalog_last_seen ON update_catalog(last_seen DESC, id);
CREATE TABLE IF NOT EXISTS update_endpoint_observations (
  catalog_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL,
  host TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '',
  endpoint_os TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT '',
  native_update_id TEXT NOT NULL DEFAULT '',
  revision TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL,
  applicability TEXT NOT NULL DEFAULT '',
  installed_version TEXT NOT NULL DEFAULT '',
  offered_version TEXT NOT NULL DEFAULT '',
  expected_restart INTEGER NOT NULL DEFAULT 0,
  source_status TEXT NOT NULL,
  freshness TEXT NOT NULL DEFAULT '',
  observed_at TEXT NOT NULL,
  metadata_time TEXT NOT NULL DEFAULT '',
  report_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  task_id TEXT NOT NULL DEFAULT '',
  task_attempt INTEGER NOT NULL DEFAULT 0,
  sequence INTEGER NOT NULL DEFAULT 0,
  boot_id TEXT NOT NULL DEFAULT '',
  superseded_by_json TEXT NOT NULL DEFAULT '[]',
  cves_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (catalog_id, endpoint_id)
);
CREATE INDEX IF NOT EXISTS idx_update_obs_endpoint ON update_endpoint_observations(endpoint_id, state, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_update_obs_host ON update_endpoint_observations(lower(host));
CREATE INDEX IF NOT EXISTS idx_update_obs_catalog ON update_endpoint_observations(catalog_id, state, source_status);
CREATE INDEX IF NOT EXISTS idx_update_obs_source ON update_endpoint_observations(source, provider);
CREATE TABLE IF NOT EXISTS update_endpoint_sources (
  endpoint_id TEXT NOT NULL,
  host TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '',
  endpoint_os TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL,
  platform TEXT NOT NULL,
  source TEXT NOT NULL,
  status TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  freshness TEXT NOT NULL DEFAULT '',
  fresh_complete INTEGER NOT NULL DEFAULT 0,
  observed_at TEXT NOT NULL,
  metadata_time TEXT NOT NULL DEFAULT '',
  report_id TEXT NOT NULL DEFAULT '',
  run_id TEXT NOT NULL DEFAULT '',
  task_id TEXT NOT NULL DEFAULT '',
  task_attempt INTEGER NOT NULL DEFAULT 0,
  sequence INTEGER NOT NULL DEFAULT 0,
  boot_id TEXT NOT NULL DEFAULT '',
  candidate_count INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (endpoint_id, provider, source)
);
CREATE INDEX IF NOT EXISTS idx_update_sources_host ON update_endpoint_sources(lower(host));
CREATE INDEX IF NOT EXISTS idx_update_sources_status ON update_endpoint_sources(status, observed_at DESC);
CREATE TABLE IF NOT EXISTS update_endpoint_source_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_id TEXT NOT NULL,
  host TEXT NOT NULL,
  agent_id TEXT NOT NULL DEFAULT '',
  endpoint_os TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL,
  platform TEXT NOT NULL,
  source TEXT NOT NULL,
  status TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  freshness TEXT NOT NULL DEFAULT '',
  fresh_complete INTEGER NOT NULL DEFAULT 0,
  observed_at TEXT NOT NULL,
  metadata_time TEXT NOT NULL DEFAULT '',
  report_id TEXT NOT NULL,
  run_id TEXT NOT NULL DEFAULT '',
  task_id TEXT NOT NULL DEFAULT '',
  task_attempt INTEGER NOT NULL DEFAULT 0,
  sequence INTEGER NOT NULL DEFAULT 0,
  boot_id TEXT NOT NULL DEFAULT '',
  candidate_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  UNIQUE(report_id, endpoint_id, provider, source)
);
CREATE TABLE IF NOT EXISTS update_observation_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  catalog_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL,
  host TEXT NOT NULL,
  provider TEXT NOT NULL,
  source TEXT NOT NULL,
  state TEXT NOT NULL,
  source_status TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  report_id TEXT NOT NULL,
  run_id TEXT NOT NULL DEFAULT '',
  task_id TEXT NOT NULL DEFAULT '',
  task_attempt INTEGER NOT NULL DEFAULT 0,
  sequence INTEGER NOT NULL DEFAULT 0,
  boot_id TEXT NOT NULL DEFAULT '',
  payload_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  UNIQUE(catalog_id, endpoint_id, report_id, source)
);
CREATE INDEX IF NOT EXISTS idx_update_obs_history_endpoint ON update_observation_history(endpoint_id, observed_at DESC);
CREATE TABLE IF NOT EXISTS update_dispositions (
  id TEXT PRIMARY KEY,
  catalog_id TEXT NOT NULL,
  identity_key TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  update_id TEXT NOT NULL DEFAULT '',
  revision TEXT NOT NULL DEFAULT '',
  scope_type TEXT NOT NULL,
  scope_value TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  policy_revision TEXT NOT NULL DEFAULT '',
  review_at TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(identity_key, scope_type, scope_value)
);
CREATE INDEX IF NOT EXISTS idx_update_dispositions_identity ON update_dispositions(identity_key, scope_type);
CREATE INDEX IF NOT EXISTS idx_update_dispositions_catalog ON update_dispositions(catalog_id);
`

type Store struct {
	db  *sql.DB
	now func() time.Time
}

func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("updates: nil database")
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("initialise update tables: %w", err)
	}
	for _, col := range []struct{ name, ddl string }{
		{"update_catalog", "kbs_json TEXT NOT NULL DEFAULT '[]'"},
		{"update_catalog", "product TEXT NOT NULL DEFAULT ''"},
		{"update_catalog", "build TEXT NOT NULL DEFAULT ''"},
	} {
		if _, err := db.Exec(`ALTER TABLE ` + col.name + ` ADD COLUMN ` + col.ddl); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return nil, fmt.Errorf("migrate update tables: %w", err)
		}
	}
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (s *Store) SetClock(now func() time.Time) {
	if now != nil {
		s.now = now
	}
}

var (
	sourceIdentifierRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	sourceValueRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$`)
	updateFieldRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+@~/-]{0,200}$`)
	kbValueRe          = regexp.MustCompile(`^KB[0-9]{6,}$`)
	cveValueRe         = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

func normalizeSourceStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "fresh_complete", "fresh", "complete", "ok", "fresh-complete":
		return model.UpdateSourceFreshComplete
	case "partial":
		return model.UpdateSourcePartial
	case "stale":
		return model.UpdateSourceStale
	case "unsupported":
		return model.UpdateSourceUnsupported
	case "unreachable":
		return model.UpdateSourceUnreachable
	default:
		return model.UpdateSourceUnknown
	}
}

func normalizeObservationState(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "offered", "missing", "available", "applicable":
		return model.UpdateStateOffered
	case "installed", "present":
		return model.UpdateStateInstalled
	case "hidden":
		return model.UpdateStateHidden
	case "excluded", "pinned", "held":
		return model.UpdateStateExcluded
	case "superseded":
		return model.UpdateStateSuperseded
	case "superseded_by", "superseded-by":
		return model.UpdateStateSupersededBy
	default:
		return model.UpdateStateUnknown
	}
}

func normalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "unknown"
	}
}

func normalizePlatformProvider(provider, platform string) (string, string) {
	platform = strings.ToLower(strings.TrimSpace(platform))
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		switch {
		case strings.Contains(platform, "win"):
			provider = "windows_update"
		case strings.Contains(platform, "deb") || strings.Contains(platform, "ubuntu"):
			provider = "apt"
		case strings.Contains(platform, "rhel") || strings.Contains(platform, "rocky") || strings.Contains(platform, "fedora") || strings.Contains(platform, "centos") || strings.Contains(platform, "alma") || strings.Contains(platform, "ol"):
			provider = "dnf"
		default:
			provider = "unknown"
		}
	}
	if platform == "" {
		switch provider {
		case "apt":
			platform = "debian"
		case "dnf":
			platform = "rhel"
		case "windows_update", "wua":
			platform = "windows"
		default:
			platform = "unknown"
		}
	}
	return provider, platform
}

func validCandidateField(v string) bool {
	v = strings.TrimSpace(v)
	return v == "" || updateFieldRe.MatchString(v)
}

func normalizeCandidate(c model.UpdateCandidate) (model.UpdateCandidate, error) {
	if !validCandidateField(c.UpdateID) || !validCandidateField(c.PackageName) || !validCandidateField(c.Architecture) ||
		!validCandidateField(c.TargetVersion) || !validCandidateField(c.TargetBuild) || !validCandidateField(c.KB) {
		return c, fmt.Errorf("%w: candidate contains an invalid identifier", ErrInvalidUpdateReport)
	}
	c.UpdateID = strings.TrimSpace(c.UpdateID)
	c.Revision = strings.TrimSpace(c.Revision)
	if c.Revision == "" && c.RevisionNumber != 0 {
		c.Revision = strconv.Itoa(c.RevisionNumber)
	}
	c.PackageName = strings.TrimSpace(c.PackageName)
	c.Architecture = strings.TrimSpace(c.Architecture)
	c.KB = strings.ToUpper(strings.TrimSpace(c.KB))
	var kbs []string
	if c.KB != "" {
		kbs = append(kbs, c.KB)
	}
	for _, raw := range c.KBs {
		kb := strings.ToUpper(strings.TrimSpace(raw))
		if kb == "" {
			continue
		}
		if !kbValueRe.MatchString(kb) {
			return c, fmt.Errorf("%w: invalid KB %q", ErrInvalidUpdateReport, kb)
		}
		kbs = append(kbs, kb)
	}
	c.KBs = normalizeList(kbs, 20, 32, true)
	if c.KB == "" && len(c.KBs) > 0 {
		c.KB = c.KBs[0]
	}
	if c.KB != "" && !kbValueRe.MatchString(c.KB) {
		return c, fmt.Errorf("%w: invalid KB %q", ErrInvalidUpdateReport, c.KB)
	}
	c.Product = truncate(strings.TrimSpace(c.Product), 200)
	c.Build = truncate(strings.TrimSpace(c.Build), 100)
	c.TargetVersion = strings.TrimSpace(c.TargetVersion)
	c.TargetBuild = strings.TrimSpace(c.TargetBuild)
	if c.UpdateID == "" {
		switch {
		case c.KB != "":
			c.UpdateID = c.KB
		case c.PackageName != "":
			c.UpdateID = c.PackageName
		default:
			return c, fmt.Errorf("%w: candidate requires update_id, kb or package_name", ErrInvalidUpdateReport)
		}
	}
	c.State = normalizeObservationState(c.State)
	c.Title = truncate(strings.TrimSpace(c.Title), 500)
	c.Vendor = truncate(strings.TrimSpace(c.Vendor), 160)
	c.ReleaseDate = truncate(strings.TrimSpace(c.ReleaseDate), 64)
	c.Source = truncate(strings.TrimSpace(c.Source), 128)
	c.Applicability = truncate(strings.TrimSpace(c.Applicability), 64)
	c.InstalledVersion = truncate(strings.TrimSpace(c.InstalledVersion), 200)
	c.OfferedVersion = truncate(strings.TrimSpace(c.OfferedVersion), 200)
	c.Severity = normalizeSeverity(c.Severity)
	if c.OfferedVersion == "" {
		switch {
		case c.TargetVersion != "":
			c.OfferedVersion = c.TargetVersion
		case c.TargetBuild != "":
			c.OfferedVersion = c.TargetBuild
		case c.KB != "":
			c.OfferedVersion = c.KB
		}
	}
	c.Classifications = normalizeList(c.Classifications, 20, 100, false)
	var cves []string
	for _, raw := range c.CVEs {
		v := strings.ToUpper(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		if cveValueRe.MatchString(v) {
			cves = append(cves, v)
		} else if updateFieldRe.MatchString(v) {
			cves = append(cves, v)
		}
	}
	c.CVEs = uniqueSorted(cves)
	c.Supersedes = normalizeList(c.Supersedes, 50, 200, false)
	c.SupersededBy = normalizeList(c.SupersededBy, 50, 200, false)
	return c, nil
}

func normalizeList(in []string, max int, maxLen int, upper bool) []string {
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if upper {
			v = strings.ToUpper(v)
		}
		if v == "" || len(v) > maxLen {
			continue
		}
		out = append(out, v)
		if len(out) >= max {
			break
		}
	}
	return uniqueSorted(out)
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// ValidateReportSnapshots performs typed validation of the additive update
// observation protocol block before a report is accepted.
func ValidateReportSnapshots(snapshots []model.UpdateSnapshot) error {
	for _, snap := range snapshots {
		if !sourceIdentifierRe.MatchString(strings.TrimSpace(snap.Provider)) && strings.TrimSpace(snap.Provider) != "" {
			return fmt.Errorf("%w: invalid update provider", ErrInvalidUpdateReport)
		}
		if !sourceIdentifierRe.MatchString(strings.TrimSpace(snap.Platform)) && strings.TrimSpace(snap.Platform) != "" {
			return fmt.Errorf("%w: invalid update platform", ErrInvalidUpdateReport)
		}
		if source := strings.TrimSpace(snap.Source); source != "" && !sourceValueRe.MatchString(source) {
			return fmt.Errorf("%w: invalid update source", ErrInvalidUpdateReport)
		}
		status := strings.ToLower(strings.TrimSpace(snap.Status))
		if status == "" {
			return fmt.Errorf("%w: update snapshot status is required", ErrInvalidUpdateReport)
		}
		switch status {
		case "fresh_complete", "fresh", "complete", "ok", "fresh-complete", "partial", "stale", "unsupported", "unreachable", "unknown":
		default:
			return fmt.Errorf("%w: invalid update snapshot status %q", ErrInvalidUpdateReport, snap.Status)
		}
		if len(snap.Candidates) > 50000 {
			return fmt.Errorf("%w: too many update candidates", ErrInvalidUpdateReport)
		}
		for _, c := range snap.Candidates {
			if _, err := normalizeCandidate(c); err != nil {
				return err
			}
		}
	}
	return nil
}

type sourceState struct {
	endpointID, host, agentID, endpointOS string
	provider, platform, source            string
	status, reason, freshness             string
	freshComplete                         bool
	observedAt                            time.Time
	metadataTime                          *time.Time
	reportID, runID, taskID               string
	taskAttempt                           int
	sequence                              int64
	bootID                                string
	candidateCount                        int
}

func inferEndpointPlatformProvider(rep model.Report) (provider, platform, endpointOS string) {
	endpointOS = strings.TrimSpace(strings.TrimSpace(rep.Inventory.Asset.OS) + " " + strings.TrimSpace(rep.Inventory.Asset.OSVersion))
	if rep.WindowsDiagnostics != nil || rep.Inventory.Windows != nil {
		return "windows_update", "windows", endpointOS
	}
	lower := strings.ToLower(strings.Join([]string{rep.Inventory.Asset.OS, rep.Inventory.Asset.OSVersion, rep.Inventory.Asset.DistroID, endpointOS}, " "))
	switch {
	case strings.Contains(lower, "windows"):
		return "windows_update", "windows", endpointOS
	case strings.Contains(lower, "ubuntu"), strings.Contains(lower, "debian"):
		return "apt", "debian", endpointOS
	case strings.Contains(lower, "rocky"), strings.Contains(lower, "rhel"), strings.Contains(lower, "red hat"), strings.Contains(lower, "fedora"), strings.Contains(lower, "centos"), strings.Contains(lower, "alma"):
		return "dnf", "rhel", endpointOS
	default:
		return "agent", "unknown", endpointOS
	}
}

func endpointIdentity(rec model.RunRecord, host string) (endpointID, agentID, cleanHost string) {
	agentID = strings.TrimSpace(rec.AgentID)
	cleanHost = strings.ToLower(strings.TrimSpace(host))
	if agentID != "" {
		return "agent:" + strings.ToLower(agentID), agentID, cleanHost
	}
	if cleanHost == "" {
		cleanHost = "unknown"
	}
	return "host:" + cleanHost, "", cleanHost
}

// ApplyReport applies all update observation snapshots from a stored report
// with trusted receipt provenance. Old reports without the block record an
// explicit unknown source rather than a clean fresh snapshot.
func (s *Store) ApplyReport(ctx context.Context, rep model.Report, rec model.RunRecord) error {
	host := strings.TrimSpace(rep.Metadata.Host)
	if host == "" {
		host = strings.TrimSpace(rec.Host)
	}
	if host == "" {
		return fmt.Errorf("%w: report host is required", ErrInvalidUpdateReport)
	}
	if err := ValidateReportSnapshots(rep.UpdateObservations); err != nil {
		return err
	}
	endpointID, agentID, cleanHost := endpointIdentity(rec, host)
	observedAt := rec.FinishedAt
	if observedAt.IsZero() {
		observedAt = rep.Metadata.StartedAt
	}
	if observedAt.IsZero() {
		observedAt = s.now()
	}
	if rep.Metadata.FinishedAt != nil && !rep.Metadata.FinishedAt.IsZero() {
		observedAt = *rep.Metadata.FinishedAt
	}
	observedAt = observedAt.UTC()
	reportID := strings.TrimSpace(rep.ReportID)
	if reportID == "" {
		reportID = strings.TrimSpace(rec.ID)
	}
	runID := strings.TrimSpace(rec.ID)
	if runID == "" {
		runID = reportID
	}
	taskID := strings.TrimSpace(rec.TaskID)
	if taskID == "" {
		taskID = strings.TrimSpace(rep.Metadata.TaskID)
	}
	taskAttempt := rec.Attempt
	if taskAttempt == 0 {
		taskAttempt = rep.Metadata.TaskAttempt
	}
	sequence := rec.Sequence
	if sequence == 0 {
		sequence = rep.Metadata.Sequence
	}
	bootID := strings.TrimSpace(rep.Metadata.BootID)
	if len(rep.UpdateObservations) == 0 {
		provider, platform, endpointOS := inferEndpointPlatformProvider(rep)
		// An assessment report without typed update observations never erases
		// or overrides existing update-source evidence (for example a newer
		// read-only refresh). For an endpoint with no update observation yet,
		// record one explicit unknown placeholder so old agents are visible as
		// unknown rather than silently clean.
		var existing int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM update_endpoint_sources WHERE endpoint_id = ?`, endpointID).Scan(&existing); err != nil {
			return err
		}
		if existing > 0 {
			return nil
		}
		return s.applySnapshot(ctx, sourceState{
			endpointID: endpointID, host: cleanHost, agentID: agentID, endpointOS: endpointOS,
			provider: provider, platform: platform, source: provider,
			status: model.UpdateSourceUnknown, reason: "no typed update observation in report (old agent or assessment-only)",
			observedAt: observedAt, reportID: reportID, runID: runID, taskID: taskID, taskAttempt: taskAttempt,
			sequence: sequence, bootID: bootID,
		}, nil)
	}
	for _, snap := range rep.UpdateObservations {
		provider, platform := normalizePlatformProvider(snap.Provider, snap.Platform)
		source := strings.TrimSpace(snap.Source)
		if source == "" {
			source = provider
		}
		endpointOS := strings.TrimSpace(rep.Inventory.Asset.OS + " " + rep.Inventory.Asset.OSVersion)
		obsAt := snap.CollectedAt.UTC()
		if snap.CollectedAt.IsZero() {
			obsAt = observedAt
		}
		meta := snap.MetadataTime
		metaS := ""
		if meta != nil && !meta.IsZero() {
			t := meta.UTC()
			meta = &t
			metaS = t.Format(time.RFC3339)
		}
		candidates := make([]model.UpdateCandidate, 0, len(snap.Candidates))
		for _, raw := range snap.Candidates {
			c, err := normalizeCandidate(raw)
			if err != nil {
				return err
			}
			if c.Source == "" {
				c.Source = source
			}
			if c.MetadataTime == nil && meta != nil {
				t := *meta
				c.MetadataTime = &t
			}
			if metaS == "" && c.MetadataTime != nil && !c.MetadataTime.IsZero() {
				metaS = c.MetadataTime.UTC().Format(time.RFC3339)
			}
			candidates = append(candidates, c)
		}
		status := normalizeSourceStatus(snap.Status)
		reason := truncate(strings.TrimSpace(snap.Reason), 300)
		if status == model.UpdateSourceUnknown && reason == "" {
			reason = "source status unknown"
		}
		candidateCount := len(candidates)
		if err := s.applySnapshot(ctx, sourceState{
			endpointID: endpointID, host: cleanHost, agentID: agentID, endpointOS: endpointOS,
			provider: provider, platform: platform, source: source,
			status: status, reason: reason, freshness: strings.TrimSpace(snap.Freshness),
			freshComplete: status == model.UpdateSourceFreshComplete,
			observedAt:    obsAt, metadataTime: meta, reportID: reportID, runID: runID,
			taskID: taskID, taskAttempt: taskAttempt, sequence: sequence, bootID: bootID,
			candidateCount: candidateCount,
		}, candidates); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) applySnapshot(ctx context.Context, st sourceState, candidates []model.UpdateCandidate) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	nowS := s.now().UTC().Format(time.RFC3339)
	obsS := st.observedAt.UTC().Format(time.RFC3339)
	metaS := ""
	if st.metadataTime != nil {
		metaS = st.metadataTime.UTC().Format(time.RFC3339)
	}
	// Delayed snapshot protection: a newer observation/sequence for this
	// endpoint/provider/source is authoritative. Never let an older report
	// replace it.
	var existingObserved, existingReport string
	var existingSeq int64
	err = tx.QueryRowContext(ctx, `SELECT observed_at, report_id, sequence FROM update_endpoint_sources
		WHERE endpoint_id = ? AND provider = ? AND source = ?`, st.endpointID, st.provider, st.source).
		Scan(&existingObserved, &existingReport, &existingSeq)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		prevAt, perr := time.Parse(time.RFC3339, existingObserved)
		if perr == nil {
			if st.observedAt.Before(prevAt) {
				return nil
			}
			if st.observedAt.Equal(prevAt) && existingReport != "" && existingReport != st.reportID && st.sequence <= existingSeq {
				return nil
			}
		}
	}
	if st.freshComplete {
		// A successful fresh source supersedes any older implicit unknown
		// placeholder (source == provider) for this endpoint.
		if _, err := tx.ExecContext(ctx, `DELETE FROM update_endpoint_sources
			WHERE endpoint_id = ? AND status = ? AND source = provider`,
			st.endpointID, model.UpdateSourceUnknown); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO update_endpoint_source_history
		(endpoint_id, host, agent_id, endpoint_os, provider, platform, source, status, reason, freshness,
		 fresh_complete, observed_at, metadata_time, report_id, run_id, task_id, task_attempt, sequence,
		 boot_id, candidate_count, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		st.endpointID, st.host, st.agentID, st.endpointOS, st.provider, st.platform, st.source,
		st.status, st.reason, st.freshness, boolInt(st.freshComplete), obsS, metaS, st.reportID,
		st.runID, st.taskID, st.taskAttempt, st.sequence, st.bootID, st.candidateCount, nowS); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO update_endpoint_sources
		(endpoint_id, host, agent_id, endpoint_os, provider, platform, source, status, reason, freshness,
		 fresh_complete, observed_at, metadata_time, report_id, run_id, task_id, task_attempt, sequence,
		 boot_id, candidate_count, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(endpoint_id, provider, source) DO UPDATE SET
		  host=excluded.host, agent_id=excluded.agent_id, endpoint_os=excluded.endpoint_os,
		  platform=excluded.platform, status=excluded.status, reason=excluded.reason,
		  freshness=excluded.freshness, fresh_complete=excluded.fresh_complete,
		  observed_at=excluded.observed_at, metadata_time=excluded.metadata_time,
		  report_id=excluded.report_id, run_id=excluded.run_id, task_id=excluded.task_id,
		  task_attempt=excluded.task_attempt, sequence=excluded.sequence, boot_id=excluded.boot_id,
		  candidate_count=excluded.candidate_count, updated_at=excluded.updated_at`,
		st.endpointID, st.host, st.agentID, st.endpointOS, st.provider, st.platform, st.source,
		st.status, st.reason, st.freshness, boolInt(st.freshComplete), obsS, metaS, st.reportID,
		st.runID, st.taskID, st.taskAttempt, st.sequence, st.bootID, st.candidateCount, nowS); err != nil {
		return err
	}
	incomingKeys := map[string]bool{}
	for _, c := range candidates {
		revision := c.NormalizeUpdateRevision()
		identity := model.UpdateIdentityKey(st.provider, st.platform, c.UpdateID, revision, c.PackageName, c.Architecture, c.KB, c.TargetVersion, c.TargetBuild)
		catalogID := "UPD-" + identity[:20]
		incomingKeys[catalogID] = true
		if err := upsertCatalogTx(ctx, tx, catalogID, identity, st, c, revision, obsS, nowS); err != nil {
			return err
		}
		if err := upsertObservationTx(ctx, tx, catalogID, st, c, revision, obsS, metaS, nowS); err != nil {
			return err
		}
	}
	if st.freshComplete {
		// A fresh complete snapshot is authoritative for its source: candidates
		// absent from it are removed from the current observation set (history
		// remains) so a clean zero snapshot clears prior missing candidates.
		rows, err := tx.QueryContext(ctx, `SELECT catalog_id FROM update_endpoint_observations
			WHERE endpoint_id = ? AND provider = ? AND source = ?`, st.endpointID, st.provider, st.source)
		if err != nil {
			return err
		}
		var stale []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			if !incomingKeys[id] {
				stale = append(stale, id)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, id := range stale {
			if _, err := tx.ExecContext(ctx, `DELETE FROM update_endpoint_observations WHERE catalog_id = ? AND endpoint_id = ? AND provider = ? AND source = ?`,
				id, st.endpointID, st.provider, st.source); err != nil {
				return err
			}
		}
	} else {
		// Partial/stale/unsupported/unreachable/unknown never erase prior
		// candidates; mark retained observations with the current source status.
		if _, err := tx.ExecContext(ctx, `UPDATE update_endpoint_observations
			SET source_status = ?, freshness = ?, updated_at = ?
			WHERE endpoint_id = ? AND provider = ? AND source = ?`,
			st.status, st.freshness, nowS, st.endpointID, st.provider, st.source); err != nil {
			return err
		}
		if len(candidates) == 0 {
			// keep prior observations entirely
		}
	}
	return tx.Commit()
}

func upsertCatalogTx(ctx context.Context, tx *sql.Tx, catalogID, identity string, st sourceState, c model.UpdateCandidate, revision, obsS, nowS string) error {
	var existing struct {
		title, vendor, classifications, severity, releaseDate, source, metadataTime string
		supersedes, supersededBy, cves, kbs, product, build                         string
		firstSeen, lastSeen                                                         string
	}
	err := tx.QueryRowContext(ctx, `SELECT title, vendor, classifications_json, severity, release_date, source, metadata_time,
		supersedes_json, superseded_by_json, cves_json, kbs_json, product, build, first_seen, last_seen FROM update_catalog WHERE id = ?`, catalogID).
		Scan(&existing.title, &existing.vendor, &existing.classifications, &existing.severity, &existing.releaseDate,
			&existing.source, &existing.metadataTime, &existing.supersedes, &existing.supersededBy, &existing.cves,
			&existing.kbs, &existing.product, &existing.build, &existing.firstSeen, &existing.lastSeen)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	exists := err == nil
	title := c.Title
	if title == "" {
		title = existing.title
	}
	vendor := c.Vendor
	if vendor == "" {
		vendor = existing.vendor
	}
	classJSON := jsonList(c.Classifications)
	if classJSON == "[]" && exists {
		classJSON = existing.classifications
	}
	severity := c.Severity
	if !exists || (severity == "unknown" && existing.severity != "") {
		if !exists {
			if severity == "" {
				severity = "unknown"
			}
		} else if existing.severity != "" {
			severity = existing.severity
		}
	}
	if severity == "" {
		severity = "unknown"
	}
	releaseDate := c.ReleaseDate
	if releaseDate == "" {
		releaseDate = existing.releaseDate
	}
	source := st.source
	if c.Source != "" {
		source = c.Source
	}
	metadata := ""
	if c.MetadataTime != nil && !c.MetadataTime.IsZero() {
		metadata = c.MetadataTime.UTC().Format(time.RFC3339)
	} else if st.metadataTime != nil {
		metadata = st.metadataTime.UTC().Format(time.RFC3339)
	} else if exists {
		metadata = existing.metadataTime
	}
	supersedes := mergeLists(existing.supersedes, c.Supersedes)
	supersededBy := jsonList(c.SupersededBy)
	if supersededBy == "[]" && exists {
		supersededBy = existing.supersededBy
	}
	cves := mergeLists(existing.cves, c.CVEs)
	kbs := jsonList(c.KBs)
	if kbs == "[]" && exists {
		kbs = existing.kbs
	}
	if kbs == "[]" && c.KB != "" {
		kbs = jsonList([]string{c.KB})
	}
	product := c.Product
	if product == "" {
		product = existing.product
	}
	build := c.Build
	if build == "" {
		build = existing.build
	}
	firstSeen := obsS
	if exists && existing.firstSeen != "" {
		firstSeen = existing.firstSeen
	}
	lastSeen := obsS
	if exists && existing.lastSeen > lastSeen {
		lastSeen = existing.lastSeen
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO update_catalog
		(id, identity_key, provider, platform, update_id, revision, package_name, architecture, kb,
		 kbs_json, product, build, target_version, target_build, title, vendor, classifications_json, severity,
		 release_date, source, metadata_time, supersedes_json, superseded_by_json, cves_json, first_seen,
		 last_seen, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		  title=excluded.title, vendor=excluded.vendor, classifications_json=excluded.classifications_json,
		  severity=excluded.severity, release_date=excluded.release_date, source=excluded.source,
		  metadata_time=excluded.metadata_time, supersedes_json=excluded.supersedes_json,
		  superseded_by_json=excluded.superseded_by_json, cves_json=excluded.cves_json,
		  kbs_json=excluded.kbs_json, product=excluded.product, build=excluded.build,
		  last_seen=excluded.last_seen, updated_at=excluded.updated_at`,
		catalogID, identity, st.provider, st.platform, c.UpdateID, revision, c.PackageName, c.Architecture, c.KB,
		kbs, product, build, c.TargetVersion, c.TargetBuild, title, vendor, classJSON, severity, releaseDate,
		source, metadata, supersedes, supersededBy, cves, firstSeen, lastSeen, nowS); err != nil {
		return err
	}
	return nil
}

func mergeLists(existingJSON string, incoming []string) string {
	var existing []string
	_ = json.Unmarshal([]byte(existingJSON), &existing)
	all := append(existing, incoming...)
	return jsonList(uniqueSorted(all))
}

func upsertObservationTx(ctx context.Context, tx *sql.Tx, catalogID string, st sourceState, c model.UpdateCandidate, revision, obsS, metaS, nowS string) error {
	supersededBy := jsonList(c.SupersededBy)
	cves := jsonList(c.CVEs)
	payload, _ := json.Marshal(map[string]any{
		"candidate": c, "provider": st.provider, "platform": st.platform, "source": st.source,
		"status": st.status, "reason": st.reason, "observed_at": obsS,
	})
	if _, err := tx.ExecContext(ctx, `INSERT INTO update_observation_history
		(catalog_id, endpoint_id, host, provider, source, state, source_status, observed_at,
		 report_id, run_id, task_id, task_attempt, sequence, boot_id, payload_json, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(catalog_id, endpoint_id, report_id, source) DO NOTHING`,
		catalogID, st.endpointID, st.host, st.provider, st.source, c.State, st.status, obsS,
		st.reportID, st.runID, st.taskID, st.taskAttempt, st.sequence, st.bootID, string(payload), nowS); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO update_endpoint_observations
		(catalog_id, endpoint_id, host, agent_id, endpoint_os, provider, source, native_update_id,
		 revision, state, applicability, installed_version, offered_version, expected_restart,
		 source_status, freshness, observed_at, metadata_time, report_id, run_id, task_id,
		 task_attempt, sequence, boot_id, superseded_by_json, cves_json, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(catalog_id, endpoint_id) DO UPDATE SET
		  host=excluded.host, agent_id=excluded.agent_id, endpoint_os=excluded.endpoint_os,
		  provider=excluded.provider, source=excluded.source, native_update_id=excluded.native_update_id,
		  revision=excluded.revision, state=excluded.state, applicability=excluded.applicability,
		  installed_version=excluded.installed_version, offered_version=excluded.offered_version,
		  expected_restart=excluded.expected_restart, source_status=excluded.source_status,
		  freshness=excluded.freshness, observed_at=excluded.observed_at,
		  metadata_time=excluded.metadata_time, report_id=excluded.report_id, run_id=excluded.run_id,
		  task_id=excluded.task_id, task_attempt=excluded.task_attempt, sequence=excluded.sequence,
		  boot_id=excluded.boot_id, superseded_by_json=excluded.superseded_by_json,
		  cves_json=excluded.cves_json, updated_at=excluded.updated_at`,
		catalogID, st.endpointID, st.host, st.agentID, st.endpointOS, st.provider, st.source, c.UpdateID,
		revision, c.State, c.Applicability, c.InstalledVersion, c.OfferedVersion, boolInt(c.ExpectedRestart),
		st.status, st.freshness, obsS, metaS, st.reportID, st.runID, st.taskID, st.taskAttempt,
		st.sequence, st.bootID, supersededBy, cves, nowS); err != nil {
		return err
	}
	return nil
}

func jsonList(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	clean := uniqueSorted(items)
	blob, err := json.Marshal(clean)
	if err != nil {
		return "[]"
	}
	return string(blob)
}

func parseList(raw string) []string {
	var out []string
	if strings.TrimSpace(raw) == "" {
		return out
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

type CatalogFilter struct {
	Query          string
	OS             string
	Platform       string
	Vendor         string
	Classification string
	Severity       string
	Source         string
	Group          string
	EndpointIDs    []string
	MatchNone      bool
	State          string
	SourceStatus   string
	Page           int
	PageSize       int
}

type CatalogPage struct {
	Items     []model.UpdateCatalogItem `json:"items"`
	Total     int                       `json:"total"`
	Page      int                       `json:"page"`
	PageSize  int                       `json:"page_size"`
	Pages     int                       `json:"pages"`
	Counts    UpdateCounts              `json:"counts"`
	Generated string                    `json:"generated"`
}

type UpdateCounts struct {
	Updates        int            `json:"updates"`
	Endpoints      int            `json:"endpoints"`
	Observations   int            `json:"observations"`
	CVEs           int            `json:"cves"`
	BySeverity     map[string]int `json:"by_severity"`
	ByState        map[string]int `json:"by_state"`
	BySourceStatus map[string]int `json:"by_source_status"`
}

func normalizePage(page, size, defSize, maxSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = defSize
	}
	if size > maxSize {
		size = maxSize
	}
	return page, size
}

func obsFilterClauses(f CatalogFilter, alias string, obsArgs *[]any) []string {
	var clauses []string
	state := strings.ToLower(strings.TrimSpace(f.State))
	if state == "" {
		state = model.UpdateStateOffered
	}
	if state != "all" {
		clauses = append(clauses, "lower("+alias+".state) = ?")
		*obsArgs = append(*obsArgs, state)
	}
	if v := strings.TrimSpace(f.SourceStatus); v != "" {
		clauses = append(clauses, "lower("+alias+".source_status) = lower(?)")
		*obsArgs = append(*obsArgs, v)
	}
	if v := strings.TrimSpace(f.Source); v != "" {
		clauses = append(clauses, "lower("+alias+".source) = lower(?)")
		*obsArgs = append(*obsArgs, v)
	}
	if f.MatchNone {
		clauses = append(clauses, "0=1")
	}
	if len(f.EndpointIDs) > 0 {
		ph := make([]string, 0, len(f.EndpointIDs))
		for _, id := range f.EndpointIDs {
			ph = append(ph, "?")
			*obsArgs = append(*obsArgs, strings.ToLower(strings.TrimSpace(id)))
		}
		clauses = append(clauses, "lower("+alias+".endpoint_id) IN ("+strings.Join(ph, ",")+")")
	}
	return clauses
}

func buildCatalogQuery(f CatalogFilter) (where string, args []any, obsWhere string, obsArgs []any, err error) {
	var catClauses []string
	catClauses = append(catClauses, "1=1")
	obsClauses := obsFilterClauses(f, "o", &obsArgs)
	if len(obsClauses) > 0 {
		catClauses = append(catClauses, "EXISTS (SELECT 1 FROM update_endpoint_observations o WHERE o.catalog_id = uc.id AND "+strings.Join(obsClauses, " AND ")+")")
		args = append(args, obsArgs...)
	}
	if f.MatchNone {
		catClauses = append(catClauses, "0=1")
	}
	obsWhere = "1=1"
	if len(obsClauses) > 0 {
		obsWhere += " AND " + strings.Join(obsClauses, " AND ")
	}
	for _, tok := range strings.Fields(strings.ToLower(strings.TrimSpace(f.Query))) {
		pat := "%" + tok + "%"
		catClauses = append(catClauses, `(lower(uc.title || ' ' || uc.update_id || ' ' || uc.package_name || ' ' || uc.kb || ' ' || uc.kbs_json || ' ' || uc.product || ' ' || uc.build || ' ' || uc.target_version || ' ' || uc.target_build || ' ' || uc.vendor || ' ' || uc.cves_json) LIKE ?
			OR EXISTS (SELECT 1 FROM update_endpoint_observations oh WHERE oh.catalog_id = uc.id AND (lower(oh.host) LIKE ? OR lower(oh.agent_id) LIKE ?)))`)
		args = append(args, pat, pat, pat)
	}
	if v := strings.TrimSpace(f.OS); v != "" {
		pat := "%" + strings.ToLower(v) + "%"
		catClauses = append(catClauses, `(lower(uc.platform) LIKE ? OR EXISTS (SELECT 1 FROM update_endpoint_observations o2 WHERE o2.catalog_id = uc.id AND lower(o2.endpoint_os) LIKE ?))`)
		args = append(args, pat, pat)
	}
	if v := strings.TrimSpace(f.Platform); v != "" {
		catClauses = append(catClauses, "lower(uc.platform) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Vendor); v != "" {
		catClauses = append(catClauses, "lower(uc.vendor) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Classification); v != "" {
		catClauses = append(catClauses, "EXISTS (SELECT 1 FROM json_each(uc.classifications_json) WHERE lower(value) = lower(?))")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Severity); v != "" {
		catClauses = append(catClauses, "lower(uc.severity) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Group); v != "" {
		catClauses = append(catClauses, "EXISTS (SELECT 1 FROM update_endpoint_observations og JOIN asset_owners ao ON lower(ao.asset) = lower(og.host) WHERE og.catalog_id = uc.id AND lower(ao.team) = lower(?))")
		args = append(args, v)
	}
	return strings.Join(catClauses, " AND "), args, obsWhere, obsArgs, nil
}

func (s *Store) ListCatalog(ctx context.Context, f CatalogFilter) (CatalogPage, error) {
	page, size := normalizePage(f.Page, f.PageSize, 20, 100)
	where, args, obsWhere, obsArgs, err := buildCatalogQuery(f)
	if err != nil {
		return CatalogPage{}, err
	}
	out := CatalogPage{
		Items: []model.UpdateCatalogItem{}, Page: page, PageSize: size,
		Generated: s.now().UTC().Format(time.RFC3339),
		Counts:    UpdateCounts{BySeverity: map[string]int{}, ByState: map[string]int{}, BySourceStatus: map[string]int{}},
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM update_catalog uc WHERE `+where, args...).Scan(&out.Total); err != nil {
		return CatalogPage{}, err
	}
	out.Pages = (out.Total + size - 1) / size
	if out.Pages == 0 {
		out.Pages = 1
	}
	if page > out.Pages {
		page = out.Pages
		out.Page = page
	}
	out.Counts.Updates = out.Total
	// Aggregate counts over the complete filtered set, independent of pagination.
	joinedWhere, joinedArgs := buildJoinedCatalogWhere(f)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT o.endpoint_id) FROM update_catalog uc
		JOIN update_endpoint_observations o ON o.catalog_id = uc.id WHERE `+joinedWhere, joinedArgs...).
		Scan(&out.Counts.Observations, &out.Counts.Endpoints); err != nil {
		return CatalogPage{}, err
	}
	// #nosec G202 -- only fixed SQL fragments and generated placeholders are concatenated; all values are bound parameters.
	sevRows, err := s.db.QueryContext(ctx, `SELECT lower(uc.severity), COUNT(*) FROM update_catalog uc WHERE `+where+` GROUP BY lower(uc.severity)`, args...)
	if err != nil {
		return CatalogPage{}, err
	}
	for sevRows.Next() {
		var sev string
		var n int
		if err := sevRows.Scan(&sev, &n); err != nil {
			sevRows.Close()
			return CatalogPage{}, err
		}
		out.Counts.BySeverity[sev] = n
	}
	sevRows.Close()
	// #nosec G202 -- only fixed SQL fragments and generated placeholders are concatenated; all values are bound parameters.
	stateRows, err := s.db.QueryContext(ctx, `SELECT lower(o.state), COUNT(*) FROM update_catalog uc
		JOIN update_endpoint_observations o ON o.catalog_id = uc.id WHERE `+joinedWhere+` GROUP BY lower(o.state)`, joinedArgs...)
	if err != nil {
		return CatalogPage{}, err
	}
	for stateRows.Next() {
		var st string
		var n int
		if err := stateRows.Scan(&st, &n); err != nil {
			stateRows.Close()
			return CatalogPage{}, err
		}
		out.Counts.ByState[st] = n
	}
	stateRows.Close()
	// #nosec G202 -- only fixed SQL fragments and generated placeholders are concatenated; all values are bound parameters.
	statusRows, err := s.db.QueryContext(ctx, `SELECT lower(o.source_status), COUNT(*) FROM update_catalog uc
		JOIN update_endpoint_observations o ON o.catalog_id = uc.id WHERE `+joinedWhere+` GROUP BY lower(o.source_status)`, joinedArgs...)
	if err != nil {
		return CatalogPage{}, err
	}
	for statusRows.Next() {
		var st string
		var n int
		if err := statusRows.Scan(&st, &n); err != nil {
			statusRows.Close()
			return CatalogPage{}, err
		}
		out.Counts.BySourceStatus[st] = n
	}
	statusRows.Close()
	// #nosec G202 -- only fixed SQL fragments and generated placeholders are concatenated; all values are bound parameters.
	cveRows, err := s.db.QueryContext(ctx, `SELECT uc.cves_json FROM update_catalog uc WHERE `+where, args...)
	if err != nil {
		return CatalogPage{}, err
	}
	cveSet := map[string]bool{}
	for cveRows.Next() {
		var raw string
		if err := cveRows.Scan(&raw); err != nil {
			cveRows.Close()
			return CatalogPage{}, err
		}
		for _, cve := range parseList(raw) {
			cveSet[cve] = true
		}
	}
	cveRows.Close()
	out.Counts.CVEs = len(cveSet)

	offset := (page - 1) * size
	// #nosec G202 -- only fixed SQL fragments and generated placeholders are concatenated; all values are bound parameters.
	rows, err := s.db.QueryContext(ctx, `SELECT uc.id, uc.identity_key, uc.provider, uc.platform, uc.update_id,
		uc.revision, uc.package_name, uc.architecture, uc.kb, uc.kbs_json, uc.product, uc.build,
		uc.target_version, uc.target_build, uc.title, uc.vendor, uc.classifications_json, uc.severity,
		uc.release_date, uc.source, uc.metadata_time, uc.supersedes_json, uc.superseded_by_json,
		uc.cves_json, uc.first_seen, uc.last_seen FROM update_catalog uc WHERE `+where+` ORDER BY uc.last_seen DESC, uc.id ASC LIMIT ? OFFSET ?`,
		append(append([]any{}, args...), size, offset)...)
	if err != nil {
		return CatalogPage{}, err
	}
	var items []model.UpdateCatalogItem
	for rows.Next() {
		item, serr := scanCatalogItem(rows)
		if serr != nil {
			rows.Close()
			return CatalogPage{}, serr
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return CatalogPage{}, err
	}
	rows.Close()
	if len(items) > 0 {
		ids := make([]string, 0, len(items))
		placeholders := make([]string, 0, len(items))
		obsLoadArgs := make([]any, 0, len(ids)+len(obsArgs))
		for i := range items {
			ids = append(ids, items[i].ID)
			placeholders = append(placeholders, "?")
			obsLoadArgs = append(obsLoadArgs, items[i].ID)
		}
		obsLoadArgs = append(obsLoadArgs, obsArgs...)
		// #nosec G202 -- only fixed SQL fragments and generated placeholders are concatenated; all values are bound parameters.
		oRows, err := s.db.QueryContext(ctx, `SELECT o.catalog_id, o.endpoint_id, o.host, o.agent_id, o.endpoint_os,
			o.provider, o.source, o.state, o.source_status, o.freshness, o.installed_version, o.offered_version,
			o.applicability, o.expected_restart, o.observed_at, o.report_id, o.task_id, o.task_attempt,
			o.sequence, o.boot_id, o.superseded_by_json, o.cves_json
			FROM update_endpoint_observations o WHERE o.catalog_id IN (`+strings.Join(placeholders, ",")+`) AND `+obsWhere+`
			ORDER BY lower(o.host), o.endpoint_id`, obsLoadArgs...)
		if err != nil {
			return CatalogPage{}, err
		}
		obsByCatalog := map[string][]model.UpdateObservation{}
		for oRows.Next() {
			obs, err := scanObservation(oRows)
			if err != nil {
				oRows.Close()
				return CatalogPage{}, err
			}
			obsByCatalog[obs.CatalogID] = append(obsByCatalog[obs.CatalogID], obs)
		}
		if err := oRows.Err(); err != nil {
			oRows.Close()
			return CatalogPage{}, err
		}
		oRows.Close()
		for i := range items {
			applyObservationAggregates(&items[i], obsByCatalog[items[i].ID])
		}
	}
	if items != nil {
		out.Items = items
	}
	return out, nil
}

func buildJoinedCatalogWhere(f CatalogFilter) (string, []any) {
	var clauses []string
	var args []any
	clauses = append(clauses, "1=1")
	state := strings.ToLower(strings.TrimSpace(f.State))
	if state == "" {
		state = model.UpdateStateOffered
	}
	if state != "all" {
		clauses = append(clauses, "lower(o.state) = ?")
		args = append(args, state)
	}
	if v := strings.TrimSpace(f.SourceStatus); v != "" {
		clauses = append(clauses, "lower(o.source_status) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Source); v != "" {
		clauses = append(clauses, "lower(o.source) = lower(?)")
		args = append(args, v)
	}
	for _, tok := range strings.Fields(strings.ToLower(strings.TrimSpace(f.Query))) {
		pat := "%" + tok + "%"
		clauses = append(clauses, `(lower(uc.title || ' ' || uc.update_id || ' ' || uc.package_name || ' ' || uc.kb || ' ' || uc.kbs_json || ' ' || uc.product || ' ' || uc.build || ' ' || uc.target_version || ' ' || uc.target_build || ' ' || uc.vendor || ' ' || uc.cves_json) LIKE ?
			OR lower(o.host) LIKE ? OR lower(o.agent_id) LIKE ?)`)
		args = append(args, pat, pat, pat)
	}
	if v := strings.TrimSpace(f.OS); v != "" {
		pat := "%" + strings.ToLower(v) + "%"
		clauses = append(clauses, `(lower(uc.platform) LIKE ? OR lower(o.endpoint_os) LIKE ? OR EXISTS (SELECT 1 FROM update_endpoint_observations o2 WHERE o2.catalog_id = uc.id AND lower(o2.endpoint_os) LIKE ?))`)
		args = append(args, pat, pat, pat)
	}
	if v := strings.TrimSpace(f.Platform); v != "" {
		clauses = append(clauses, "lower(uc.platform) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Vendor); v != "" {
		clauses = append(clauses, "lower(uc.vendor) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Classification); v != "" {
		clauses = append(clauses, "EXISTS (SELECT 1 FROM json_each(uc.classifications_json) WHERE lower(value) = lower(?))")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Severity); v != "" {
		clauses = append(clauses, "lower(uc.severity) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Group); v != "" {
		clauses = append(clauses, "EXISTS (SELECT 1 FROM asset_owners ao WHERE lower(ao.asset) = lower(o.host) AND lower(ao.team) = lower(?))")
		args = append(args, v)
	}
	if f.MatchNone {
		clauses = append(clauses, "0=1")
	}
	if len(f.EndpointIDs) > 0 {
		ph := make([]string, 0, len(f.EndpointIDs))
		for _, id := range f.EndpointIDs {
			ph = append(ph, "?")
			args = append(args, strings.ToLower(strings.TrimSpace(id)))
		}
		clauses = append(clauses, "lower(o.endpoint_id) IN ("+strings.Join(ph, ",")+")")
	}
	return strings.Join(clauses, " AND "), args
}

func scanCatalogItem(scanner interface{ Scan(...any) error }) (model.UpdateCatalogItem, error) {
	var item model.UpdateCatalogItem
	var classJSON, metaS, superJSON, superByJSON, cvesJSON, kbsJSON, firstS, lastS string
	err := scanner.Scan(&item.ID, &item.IdentityKey, &item.Provider, &item.Platform, &item.UpdateID,
		&item.Revision, &item.PackageName, &item.Architecture, &item.KB, &kbsJSON, &item.Product, &item.Build,
		&item.TargetVersion, &item.TargetBuild, &item.Title, &item.Vendor, &classJSON, &item.Severity,
		&item.ReleaseDate, &item.Source, &metaS, &superJSON, &superByJSON, &cvesJSON, &firstS, &lastS)
	if err != nil {
		return model.UpdateCatalogItem{}, err
	}
	item.Classifications = parseList(classJSON)
	item.KBs = parseList(kbsJSON)
	if len(item.KBs) == 0 && item.KB != "" {
		item.KBs = []string{item.KB}
	}
	item.Supersedes = parseList(superJSON)
	item.SupersededBy = parseList(superByJSON)
	item.CVEs = parseList(cvesJSON)
	if metaS != "" {
		if t, perr := time.Parse(time.RFC3339, metaS); perr == nil {
			item.MetadataTime = &t
		}
	}
	item.FirstSeen, _ = time.Parse(time.RFC3339, firstS)
	item.LastSeen, _ = time.Parse(time.RFC3339, lastS)
	item.StateCounts = map[string]int{}
	item.SourceStatusCounts = map[string]int{}
	return item, nil
}

func cleanTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(s))
	return t
}

func scanObservation(scanner interface{ Scan(...any) error }) (model.UpdateObservation, error) {
	var obs model.UpdateObservation
	var expected int
	var observed, supersededJSON, cvesJSON string
	var catalogID string
	err := scanner.Scan(&catalogID, &obs.EndpointID, &obs.Host, &obs.AgentID, &obs.EndpointOS,
		&obs.Provider, &obs.Source, &obs.State, &obs.SourceStatus, &obs.Freshness,
		&obs.InstalledVersion, &obs.OfferedVersion, &obs.Applicability, &expected, &observed,
		&obs.ReportID, &obs.TaskID, &obs.TaskAttempt, &obs.Sequence, &obs.BootID,
		&supersededJSON, &cvesJSON)
	if err != nil {
		return model.UpdateObservation{}, err
	}
	obs.CatalogID = catalogID
	obs.ExpectedRestart = expected != 0
	obs.ObservedAt = cleanTime(observed)
	obs.SupersededBy = parseList(supersededJSON)
	obs.CVEs = parseList(cvesJSON)
	obs.EligibleForDeployment = obs.State == model.UpdateStateOffered && obs.SourceStatus == model.UpdateSourceFreshComplete
	if obs.EligibleForDeployment {
		obs.BlockedReason = ""
	} else if obs.State != model.UpdateStateOffered {
		obs.BlockedReason = "update_state_" + obs.State
	} else {
		obs.BlockedReason = "source_" + obs.SourceStatus
	}
	return obs, nil
}

func applyObservationAggregates(item *model.UpdateCatalogItem, observations []model.UpdateObservation) {
	item.Observations = observations
	item.EndpointCount = 0
	item.FreshEndpointCount = 0
	item.DeployableEndpointCount = 0
	item.StateCounts = map[string]int{}
	item.SourceStatusCounts = map[string]int{}
	endpoints := map[string]bool{}
	osSet := map[string]bool{}
	var endpointNames []string
	var osNames []string
	for _, obs := range observations {
		if !endpoints[obs.EndpointID] {
			endpoints[obs.EndpointID] = true
			item.EndpointCount++
			if obs.Host != "" {
				endpointNames = append(endpointNames, obs.Host)
			}
		}
		item.StateCounts[obs.State]++
		item.SourceStatusCounts[obs.SourceStatus]++
		if obs.SourceStatus == model.UpdateSourceFreshComplete {
			item.FreshEndpointCount++
		}
		if obs.EligibleForDeployment {
			item.DeployableEndpointCount++
		}
		if obs.EndpointOS != "" && !osSet[obs.EndpointOS] {
			osSet[obs.EndpointOS] = true
			osNames = append(osNames, obs.EndpointOS)
		}
	}
	sort.Strings(endpointNames)
	sort.Strings(osNames)
	item.Endpoints = uniqueSorted(endpointNames)
	item.OperatingSystems = uniqueSorted(osNames)
	item.Deployable = item.DeployableEndpointCount > 0
}

func (s *Store) GetCatalog(ctx context.Context, id string) (model.UpdateCatalogItem, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return model.UpdateCatalogItem{}, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT uc.id, uc.identity_key, uc.provider, uc.platform, uc.update_id,
		uc.revision, uc.package_name, uc.architecture, uc.kb, uc.kbs_json, uc.product, uc.build,
		uc.target_version, uc.target_build, uc.title, uc.vendor, uc.classifications_json, uc.severity,
		uc.release_date, uc.source, uc.metadata_time, uc.supersedes_json, uc.superseded_by_json,
		uc.cves_json, uc.first_seen, uc.last_seen FROM update_catalog uc WHERE uc.id = ? OR uc.identity_key = ?`, id, id)
	item, err := scanCatalogItem(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.UpdateCatalogItem{}, ErrNotFound
	}
	if err != nil {
		return model.UpdateCatalogItem{}, err
	}
	// #nosec G202 -- only fixed SQL fragments and generated placeholders are concatenated; all values are bound parameters.
	rows, err := s.db.QueryContext(ctx, `SELECT o.catalog_id, o.endpoint_id, o.host, o.agent_id, o.endpoint_os,
		o.provider, o.source, o.state, o.source_status, o.freshness, o.installed_version, o.offered_version,
		o.applicability, o.expected_restart, o.observed_at, o.report_id, o.task_id, o.task_attempt,
		o.sequence, o.boot_id, o.superseded_by_json, o.cves_json
		FROM update_endpoint_observations o WHERE o.catalog_id = ? ORDER BY lower(o.host), o.endpoint_id`, item.ID)
	if err != nil {
		return model.UpdateCatalogItem{}, err
	}
	defer rows.Close()
	var observations []model.UpdateObservation
	for rows.Next() {
		obs, err := scanObservation(rows)
		if err != nil {
			return model.UpdateCatalogItem{}, err
		}
		observations = append(observations, obs)
	}
	if err := rows.Err(); err != nil {
		return model.UpdateCatalogItem{}, err
	}
	applyObservationAggregates(&item, observations)
	return item, nil
}

type EndpointFilter struct {
	State        string
	SourceStatus string
	Source       string
	Provider     string
	Severity     string
	Query        string
	Page         int
	PageSize     int
}

type EndpointUpdatesResult struct {
	EndpointID         string                    `json:"endpoint_id"`
	Host               string                    `json:"host"`
	AgentID            string                    `json:"agent_id,omitempty"`
	EndpointOS         string                    `json:"endpoint_os,omitempty"`
	Status             string                    `json:"status"`
	Sources            []model.UpdateSourceState `json:"sources"`
	Items              []model.UpdateObservation `json:"items"`
	Total              int                       `json:"total"`
	Page               int                       `json:"page"`
	PageSize           int                       `json:"page_size"`
	Pages              int                       `json:"pages"`
	StateCounts        map[string]int            `json:"state_counts"`
	SourceStatusCounts map[string]int            `json:"source_status_counts"`
	Counts             UpdateCounts              `json:"counts"`
	Generated          string                    `json:"generated"`
}

func aggregateSourceStatus(sources []model.UpdateSourceState) string {
	if len(sources) == 0 {
		return model.UpdateSourceUnknown
	}
	hasFreshComplete := false
	for _, src := range sources {
		if src.Status == model.UpdateSourceFreshComplete {
			hasFreshComplete = true
			break
		}
	}
	priority := []string{model.UpdateSourceUnreachable, model.UpdateSourceUnknown, model.UpdateSourcePartial, model.UpdateSourceUnsupported, model.UpdateSourceStale, model.UpdateSourceFreshComplete}
	for _, want := range priority {
		for _, src := range sources {
			if src.Status != want {
				continue
			}
			// An optional application adapter reporting "not installed /
			// unsupported target" must not poison the freshness of a healthy
			// OS update source on the same endpoint (for example a Windows
			// Server without Microsoft Edge still has fresh WUA evidence).
			if hasFreshComplete && src.Provider == "windows_app" && want == model.UpdateSourceUnsupported {
				continue
			}
			return want
		}
	}
	return sources[0].Status
}

func (s *Store) EndpointUpdates(ctx context.Context, asset string, f EndpointFilter) (EndpointUpdatesResult, bool, error) {
	asset = strings.TrimSpace(asset)
	if asset == "" {
		return EndpointUpdatesResult{}, false, nil
	}
	lower := strings.ToLower(asset)
	var endpointID string
	err := s.db.QueryRowContext(ctx, `SELECT endpoint_id FROM update_endpoint_sources
		WHERE lower(endpoint_id) = lower(?) OR lower(host) = lower(?) OR lower(agent_id) = lower(?)
		   OR endpoint_id = ? OR endpoint_id = ?
		ORDER BY observed_at DESC LIMIT 1`,
		asset, lower, lower, "agent:"+lower, "host:"+lower).Scan(&endpointID)
	if errors.Is(err, sql.ErrNoRows) {
		err = s.db.QueryRowContext(ctx, `SELECT endpoint_id FROM update_endpoint_observations
			WHERE lower(endpoint_id) = lower(?) OR lower(host) = lower(?) OR lower(agent_id) = lower(?)
			   OR endpoint_id = ? OR endpoint_id = ?
			ORDER BY observed_at DESC LIMIT 1`,
			asset, lower, lower, "agent:"+lower, "host:"+lower).Scan(&endpointID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointUpdatesResult{}, false, nil
	}
	if err != nil {
		return EndpointUpdatesResult{}, false, err
	}
	page, size := normalizePage(f.Page, f.PageSize, 50, 500)
	out := EndpointUpdatesResult{
		EndpointID: endpointID, Page: page, PageSize: size,
		StateCounts: map[string]int{}, SourceStatusCounts: map[string]int{},
		Items: []model.UpdateObservation{}, Sources: []model.UpdateSourceState{},
		Generated: s.now().UTC().Format(time.RFC3339),
	}
	srcRows, err := s.db.QueryContext(ctx, `SELECT endpoint_id, host, agent_id, endpoint_os, provider, platform,
		source, status, reason, freshness, fresh_complete, observed_at, metadata_time, report_id,
		task_id, task_attempt, sequence, boot_id, candidate_count
		FROM update_endpoint_sources WHERE endpoint_id = ? ORDER BY provider, source`, endpointID)
	if err != nil {
		return EndpointUpdatesResult{}, false, err
	}
	for srcRows.Next() {
		var src model.UpdateSourceState
		var fresh int
		var observed, metaS string
		if err := srcRows.Scan(&src.EndpointID, &src.Host, &src.AgentID, &src.EndpointOS, &src.Provider,
			&src.Platform, &src.Source, &src.Status, &src.Reason, &src.Freshness, &fresh, &observed,
			&metaS, &src.ReportID, &src.TaskID, &src.TaskAttempt, &src.Sequence, &src.BootID, &src.CandidateCount); err != nil {
			srcRows.Close()
			return EndpointUpdatesResult{}, false, err
		}
		src.FreshComplete = fresh != 0
		src.Fresh = src.FreshComplete
		src.ObservedAt = cleanTime(observed)
		if metaS != "" {
			if t, perr := time.Parse(time.RFC3339, metaS); perr == nil {
				src.MetadataTime = &t
			}
		}
		out.Sources = append(out.Sources, src)
		if out.Host == "" {
			out.Host = src.Host
			out.AgentID = src.AgentID
			out.EndpointOS = src.EndpointOS
		}
	}
	if err := srcRows.Err(); err != nil {
		srcRows.Close()
		return EndpointUpdatesResult{}, false, err
	}
	srcRows.Close()
	out.Status = aggregateSourceStatus(out.Sources)

	baseWhere := `o.endpoint_id = ?`
	baseArgs := []any{endpointID}
	stateFilter := strings.ToLower(strings.TrimSpace(f.State))
	if stateFilter == "" {
		stateFilter = model.UpdateStateOffered
	}
	whereParts := []string{baseWhere}
	args := append([]any{}, baseArgs...)
	if stateFilter != "all" {
		whereParts = append(whereParts, "lower(o.state) = ?")
		args = append(args, stateFilter)
	}
	if v := strings.TrimSpace(f.SourceStatus); v != "" {
		whereParts = append(whereParts, "lower(o.source_status) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Source); v != "" {
		whereParts = append(whereParts, "lower(o.source) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Provider); v != "" {
		whereParts = append(whereParts, "lower(o.provider) = lower(?)")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Severity); v != "" {
		whereParts = append(whereParts, "lower(uc.severity) = lower(?)")
		args = append(args, v)
	}
	for _, tok := range strings.Fields(strings.ToLower(strings.TrimSpace(f.Query))) {
		pat := "%" + tok + "%"
		whereParts = append(whereParts, `lower(uc.title || ' ' || uc.update_id || ' ' || uc.package_name || ' ' || uc.kb || ' ' || uc.vendor || ' ' || uc.cves_json) LIKE ?`)
		args = append(args, pat)
	}
	where := strings.Join(whereParts, " AND ")
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM update_endpoint_observations o
		JOIN update_catalog uc ON uc.id = o.catalog_id WHERE `+where, args...).Scan(&out.Total); err != nil {
		return EndpointUpdatesResult{}, false, err
	}
	out.Pages = (out.Total + size - 1) / size
	if out.Pages == 0 {
		out.Pages = 1
	}
	if page > out.Pages {
		page = out.Pages
		out.Page = page
	}
	// Full endpoint state/source-status counts independent of the requested state filter.
	allRows, err := s.db.QueryContext(ctx, `SELECT lower(o.state), COUNT(*) FROM update_endpoint_observations o WHERE o.endpoint_id = ? GROUP BY lower(o.state)`, endpointID)
	if err != nil {
		return EndpointUpdatesResult{}, false, err
	}
	for allRows.Next() {
		var st string
		var n int
		if err := allRows.Scan(&st, &n); err != nil {
			allRows.Close()
			return EndpointUpdatesResult{}, false, err
		}
		out.StateCounts[st] = n
	}
	allRows.Close()
	statusCountRows, err := s.db.QueryContext(ctx, `SELECT lower(o.source_status), COUNT(*) FROM update_endpoint_observations o WHERE o.endpoint_id = ? GROUP BY lower(o.source_status)`, endpointID)
	if err != nil {
		return EndpointUpdatesResult{}, false, err
	}
	for statusCountRows.Next() {
		var st string
		var n int
		if err := statusCountRows.Scan(&st, &n); err != nil {
			statusCountRows.Close()
			return EndpointUpdatesResult{}, false, err
		}
		out.SourceStatusCounts[st] = n
	}
	statusCountRows.Close()

	offset := (page - 1) * size
	// #nosec G202 -- only fixed SQL fragments and generated placeholders are concatenated; all values are bound parameters.
	rows, err := s.db.QueryContext(ctx, `SELECT o.catalog_id, o.endpoint_id, o.host, o.agent_id, o.endpoint_os,
		o.provider, o.source, o.state, o.source_status, o.freshness, o.installed_version, o.offered_version,
		o.applicability, o.expected_restart, o.observed_at, o.report_id, o.task_id, o.task_attempt,
		o.sequence, o.boot_id, o.superseded_by_json, o.cves_json
		FROM update_endpoint_observations o JOIN update_catalog uc ON uc.id = o.catalog_id
		WHERE `+where+` ORDER BY lower(coalesce(uc.title, uc.update_id)), uc.id, o.endpoint_id LIMIT ? OFFSET ?`,
		append(append([]any{}, args...), size, offset)...)
	if err != nil {
		return EndpointUpdatesResult{}, false, err
	}
	for rows.Next() {
		obs, err := scanObservation(rows)
		if err != nil {
			rows.Close()
			return EndpointUpdatesResult{}, false, err
		}
		out.Items = append(out.Items, obs)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return EndpointUpdatesResult{}, false, err
	}
	rows.Close()
	out.Counts.Updates = out.Total
	out.Counts.Observations = out.Total
	out.Counts.Endpoints = 1
	if len(out.Sources) > 0 {
		out.Counts.BySourceStatus = map[string]int{}
		for _, src := range out.Sources {
			out.Counts.BySourceStatus[src.Status]++
		}
	}
	if out.Counts.ByState == nil {
		out.Counts.ByState = map[string]int{}
	}
	for state, n := range out.StateCounts {
		out.Counts.ByState[state] = n
	}
	return out, true, nil
}

// CurrentCandidate resolves a concrete current offered observation and catalog
// item. Stale/partial/unknown/hidden/superseded/installed evidence fails closed.
func (s *Store) CurrentCandidate(ctx context.Context, catalogID, endpoint string) (model.UpdateCatalogItem, model.UpdateObservation, error) {
	item, err := s.GetCatalog(ctx, catalogID)
	if err != nil {
		return model.UpdateCatalogItem{}, model.UpdateObservation{}, err
	}
	lowerEndpoint := strings.ToLower(strings.TrimSpace(endpoint))
	for _, obs := range item.Observations {
		if !strings.EqualFold(obs.EndpointID, endpoint) && !strings.EqualFold(obs.Host, endpoint) &&
			!strings.EqualFold(obs.AgentID, endpoint) && strings.ToLower(obs.EndpointID) != "agent:"+lowerEndpoint &&
			strings.ToLower(obs.EndpointID) != "host:"+lowerEndpoint {
			continue
		}
		if obs.State != model.UpdateStateOffered {
			return model.UpdateCatalogItem{}, model.UpdateObservation{}, fmt.Errorf("%w: update state is %s", ErrNotEligible, obs.State)
		}
		if obs.SourceStatus != model.UpdateSourceFreshComplete {
			return model.UpdateCatalogItem{}, model.UpdateObservation{}, fmt.Errorf("%w: source status is %s", ErrNotEligible, obs.SourceStatus)
		}
		// Re-check the source row itself so a partial/failed refresh cannot be
		// bypassed even if a stale observation row survived.
		var status string
		err := s.db.QueryRowContext(ctx, `SELECT status FROM update_endpoint_sources
			WHERE endpoint_id = ? AND provider = ? AND source = ?`, obs.EndpointID, obs.Provider, obs.Source).Scan(&status)
		if err != nil || status != model.UpdateSourceFreshComplete {
			st := status
			if st == "" {
				st = model.UpdateSourceUnknown
			}
			return model.UpdateCatalogItem{}, model.UpdateObservation{}, fmt.Errorf("%w: current source status is %s", ErrNotEligible, st)
		}
		return item, obs, nil
	}
	return model.UpdateCatalogItem{}, model.UpdateObservation{}, ErrNotFound
}

// UpdateOperationRequest is the typed reference for a future update-centric
// operation request (preview/start enforcement arrives in Prompt 23). It names
// a concrete current candidate and the exact approved snapshot observation.
type UpdateOperationRequest struct {
	CatalogID          string    `json:"catalog_id"`
	EndpointID         string    `json:"endpoint_id"`
	Host               string    `json:"host"`
	SnapshotObservedAt time.Time `json:"snapshot_observed_at"`
	SourceStatus       string    `json:"source_status"`
	State              string    `json:"state"`
	Provider           string    `json:"provider"`
	Platform           string    `json:"platform"`
	UpdateID           string    `json:"update_id"`
	Revision           string    `json:"revision,omitempty"`
	PackageName        string    `json:"package_name,omitempty"`
	Architecture       string    `json:"architecture,omitempty"`
	KB                 string    `json:"kb,omitempty"`
	KBs                []string  `json:"kbs,omitempty"`
	Product            string    `json:"product,omitempty"`
	Build              string    `json:"build,omitempty"`
	TargetVersion      string    `json:"target_version,omitempty"`
	TargetBuild        string    `json:"target_build,omitempty"`
	Title              string    `json:"title,omitempty"`
	Vendor             string    `json:"vendor,omitempty"`
	Severity           string    `json:"severity"`
	Source             string    `json:"source,omitempty"`
	CVEs               []string  `json:"cves,omitempty"`
	Supersedes         []string  `json:"supersedes,omitempty"`
	SupersededBy       []string  `json:"superseded_by,omitempty"`
	ExpectedRestart    bool      `json:"expected_restart,omitempty"`
	InstalledVersion   string    `json:"installed_version"`
	OfferedVersion     string    `json:"offered_version"`
}

func (r UpdateOperationRequest) Validate() error {
	if strings.TrimSpace(r.CatalogID) == "" || strings.TrimSpace(r.EndpointID) == "" || strings.TrimSpace(r.UpdateID) == "" {
		return fmt.Errorf("%w: catalog_id, endpoint_id and update_id are required", ErrNotEligible)
	}
	if r.SourceStatus != model.UpdateSourceFreshComplete || r.State != model.UpdateStateOffered {
		return fmt.Errorf("%w: candidate must be a fresh_complete offered snapshot", ErrNotEligible)
	}
	if r.SnapshotObservedAt.IsZero() {
		return fmt.Errorf("%w: snapshot_observed_at is required", ErrNotEligible)
	}
	if strings.TrimSpace(r.Platform) == "" || strings.TrimSpace(r.Provider) == "" {
		return fmt.Errorf("%w: provider and platform are required", ErrNotEligible)
	}
	return nil
}

func (s *Store) CandidateOperationRequest(ctx context.Context, catalogID, endpoint string) (UpdateOperationRequest, error) {
	item, obs, err := s.CurrentCandidate(ctx, catalogID, endpoint)
	if err != nil {
		return UpdateOperationRequest{}, err
	}
	req := UpdateOperationRequest{
		CatalogID: item.ID, EndpointID: obs.EndpointID, Host: obs.Host,
		SnapshotObservedAt: obs.ObservedAt, SourceStatus: obs.SourceStatus, State: obs.State,
		Provider: item.Provider, Platform: item.Platform, UpdateID: item.UpdateID, Revision: item.Revision,
		PackageName: item.PackageName, Architecture: item.Architecture, KB: item.KB, KBs: append([]string(nil), item.KBs...),
		Product: item.Product, Build: item.Build,
		TargetVersion: item.TargetVersion, TargetBuild: item.TargetBuild, Title: item.Title,
		Vendor: item.Vendor, Severity: item.Severity, Source: item.Source, CVEs: append([]string(nil), item.CVEs...),
		Supersedes: append([]string(nil), item.Supersedes...), SupersededBy: append([]string(nil), item.SupersededBy...),
		ExpectedRestart: obs.ExpectedRestart, InstalledVersion: obs.InstalledVersion, OfferedVersion: obs.OfferedVersion,
	}
	if err := req.Validate(); err != nil {
		return UpdateOperationRequest{}, err
	}
	return req, nil
}
