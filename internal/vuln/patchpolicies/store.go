package patchpolicies

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type Policy struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	Description      string     `json:"description"`
	State            string     `json:"state"`
	Revision         int        `json:"revision"`
	ApprovedRevision int        `json:"approved_revision"`
	ApprovedBy       string     `json:"approved_by,omitempty"`
	ApprovedAt       *time.Time `json:"approved_at,omitempty"`
	PausedBy         string     `json:"paused_by,omitempty"`
	PausedAt         *time.Time `json:"paused_at,omitempty"`
	ArchivedBy       string     `json:"archived_by,omitempty"`
	ArchivedAt       *time.Time `json:"archived_at,omitempty"`
	TemplateKey      string     `json:"template_key,omitempty"`
	Config           Config     `json:"config"`
	CreatedBy        string     `json:"created_by"`
	UpdatedBy        string     `json:"updated_by"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
	LastEvaluatedAt  *time.Time `json:"last_evaluated_at,omitempty"`
}

func (p Policy) Archived() bool { return p.State == StateArchived }

func (p Policy) Expired(now time.Time) bool {
	return p.Config.ExpiresAt != nil && !now.UTC().Before(p.Config.ExpiresAt.UTC())
}

type PolicyInput struct {
	Name             string `json:"name"`
	Description      string `json:"description"`
	TemplateKey      string `json:"template_key,omitempty"`
	Config           Config `json:"config"`
	ExpectedRevision *int   `json:"expected_revision,omitempty"`
	Actor            string `json:"-"`
}

type Revision struct {
	PolicyID         string    `json:"policy_id"`
	Revision         int       `json:"revision"`
	Name             string    `json:"name"`
	Description      string    `json:"description"`
	State            string    `json:"state"`
	ApprovedRevision int       `json:"approved_revision"`
	Config           Config    `json:"config"`
	Actor            string    `json:"actor"`
	CreatedAt        time.Time `json:"created_at"`
}

type Occurrence struct {
	ID                  string            `json:"id"`
	PolicyID            string            `json:"policy_id"`
	PolicyName          string            `json:"policy_name,omitempty"`
	PolicyRevision      int               `json:"policy_revision"`
	ApprovedRevision    int               `json:"approved_revision"`
	OccurrenceAt        time.Time         `json:"occurrence_at"`
	Attempt             int               `json:"attempt"`
	State               string            `json:"state"`
	Reason              string            `json:"reason,omitempty"`
	Blockers            []string          `json:"blockers,omitempty"`
	WindowStart         time.Time         `json:"window_start"`
	WindowEnd           time.Time         `json:"window_end"`
	ManifestID          string            `json:"manifest_id,omitempty"`
	ManifestDigest      string            `json:"manifest_digest,omitempty"`
	PreviewID           string            `json:"preview_id,omitempty"`
	CampaignID          string            `json:"campaign_id,omitempty"`
	OperationIDs        []string          `json:"operation_ids,omitempty"`
	SelectedUpdateIDs   []string          `json:"selected_update_ids,omitempty"`
	SelectedEndpointIDs []string          `json:"selected_endpoint_ids,omitempty"`
	ExclusionsByReason  map[string]int    `json:"exclusions_by_reason,omitempty"`
	RetryUntil          *time.Time        `json:"retry_until,omitempty"`
	RetryEndpointIDs    []string          `json:"retry_endpoint_ids,omitempty"`
	RingState           *RolloutRingState `json:"ring_state,omitempty"`
	CreatedAt           time.Time         `json:"created_at"`
	UpdatedAt           time.Time         `json:"updated_at"`
}

type Store struct {
	db *sql.DB
}

func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("patchpolicies: nil database")
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS patch_policies (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'draft',
			revision INTEGER NOT NULL DEFAULT 1,
			approved_revision INTEGER NOT NULL DEFAULT 0,
			approved_by TEXT NOT NULL DEFAULT '',
			approved_at TEXT,
			paused_by TEXT NOT NULL DEFAULT '',
			paused_at TEXT,
			archived_by TEXT NOT NULL DEFAULT '',
			archived_at TEXT,
			template_key TEXT NOT NULL DEFAULT '',
			config_json TEXT NOT NULL,
			created_by TEXT NOT NULL DEFAULT '',
			updated_by TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			last_evaluated_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS patch_policy_revisions (
			policy_id TEXT NOT NULL,
			revision INTEGER NOT NULL,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL,
			approved_revision INTEGER NOT NULL DEFAULT 0,
			config_json TEXT NOT NULL,
			actor TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			PRIMARY KEY (policy_id, revision)
		)`,
		`CREATE TABLE IF NOT EXISTS patch_policy_occurrences (
			id TEXT PRIMARY KEY,
			policy_id TEXT NOT NULL,
			policy_name TEXT NOT NULL DEFAULT '',
			policy_revision INTEGER NOT NULL DEFAULT 0,
			approved_revision INTEGER NOT NULL DEFAULT 0,
			occurrence_at TEXT NOT NULL,
			attempt INTEGER NOT NULL DEFAULT 0,
			state TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			blockers_json TEXT NOT NULL DEFAULT '[]',
			window_start TEXT NOT NULL,
			window_end TEXT NOT NULL,
			manifest_id TEXT NOT NULL DEFAULT '',
			manifest_digest TEXT NOT NULL DEFAULT '',
			preview_id TEXT NOT NULL DEFAULT '',
			campaign_id TEXT NOT NULL DEFAULT '',
			operation_ids_json TEXT NOT NULL DEFAULT '[]',
			selected_update_ids_json TEXT NOT NULL DEFAULT '[]',
			selected_endpoint_ids_json TEXT NOT NULL DEFAULT '[]',
			exclusions_json TEXT NOT NULL DEFAULT '{}',
			retry_until TEXT,
			retry_endpoint_ids_json TEXT NOT NULL DEFAULT '[]',
			ring_state_json TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			UNIQUE(policy_id, occurrence_at, attempt)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_patch_policy_occurrences_policy ON patch_policy_occurrences(policy_id, occurrence_at DESC, attempt DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_patch_policy_occurrences_state ON patch_policy_occurrences(state, occurrence_at)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return nil, err
		}
	}
	if _, err := db.Exec(`ALTER TABLE patch_policy_occurrences ADD COLUMN ring_state_json TEXT NOT NULL DEFAULT ''`); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return nil, err
	}
	return &Store{db: db}, nil
}

func newPolicyID() (string, error) {
	var b [8]byte
	counter := time.Now().UnixNano()
	for i := 0; i < 8; i++ {
		b[i] = byte(counter >> (i * 8)) // #nosec G115 -- intentional low-byte extraction for a local process-unique ID
	}
	return "PPL-" + strings.ToUpper(hex.EncodeToString(b[:])), nil
}

var idCounter uint64

func policyID() string {
	idCounter++
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d|%d", time.Now().UnixNano(), idCounter)))
	return "PPL-" + strings.ToUpper(hex.EncodeToString(sum[:8]))
}

func occurrenceID(policyID, occurrenceAt string, attempt int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", policyID, occurrenceAt, attempt)))
	return "POC-" + strings.ToUpper(hex.EncodeToString(sum[:8]))
}

func cleanPolicyInput(in PolicyInput) (PolicyInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	if len([]rune(in.Name)) == 0 || !nameRE.MatchString(in.Name) || len(in.Name) > 120 {
		return PolicyInput{}, fmt.Errorf("%w: name must be a readable policy name up to 80 characters", ErrInvalidPolicy)
	}
	if len([]rune(in.Description)) > 1000 {
		return PolicyInput{}, fmt.Errorf("%w: description is limited to 1000 characters", ErrInvalidPolicy)
	}
	in.TemplateKey = strings.TrimSpace(in.TemplateKey)
	if in.TemplateKey != "" {
		matched := false
		for _, tpl := range Templates() {
			if tpl.Key == in.TemplateKey {
				matched = true
				break
			}
		}
		if !matched {
			return PolicyInput{}, fmt.Errorf("%w: unknown template_key", ErrInvalidPolicy)
		}
	}
	cfg, err := ValidateConfig(in.Config)
	if err != nil {
		return PolicyInput{}, err
	}
	in.Config = cfg
	return in, nil
}

func (s *Store) Create(ctx context.Context, in PolicyInput, now time.Time) (Policy, error) {
	clean, err := cleanPolicyInput(in)
	if err != nil {
		return Policy{}, err
	}
	now = now.UTC()
	id := policyID()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Policy{}, err
	}
	defer tx.Rollback()
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_policies WHERE lower(name)=lower(?) AND state<>?`, clean.Name, StateArchived).Scan(&existing); err != nil {
		return Policy{}, err
	}
	if existing > 0 {
		return Policy{}, ErrNameExists
	}
	cfgRaw, _ := json.Marshal(clean.Config)
	ts := now.Format(time.RFC3339Nano)
	p := Policy{
		ID: id, Name: clean.Name, Description: clean.Description, State: StateDraft, Revision: 1,
		TemplateKey: clean.TemplateKey, Config: clean.Config, CreatedBy: clean.Actor, UpdatedBy: clean.Actor,
		CreatedAt: now, UpdatedAt: now,
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_policies
		(id, name, description, state, revision, approved_revision, template_key, config_json, created_by, updated_by, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, p.Description, p.State, p.Revision, 0, p.TemplateKey, string(cfgRaw), p.CreatedBy, p.UpdatedBy, ts, ts); err != nil {
		return Policy{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_policy_revisions
		(policy_id, revision, name, description, state, approved_revision, config_json, actor, created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`, p.ID, p.Revision, p.Name, p.Description, p.State, 0, string(cfgRaw), clean.Actor, ts); err != nil {
		return Policy{}, err
	}
	if err := tx.Commit(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

const policyColumns = `id, name, description, state, revision, approved_revision, approved_by, approved_at,
	paused_by, paused_at, archived_by, archived_at, template_key, config_json, created_by, updated_by,
	created_at, updated_at, last_evaluated_at`

func parseTimePtr(raw sql.NullString) *time.Time {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw.String)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}

func parseTime(raw string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, raw)
	return t.UTC()
}

func scanPolicy(scanner interface{ Scan(...any) error }) (Policy, error) {
	var p Policy
	var cfgRaw, createdRaw, updatedRaw string
	var approvedAt, pausedAt, archivedAt, lastEval sql.NullString
	if err := scanner.Scan(&p.ID, &p.Name, &p.Description, &p.State, &p.Revision, &p.ApprovedRevision,
		&p.ApprovedBy, &approvedAt, &p.PausedBy, &pausedAt, &p.ArchivedBy, &archivedAt, &p.TemplateKey,
		&cfgRaw, &p.CreatedBy, &p.UpdatedBy, &createdRaw, &updatedRaw, &lastEval); err != nil {
		return Policy{}, err
	}
	if err := json.Unmarshal([]byte(cfgRaw), &p.Config); err != nil {
		return Policy{}, fmt.Errorf("patchpolicies: invalid stored config: %w", err)
	}
	p.ApprovedAt = parseTimePtr(approvedAt)
	p.PausedAt = parseTimePtr(pausedAt)
	p.ArchivedAt = parseTimePtr(archivedAt)
	p.LastEvaluatedAt = parseTimePtr(lastEval)
	p.CreatedAt = parseTime(createdRaw)
	p.UpdatedAt = parseTime(updatedRaw)
	return p, nil
}

func (s *Store) Get(ctx context.Context, id string) (Policy, error) {
	p, err := scanPolicy(s.db.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM patch_policies WHERE lower(id)=lower(?)`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{}, ErrNotFound
	}
	return p, err
}

func (s *Store) List(ctx context.Context, includeArchived bool) ([]Policy, error) {
	q := `SELECT ` + policyColumns + ` FROM patch_policies`
	if !includeArchived {
		q += ` WHERE state<>'archived'`
	}
	q += ` ORDER BY CASE WHEN state='archived' THEN 1 ELSE 0 END, lower(name), id`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Policy{}
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) Update(ctx context.Context, id string, in PolicyInput, now time.Time) (Policy, error) {
	clean, err := cleanPolicyInput(in)
	if err != nil {
		return Policy{}, err
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Policy{}, err
	}
	defer tx.Rollback()
	cur, err := scanPolicy(tx.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM patch_policies WHERE lower(id)=lower(?)`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{}, ErrNotFound
	}
	if err != nil {
		return Policy{}, err
	}
	if cur.Archived() {
		return Policy{}, ErrArchived
	}
	if clean.ExpectedRevision != nil && *clean.ExpectedRevision != cur.Revision {
		return Policy{}, ErrRevisionConflict
	}
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_policies WHERE lower(name)=lower(?) AND state<>? AND lower(id)<>lower(?)`, clean.Name, StateArchived, cur.ID).Scan(&existing); err != nil {
		return Policy{}, err
	}
	if existing > 0 {
		return Policy{}, ErrNameExists
	}
	cur.Name, cur.Description, cur.Config = clean.Name, clean.Description, clean.Config
	cur.TemplateKey = clean.TemplateKey
	cur.Revision++
	// Editing any policy requires fresh review; an enabled policy becomes a
	// draft immediately so a changed rule cannot dispatch under old approval.
	cur.State = StateDraft
	cur.ApprovedRevision = 0
	cur.ApprovedBy = ""
	cur.ApprovedAt = nil
	cur.UpdatedBy = clean.Actor
	cur.UpdatedAt = now
	cur.LastEvaluatedAt = nil
	cfgRaw, _ := json.Marshal(cur.Config)
	ts := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `UPDATE patch_policies SET name=?, description=?, state=?, revision=?, approved_revision=0,
		approved_by='', approved_at=NULL, template_key=?, config_json=?, updated_by=?, updated_at=?, last_evaluated_at=NULL
		WHERE lower(id)=lower(?)`,
		cur.Name, cur.Description, cur.State, cur.Revision, cur.TemplateKey, string(cfgRaw), cur.UpdatedBy, ts, cur.ID); err != nil {
		return Policy{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_policy_revisions
		(policy_id, revision, name, description, state, approved_revision, config_json, actor, created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`, cur.ID, cur.Revision, cur.Name, cur.Description, cur.State, 0, string(cfgRaw), clean.Actor, ts); err != nil {
		return Policy{}, err
	}
	if err := tx.Commit(); err != nil {
		return Policy{}, err
	}
	return cur, nil
}

func snapshotRevisionTx(ctx context.Context, tx *sql.Tx, p Policy, actor string, now time.Time) error {
	cfgRaw, _ := json.Marshal(p.Config)
	_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO patch_policy_revisions
		(policy_id, revision, name, description, state, approved_revision, config_json, actor, created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`, p.ID, p.Revision, p.Name, p.Description, p.State, p.ApprovedRevision, string(cfgRaw), actor, now.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *Store) Approve(ctx context.Context, id, actor string, expectedRevision *int, now time.Time) (Policy, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Policy{}, err
	}
	defer tx.Rollback()
	cur, err := scanPolicy(tx.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM patch_policies WHERE lower(id)=lower(?)`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{}, ErrNotFound
	}
	if err != nil {
		return Policy{}, err
	}
	if cur.Archived() {
		return Policy{}, ErrArchived
	}
	if cur.State != StateDraft {
		return Policy{}, ErrInvalidState
	}
	if expectedRevision != nil && *expectedRevision != cur.Revision {
		return Policy{}, ErrRevisionConflict
	}
	if cur.Expired(now) {
		return Policy{}, ErrExpired
	}
	cur.State = StateEnabled
	cur.ApprovedRevision = cur.Revision
	cur.ApprovedBy = actor
	cur.ApprovedAt = &now
	cur.PausedBy, cur.PausedAt = "", nil
	cur.UpdatedBy = actor
	cur.UpdatedAt = now
	cur.LastEvaluatedAt = &now
	ts := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `UPDATE patch_policies SET state=?, approved_revision=?, approved_by=?, approved_at=?, paused_by='',
		paused_at=NULL, updated_by=?, updated_at=?, last_evaluated_at=? WHERE lower(id)=lower(?)`,
		cur.State, cur.ApprovedRevision, cur.ApprovedBy, ts, cur.UpdatedBy, ts, ts, cur.ID); err != nil {
		return Policy{}, err
	}
	if err := snapshotRevisionTx(ctx, tx, cur, actor, now); err != nil {
		return Policy{}, err
	}
	if err := tx.Commit(); err != nil {
		return Policy{}, err
	}
	return cur, nil
}

func (s *Store) Pause(ctx context.Context, id, actor string, now time.Time) (Policy, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Policy{}, err
	}
	defer tx.Rollback()
	cur, err := scanPolicy(tx.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM patch_policies WHERE lower(id)=lower(?)`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{}, ErrNotFound
	}
	if err != nil {
		return Policy{}, err
	}
	if cur.State == StatePaused {
		return cur, nil
	}
	if cur.State != StateEnabled {
		return Policy{}, ErrInvalidState
	}
	cur.State = StatePaused
	cur.PausedBy = actor
	cur.PausedAt = &now
	cur.UpdatedBy = actor
	cur.UpdatedAt = now
	ts := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `UPDATE patch_policies SET state=?, paused_by=?, paused_at=?, updated_by=?, updated_at=? WHERE lower(id)=lower(?)`,
		cur.State, cur.PausedBy, ts, cur.UpdatedBy, ts, cur.ID); err != nil {
		return Policy{}, err
	}
	if err := snapshotRevisionTx(ctx, tx, cur, actor, now); err != nil {
		return Policy{}, err
	}
	if err := tx.Commit(); err != nil {
		return Policy{}, err
	}
	return cur, nil
}

func (s *Store) Resume(ctx context.Context, id, actor string, now time.Time) (Policy, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Policy{}, err
	}
	defer tx.Rollback()
	cur, err := scanPolicy(tx.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM patch_policies WHERE lower(id)=lower(?)`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{}, ErrNotFound
	}
	if err != nil {
		return Policy{}, err
	}
	if cur.State == StateEnabled {
		return cur, nil
	}
	if cur.State != StatePaused {
		return Policy{}, ErrInvalidState
	}
	if cur.ApprovedRevision != cur.Revision || cur.Revision == 0 {
		return Policy{}, fmt.Errorf("%w: policy revision changed while paused; approve a fresh revision", ErrInvalidState)
	}
	if cur.Expired(now) {
		return Policy{}, ErrExpired
	}
	cur.State = StateEnabled
	cur.PausedBy, cur.PausedAt = "", nil
	cur.UpdatedBy = actor
	cur.UpdatedAt = now
	// Resume only future occurrences.
	cur.LastEvaluatedAt = &now
	ts := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `UPDATE patch_policies SET state=?, paused_by='', paused_at=NULL, updated_by=?, updated_at=?, last_evaluated_at=? WHERE lower(id)=lower(?)`,
		cur.State, cur.UpdatedBy, ts, ts, cur.ID); err != nil {
		return Policy{}, err
	}
	if err := snapshotRevisionTx(ctx, tx, cur, actor, now); err != nil {
		return Policy{}, err
	}
	if err := tx.Commit(); err != nil {
		return Policy{}, err
	}
	return cur, nil
}

func (s *Store) Archive(ctx context.Context, id, actor string, now time.Time) (Policy, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Policy{}, err
	}
	defer tx.Rollback()
	cur, err := scanPolicy(tx.QueryRowContext(ctx, `SELECT `+policyColumns+` FROM patch_policies WHERE lower(id)=lower(?)`, strings.TrimSpace(id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Policy{}, ErrNotFound
	}
	if err != nil {
		return Policy{}, err
	}
	if cur.State == StateArchived {
		return cur, nil
	}
	cur.State = StateArchived
	cur.ArchivedBy = actor
	cur.ArchivedAt = &now
	cur.UpdatedBy = actor
	cur.UpdatedAt = now
	ts := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `UPDATE patch_policies SET state=?, archived_by=?, archived_at=?, updated_by=?, updated_at=? WHERE lower(id)=lower(?)`,
		cur.State, cur.ArchivedBy, ts, cur.UpdatedBy, ts, cur.ID); err != nil {
		return Policy{}, err
	}
	if err := snapshotRevisionTx(ctx, tx, cur, actor, now); err != nil {
		return Policy{}, err
	}
	if err := tx.Commit(); err != nil {
		return Policy{}, err
	}
	return cur, nil
}

func (s *Store) Revisions(ctx context.Context, policyID string) ([]Revision, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT policy_id, revision, name, description, state, approved_revision,
		config_json, actor, created_at FROM patch_policy_revisions WHERE policy_id=? ORDER BY revision DESC, created_at DESC`, policyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Revision{}
	for rows.Next() {
		var r Revision
		var cfgRaw, createdRaw string
		if err := rows.Scan(&r.PolicyID, &r.Revision, &r.Name, &r.Description, &r.State, &r.ApprovedRevision, &cfgRaw, &r.Actor, &createdRaw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(cfgRaw), &r.Config)
		r.CreatedAt = parseTime(createdRaw)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SetLastEvaluated(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE patch_policies SET last_evaluated_at=? WHERE lower(id)=lower(?)`, now.UTC().Format(time.RFC3339Nano), id)
	return err
}

const occurrenceColumns = `id, policy_id, policy_name, policy_revision, approved_revision, occurrence_at, attempt, state, reason,
	blockers_json, window_start, window_end, manifest_id, manifest_digest, preview_id, campaign_id,
	operation_ids_json, selected_update_ids_json, selected_endpoint_ids_json, exclusions_json, retry_until, retry_endpoint_ids_json, ring_state_json, created_at, updated_at`

func marshalList(v []string) string {
	if v == nil {
		v = []string{}
	}
	raw, _ := json.Marshal(v)
	return string(raw)
}

func marshalMap(m map[string]int) string {
	if m == nil {
		m = map[string]int{}
	}
	raw, _ := json.Marshal(m)
	return string(raw)
}

func scanOccurrence(scanner interface{ Scan(...any) error }) (Occurrence, error) {
	var o Occurrence
	var occAt, winStart, winEnd, createdRaw, updatedRaw string
	var blockersRaw, opsRaw, updatesRaw, endpointsRaw, excRaw, retryEndpointsRaw, ringRaw string
	var retryRaw sql.NullString
	if err := scanner.Scan(&o.ID, &o.PolicyID, &o.PolicyName, &o.PolicyRevision, &o.ApprovedRevision,
		&occAt, &o.Attempt, &o.State, &o.Reason, &blockersRaw, &winStart, &winEnd, &o.ManifestID, &o.ManifestDigest,
		&o.PreviewID, &o.CampaignID, &opsRaw, &updatesRaw, &endpointsRaw, &excRaw, &retryRaw, &retryEndpointsRaw, &ringRaw, &createdRaw, &updatedRaw); err != nil {
		return Occurrence{}, err
	}
	o.OccurrenceAt = parseTime(occAt)
	o.WindowStart = parseTime(winStart)
	o.WindowEnd = parseTime(winEnd)
	o.CreatedAt = parseTime(createdRaw)
	o.UpdatedAt = parseTime(updatedRaw)
	o.RetryUntil = parseTimePtr(retryRaw)
	_ = json.Unmarshal([]byte(blockersRaw), &o.Blockers)
	_ = json.Unmarshal([]byte(opsRaw), &o.OperationIDs)
	_ = json.Unmarshal([]byte(updatesRaw), &o.SelectedUpdateIDs)
	_ = json.Unmarshal([]byte(endpointsRaw), &o.SelectedEndpointIDs)
	_ = json.Unmarshal([]byte(excRaw), &o.ExclusionsByReason)
	_ = json.Unmarshal([]byte(retryEndpointsRaw), &o.RetryEndpointIDs)
	if strings.TrimSpace(ringRaw) != "" {
		var rs RolloutRingState
		if err := json.Unmarshal([]byte(ringRaw), &rs); err == nil {
			o.RingState = &rs
		}
	}
	if o.Blockers == nil {
		o.Blockers = []string{}
	}
	if o.OperationIDs == nil {
		o.OperationIDs = []string{}
	}
	if o.SelectedUpdateIDs == nil {
		o.SelectedUpdateIDs = []string{}
	}
	if o.SelectedEndpointIDs == nil {
		o.SelectedEndpointIDs = []string{}
	}
	if o.ExclusionsByReason == nil {
		o.ExclusionsByReason = map[string]int{}
	}
	if o.RetryEndpointIDs == nil {
		o.RetryEndpointIDs = []string{}
	}
	return o, nil
}

// CreateOccurrence inserts an occurrence idempotently by
// (policy_id, occurrence_at, attempt). It returns created=false with the
// existing row when the same occurrence was already processed (for example
// after a scheduler restart or repeated tick).
func (s *Store) CreateOccurrence(ctx context.Context, o Occurrence, now time.Time) (Occurrence, bool, error) {
	if o.OccurrenceAt.IsZero() {
		return Occurrence{}, false, fmt.Errorf("occurrence_at is required")
	}
	now = now.UTC()
	occAt := o.OccurrenceAt.UTC().Format(time.RFC3339Nano)
	if o.ID == "" {
		o.ID = occurrenceID(o.PolicyID, occAt, o.Attempt)
	}
	if o.CreatedAt.IsZero() {
		o.CreatedAt = now
	}
	o.UpdatedAt = now
	var retry any
	if o.RetryUntil != nil {
		retry = o.RetryUntil.UTC().Format(time.RFC3339Nano)
	}
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO patch_policy_occurrences
		(id, policy_id, policy_name, policy_revision, approved_revision, occurrence_at, attempt, state, reason,
		 blockers_json, window_start, window_end, manifest_id, manifest_digest, preview_id, campaign_id,
		 operation_ids_json, selected_update_ids_json, selected_endpoint_ids_json, exclusions_json, retry_until, retry_endpoint_ids_json, ring_state_json, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		o.ID, o.PolicyID, o.PolicyName, o.PolicyRevision, o.ApprovedRevision, occAt, o.Attempt, o.State, o.Reason,
		marshalList(o.Blockers), o.WindowStart.UTC().Format(time.RFC3339Nano), o.WindowEnd.UTC().Format(time.RFC3339Nano),
		o.ManifestID, o.ManifestDigest, o.PreviewID, o.CampaignID, marshalList(o.OperationIDs),
		marshalList(o.SelectedUpdateIDs), marshalList(o.SelectedEndpointIDs), marshalMap(o.ExclusionsByReason),
		retry, marshalList(o.RetryEndpointIDs), marshalRingState(o.RingState), o.CreatedAt.UTC().Format(time.RFC3339Nano), o.UpdatedAt.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return Occurrence{}, false, err
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		existing, gerr := s.GetOccurrenceAt(ctx, o.PolicyID, o.OccurrenceAt, o.Attempt)
		return existing, false, gerr
	}
	return o, true, nil
}

func (s *Store) GetOccurrenceAt(ctx context.Context, policyID string, occurrenceAt time.Time, attempt int) (Occurrence, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+occurrenceColumns+` FROM patch_policy_occurrences
		WHERE policy_id=? AND occurrence_at=? AND attempt=?`,
		policyID, occurrenceAt.UTC().Format(time.RFC3339Nano), attempt)
	o, err := scanOccurrence(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Occurrence{}, ErrNotFound
	}
	return o, err
}

func (s *Store) GetOccurrence(ctx context.Context, id string) (Occurrence, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+occurrenceColumns+` FROM patch_policy_occurrences WHERE lower(id)=lower(?)`, strings.TrimSpace(id))
	o, err := scanOccurrence(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Occurrence{}, ErrNotFound
	}
	return o, err
}

func (s *Store) UpdateOccurrence(ctx context.Context, o Occurrence, now time.Time) error {
	var retry any
	if o.RetryUntil != nil {
		retry = o.RetryUntil.UTC().Format(time.RFC3339Nano)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE patch_policy_occurrences SET
		policy_name=?, policy_revision=?, approved_revision=?, state=?, reason=?, blockers_json=?,
		manifest_id=?, manifest_digest=?, preview_id=?, campaign_id=?, operation_ids_json=?,
		selected_update_ids_json=?, selected_endpoint_ids_json=?, exclusions_json=?, retry_until=?, retry_endpoint_ids_json=?, ring_state_json=?, updated_at=?
		WHERE id=?`,
		o.PolicyName, o.PolicyRevision, o.ApprovedRevision, o.State, o.Reason, marshalList(o.Blockers),
		o.ManifestID, o.ManifestDigest, o.PreviewID, o.CampaignID, marshalList(o.OperationIDs),
		marshalList(o.SelectedUpdateIDs), marshalList(o.SelectedEndpointIDs), marshalMap(o.ExclusionsByReason),
		retry, marshalList(o.RetryEndpointIDs), marshalRingState(o.RingState), now.UTC().Format(time.RFC3339Nano), o.ID)
	return err
}

func (s *Store) ListOccurrences(ctx context.Context, policyID string, limit int) ([]Occurrence, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+occurrenceColumns+` FROM patch_policy_occurrences
		WHERE policy_id=? ORDER BY occurrence_at DESC, attempt DESC LIMIT ?`, policyID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Occurrence{}
	for rows.Next() {
		o, err := scanOccurrence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func marshalRingState(r *RolloutRingState) string {
	if r == nil {
		return ""
	}
	raw, _ := json.Marshal(r)
	return string(raw)
}

// ListRingOccurrences returns policy occurrences carrying frozen rollout ring
// state that have not terminally failed/skipped.
func (s *Store) ListRingOccurrences(ctx context.Context, limit int) ([]Occurrence, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+occurrenceColumns+` FROM patch_policy_occurrences
		WHERE ring_state_json <> '' AND state NOT IN (?, ?, ?, ?) ORDER BY occurrence_at DESC LIMIT ?`,
		OccurrenceSkipped, OccurrenceMissed, OccurrenceBlocked, OccurrenceHeld, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Occurrence{}
	for rows.Next() {
		o, err := scanOccurrence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) ListOccurrencesByState(ctx context.Context, state string, limit int) ([]Occurrence, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+occurrenceColumns+` FROM patch_policy_occurrences
		WHERE state=? ORDER BY occurrence_at ASC, attempt ASC LIMIT ?`, state, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Occurrence{}
	for rows.Next() {
		o, err := scanOccurrence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) MarkOccurrence(ctx context.Context, policyID string, occurrenceAt time.Time, attempt int, state, reason string, blockers []string, now time.Time) (Occurrence, error) {
	o, err := s.GetOccurrenceAt(ctx, policyID, occurrenceAt, attempt)
	if errors.Is(err, ErrNotFound) {
		o = Occurrence{PolicyID: policyID, OccurrenceAt: occurrenceAt, Attempt: attempt}
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Occurrence{}, err
	}
	if o.ID == "" {
		o.State = state
		o.Reason = reason
		o.Blockers = blockers
		o.WindowStart = occurrenceAt.UTC()
		o.WindowEnd = occurrenceAt.UTC()
		created, _, cerr := s.CreateOccurrence(ctx, o, now)
		return created, cerr
	}
	o.State = state
	o.Reason = reason
	o.Blockers = blockers
	return o, s.UpdateOccurrence(ctx, o, now)
}

// ConflictingOccurrence reports an active occurrence from another policy whose
// maintenance window overlaps and whose resolved endpoints intersect.
func (s *Store) ConflictingOccurrence(ctx context.Context, policyID string, start, end time.Time, endpointIDs []string) (*Occurrence, error) {
	if len(endpointIDs) == 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+occurrenceColumns+` FROM patch_policy_occurrences
		WHERE policy_id<>? AND state IN (?, ?, ?) ORDER BY occurrence_at ASC`, policyID, OccurrenceReview, OccurrenceQueued, OccurrenceWaitingRetry)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	want := map[string]bool{}
	for _, id := range endpointIDs {
		want[strings.ToLower(id)] = true
	}
	for rows.Next() {
		o, err := scanOccurrence(rows)
		if err != nil {
			return nil, err
		}
		if !intervalsOverlap(o.WindowStart, o.WindowEnd, start, end) {
			continue
		}
		for _, id := range o.SelectedEndpointIDs {
			if want[strings.ToLower(id)] {
				copy := o
				return &copy, nil
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return nil, nil
}

// SortedKeys returns deterministic map keys for API responses and audits.
func SortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
