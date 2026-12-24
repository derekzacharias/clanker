// Package patchops owns authorized managed patch operations, maintenance
// windows, deployment campaigns and their durable state. Managed execution is
// disabled by default at the server layer; these store methods enforce the
// operational invariants: approval, maintenance window, endpoint opt-in,
// concurrency limits, deterministic idempotent task dispatch and campaign
// stop-on-failure.
package patchops

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
)

var (
	ErrNotFound             = errors.New("patch operation not found")
	ErrCampaignNotFound     = errors.New("patch campaign not found")
	ErrOperationExists      = errors.New("an active managed operation already exists for this action")
	ErrOperationNotApproved = errors.New("operation is not awaiting approval")
	ErrCannotCancelRunning  = errors.New("a running patch operation cannot be cancelled safely")
	ErrTaskStale            = errors.New("patch task attempt is stale or no longer running")
	ErrInvalidApproval      = errors.New("invalid approval or maintenance window")
	ErrNotCancelable        = errors.New("operation cannot be cancelled in its current state")
	ErrNotRetryable         = errors.New("operation cannot be retried in its current state")
	ErrNotRollbackable      = errors.New("operation cannot be rolled back in its current state")
)

// Operation states.
const (
	StateAwaitingApproval    = "awaiting_approval"
	StateApproved            = "approved"
	StateQueued              = "queued"
	StateRunning             = "running"
	StateApplied             = "applied"
	StateVerificationPending = "verification_pending"
	StateVerified            = "verified"
	StatePartiallyVerified   = "partially_verified"
	StateStillPresent        = "still_present"
	StateInconclusive        = "inconclusive"
	StateFailed              = "failed"
	StateCanceled            = "canceled"
	StateRolledBack          = "rolled_back"
)

// Campaign states.
const (
	CampaignApproved  = "approved"
	CampaignDeploying = "deploying"
	CampaignCompleted = "completed"
	CampaignStopped   = "stopped"
	CampaignCanceled  = "canceled"
)

const schema = `
CREATE TABLE IF NOT EXISTS patch_operations (
  id                     TEXT PRIMARY KEY,
  action_id              TEXT NOT NULL DEFAULT '',
  action_key             TEXT NOT NULL DEFAULT '',
  action_label           TEXT NOT NULL DEFAULT '',
  asset                  TEXT NOT NULL,
  agent_id               TEXT NOT NULL,
  platform               TEXT NOT NULL DEFAULT '',
  kind                   TEXT NOT NULL DEFAULT '',
  manager                TEXT NOT NULL DEFAULT '',
  package_name           TEXT NOT NULL DEFAULT '',
  installed_version      TEXT NOT NULL DEFAULT '',
  target_version         TEXT NOT NULL DEFAULT '',
  target_build           TEXT NOT NULL DEFAULT '',
  kb                     TEXT NOT NULL DEFAULT '',
  previous_version       TEXT NOT NULL DEFAULT '',
  restart_required       INTEGER NOT NULL DEFAULT 0,
  allow_reboot           INTEGER NOT NULL DEFAULT 0,
  state                  TEXT NOT NULL,
  requested_by           TEXT NOT NULL DEFAULT '',
  requested_at           TEXT NOT NULL,
  approved_by            TEXT NOT NULL DEFAULT '',
  approved_at            TEXT,
  window_start           TEXT,
  window_end             TEXT,
  scheduled_for          TEXT,
  reboot_policy          TEXT NOT NULL DEFAULT 'manual',
  campaign_id            TEXT NOT NULL DEFAULT '',
  task_id                TEXT NOT NULL DEFAULT '',
  scan_task_id           TEXT NOT NULL DEFAULT '',
  attempts               INTEGER NOT NULL DEFAULT 0,
  note                   TEXT NOT NULL DEFAULT '',
  plan_json              TEXT NOT NULL DEFAULT '{}',
  item_ids_json          TEXT NOT NULL DEFAULT '[]',
  result_json            TEXT NOT NULL DEFAULT '',
  original_operation_id  TEXT NOT NULL DEFAULT '',
  created_at             TEXT NOT NULL,
  updated_at             TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_patch_ops_state ON patch_operations(state, updated_at);
CREATE INDEX IF NOT EXISTS idx_patch_ops_action ON patch_operations(action_id, state);
CREATE INDEX IF NOT EXISTS idx_patch_ops_task ON patch_operations(task_id);
CREATE INDEX IF NOT EXISTS idx_patch_ops_campaign ON patch_operations(campaign_id, state);
CREATE TABLE IF NOT EXISTS patch_campaigns (
  id              TEXT PRIMARY KEY,
  name            TEXT NOT NULL,
  state           TEXT NOT NULL,
  created_by      TEXT NOT NULL DEFAULT '',
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL,
  window_start    TEXT NOT NULL,
  window_end      TEXT NOT NULL,
  scheduled_for   TEXT,
  max_concurrency INTEGER NOT NULL DEFAULT 1,
  canary_count    INTEGER NOT NULL DEFAULT 0,
  reboot_policy   TEXT NOT NULL DEFAULT 'manual',
  stop_on_failure INTEGER NOT NULL DEFAULT 1,
  note            TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS patch_campaign_items (
  campaign_id  TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  batch        INTEGER NOT NULL DEFAULT 1,
  position     INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (campaign_id, operation_id)
);
CREATE INDEX IF NOT EXISTS idx_patch_campaign_items_batch ON patch_campaign_items(campaign_id, batch, position);
`

// Store is the durable patch operations store.
type Store struct {
	db  *sql.DB
	now func() time.Time
	mu  sync.Mutex
}

// New prepares the patch operations tables.
func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, errors.New("patchops: nil database")
	}
	if err := schemapkg.CheckNotNewer(context.Background(), db); err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("initialise patch operations tables: %w", err)
	}
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }}, nil
}

// SetClock is for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// Operation is one authorized managed patch operation.
type Operation struct {
	ID                  string            `json:"id"`
	ActionID            string            `json:"action_id,omitempty"`
	ActionKey           string            `json:"-"`
	ActionLabel         string            `json:"action_label,omitempty"`
	Asset               string            `json:"asset"`
	AgentID             string            `json:"agent_id"`
	Platform            string            `json:"platform"`
	Kind                string            `json:"kind"`
	Manager             string            `json:"manager"`
	PackageName         string            `json:"package_name,omitempty"`
	InstalledVersion    string            `json:"installed_version,omitempty"`
	TargetVersion       string            `json:"target_version,omitempty"`
	TargetBuild         string            `json:"target_build,omitempty"`
	KB                  string            `json:"kb,omitempty"`
	PreviousVersion     string            `json:"previous_version,omitempty"`
	RestartRequired     bool              `json:"restart_required"`
	AllowReboot         bool              `json:"allow_reboot"`
	State               string            `json:"state"`
	RequestedBy         string            `json:"requested_by,omitempty"`
	RequestedAt         time.Time         `json:"requested_at"`
	ApprovedBy          string            `json:"approved_by,omitempty"`
	ApprovedAt          *time.Time        `json:"approved_at,omitempty"`
	WindowStart         *time.Time        `json:"window_start,omitempty"`
	WindowEnd           *time.Time        `json:"window_end,omitempty"`
	ScheduledFor        *time.Time        `json:"scheduled_for,omitempty"`
	RebootPolicy        string            `json:"reboot_policy"`
	CampaignID          string            `json:"campaign_id,omitempty"`
	TaskID              string            `json:"task_id,omitempty"`
	ScanTaskID          string            `json:"scan_task_id,omitempty"`
	Attempts            int               `json:"attempts"`
	Note                string            `json:"note,omitempty"`
	PlanJSON            string            `json:"plan_json,omitempty"`
	ItemIDs             []string          `json:"item_ids,omitempty"`
	Result              *patchwire.Result `json:"result,omitempty"`
	OriginalOperationID string            `json:"original_operation_id,omitempty"`
	CreatedAt           time.Time         `json:"created_at"`
	UpdatedAt           time.Time         `json:"updated_at"`
}

// OperationRequest is the data required to request a managed operation.
type OperationRequest struct {
	ActionID         string
	ActionKey        string
	ActionLabel      string
	Asset            string
	AgentID          string
	Platform         string
	Kind             string
	Manager          string
	PackageName      string
	InstalledVersion string
	TargetVersion    string
	TargetBuild      string
	KB               string
	RestartRequired  bool
	PlanJSON         string
	ItemIDs          []string
	RequestedBy      string
}

// Approval carries the authenticated administrator's maintenance window and
// reboot policy. Every managed operation must be approved before it can run.
type Approval struct {
	WindowStart  string `json:"window_start"`
	WindowEnd    string `json:"window_end"`
	ScheduledFor string `json:"scheduled_for,omitempty"`
	RebootPolicy string `json:"reboot_policy,omitempty"`
	Actor        string
}

// CampaignRequest creates and approves a deployment campaign for awaiting
// operations. Batches are ordered; canary_count controls the first batch size.
type CampaignRequest struct {
	Name           string
	OperationIDs   []string
	WindowStart    string
	WindowEnd      string
	ScheduledFor   string
	MaxConcurrency int
	CanaryCount    int
	RebootPolicy   string
	StopOnFailure  bool
	CreatedBy      string
}

// Campaign is one ordered deployment campaign.
type Campaign struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	State          string         `json:"state"`
	CreatedBy      string         `json:"created_by,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	WindowStart    time.Time      `json:"window_start"`
	WindowEnd      time.Time      `json:"window_end"`
	ScheduledFor   *time.Time     `json:"scheduled_for,omitempty"`
	MaxConcurrency int            `json:"max_concurrency"`
	CanaryCount    int            `json:"canary_count"`
	RebootPolicy   string         `json:"reboot_policy"`
	StopOnFailure  bool           `json:"stop_on_failure"`
	Note           string         `json:"note,omitempty"`
	Items          []CampaignItem `json:"items,omitempty"`
}

// CampaignItem assigns one operation to a deployment batch.
type CampaignItem struct {
	OperationID string `json:"operation_id"`
	Batch       int    `json:"batch"`
	Position    int    `json:"position"`
}

// Queued is one patch task the scheduler created for an endpoint.
type Queued struct {
	OperationID string     `json:"operation_id"`
	AgentID     string     `json:"agent_id"`
	Task        fleet.Task `json:"task"`
}

func randomID(prefix string) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

func parseTimePtr(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func fmtTimePtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

type queryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const opColumns = `id, action_id, action_key, action_label, asset, agent_id, platform, kind, manager,
	package_name, installed_version, target_version, target_build, kb, previous_version,
	restart_required, allow_reboot, state, requested_by, requested_at, approved_by, approved_at,
	window_start, window_end, scheduled_for, reboot_policy, campaign_id, task_id, scan_task_id,
	attempts, note, plan_json, item_ids_json, result_json, original_operation_id, created_at, updated_at`

func scanOperation(r interface{ Scan(dest ...any) error }) (Operation, error) {
	var (
		op                                            Operation
		restart, allow                                int
		requested, approved, winStart, winEnd, sched  string
		approvedAt, winStartT, winEndT, schedT        sql.NullString
		plan, itemsJSON, resultJSON, created, updated string
	)
	if err := r.Scan(&op.ID, &op.ActionID, &op.ActionKey, &op.ActionLabel, &op.Asset, &op.AgentID,
		&op.Platform, &op.Kind, &op.Manager, &op.PackageName, &op.InstalledVersion,
		&op.TargetVersion, &op.TargetBuild, &op.KB, &op.PreviousVersion, &restart, &allow,
		&op.State, &op.RequestedBy, &requested, &op.ApprovedBy, &approvedAt, &winStartT, &winEndT,
		&schedT, &op.RebootPolicy, &op.CampaignID, &op.TaskID, &op.ScanTaskID, &op.Attempts,
		&op.Note, &plan, &itemsJSON, &resultJSON, &op.OriginalOperationID, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Operation{}, ErrNotFound
		}
		return Operation{}, err
	}
	_ = approved
	_ = winStart
	_ = winEnd
	_ = sched
	op.RestartRequired = restart != 0
	op.AllowReboot = allow != 0
	op.RequestedAt, _ = time.Parse(time.RFC3339, requested)
	op.CreatedAt, _ = time.Parse(time.RFC3339, created)
	op.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	if approvedAt.Valid {
		op.ApprovedAt = parseTimePtr(approvedAt.String)
	}
	if winStartT.Valid {
		op.WindowStart = parseTimePtr(winStartT.String)
	}
	if winEndT.Valid {
		op.WindowEnd = parseTimePtr(winEndT.String)
	}
	if schedT.Valid {
		op.ScheduledFor = parseTimePtr(schedT.String)
	}
	op.PlanJSON = plan
	if itemsJSON != "" {
		_ = json.Unmarshal([]byte(itemsJSON), &op.ItemIDs)
	}
	if resultJSON != "" {
		var res patchwire.Result
		if json.Unmarshal([]byte(resultJSON), &res) == nil {
			op.Result = &res
		}
	}
	return op, nil
}

func (s *Store) getOperationQ(ctx context.Context, q queryer, id string) (Operation, error) {
	return scanOperation(q.QueryRowContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE id = ?`, id))
}

// RequestOperation records an administrator's request for a managed operation.
// It is only a request: the operation cannot be queued until an authenticated
// administrator approves a maintenance window.
func (s *Store) RequestOperation(ctx context.Context, req OperationRequest) (Operation, error) {
	req.ActionID = strings.TrimSpace(req.ActionID)
	req.Asset = strings.TrimSpace(req.Asset)
	req.AgentID = strings.TrimSpace(req.AgentID)
	if req.ActionID == "" || req.Asset == "" || req.AgentID == "" {
		return Operation{}, errors.New("action, asset and agent are required")
	}
	switch req.Manager {
	case "apt", "dnf", "windows_update":
	default:
		return Operation{}, fmt.Errorf("managed execution is not supported for manager %q", req.Manager)
	}
	id, err := randomID("POP-")
	if err != nil {
		return Operation{}, err
	}
	itemsJSON, _ := json.Marshal(req.ItemIDs)
	now := s.now()
	nowS := now.Format(time.RFC3339)
	if strings.TrimSpace(req.PlanJSON) == "" {
		req.PlanJSON = "{}"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_operations
		WHERE action_id = ? AND state NOT IN (?,?,?,?,?)`,
		req.ActionID, StateFailed, StateCanceled, StateRolledBack, StateVerified,
		StateStillPresent).Scan(&active); err != nil {
		return Operation{}, err
	}
	if active > 0 {
		return Operation{}, ErrOperationExists
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_operations
		(id, action_id, action_key, action_label, asset, agent_id, platform, kind, manager,
		 package_name, installed_version, target_version, target_build, kb, restart_required,
		 state, requested_by, requested_at, reboot_policy, plan_json, item_ids_json, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, req.ActionID, req.ActionKey, req.ActionLabel, req.Asset, req.AgentID, req.Platform,
		req.Kind, req.Manager, req.PackageName, req.InstalledVersion, req.TargetVersion,
		req.TargetBuild, req.KB, boolInt(req.RestartRequired), StateAwaitingApproval,
		req.RequestedBy, nowS, "manual", req.PlanJSON, string(itemsJSON), nowS, nowS); err != nil {
		return Operation{}, err
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, err
	}
	return s.GetOperation(ctx, id)
}

// GetOperation returns one operation.
func (s *Store) GetOperation(ctx context.Context, id string) (Operation, error) {
	return s.getOperationQ(ctx, s.db, strings.TrimSpace(id))
}

// ListOperations returns recent operations, newest first.
func (s *Store) ListOperations(ctx context.Context, asset string, limit int) ([]Operation, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + opColumns + ` FROM patch_operations`
	args := []any{}
	if strings.TrimSpace(asset) != "" {
		q += ` WHERE lower(asset) = lower(?)`
		args = append(args, strings.TrimSpace(asset))
	}
	q += ` ORDER BY updated_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Operation{}
	for rows.Next() {
		op, err := scanOperation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

func parseApproval(now time.Time, a Approval) (start, end time.Time, scheduled *time.Time, policy string, err error) {
	start, err = time.Parse(time.RFC3339, strings.TrimSpace(a.WindowStart))
	if err != nil {
		return start, end, nil, "", fmt.Errorf("%w: window_start must be RFC3339", ErrInvalidApproval)
	}
	end, err = time.Parse(time.RFC3339, strings.TrimSpace(a.WindowEnd))
	if err != nil || !end.After(start) {
		return start, end, nil, "", fmt.Errorf("%w: window_end must be after window_start", ErrInvalidApproval)
	}
	start, end = start.UTC(), end.UTC()
	if !end.After(now) {
		return start, end, nil, "", fmt.Errorf("%w: maintenance window has already ended", ErrInvalidApproval)
	}
	if raw := strings.TrimSpace(a.ScheduledFor); raw != "" {
		t, perr := time.Parse(time.RFC3339, raw)
		if perr != nil {
			return start, end, nil, "", fmt.Errorf("%w: scheduled_for must be RFC3339", ErrInvalidApproval)
		}
		t = t.UTC()
		if !t.Before(end) {
			return start, end, nil, "", fmt.Errorf("%w: scheduled_for must be before window_end", ErrInvalidApproval)
		}
		scheduled = &t
	}
	policy = strings.ToLower(strings.TrimSpace(a.RebootPolicy))
	if policy == "" {
		policy = "manual"
	}
	switch policy {
	case "manual", "defer", "automatic":
	default:
		return start, end, nil, "", fmt.Errorf("%w: reboot_policy must be manual, defer or automatic", ErrInvalidApproval)
	}
	return start, end, scheduled, policy, nil
}

// ApproveOperation records the authenticated administrator approval, maintenance
// window and reboot policy. A request without a maintenance window is refused.
func (s *Store) ApproveOperation(ctx context.Context, id string, approval Approval) (Operation, error) {
	now := s.now()
	start, end, scheduled, policy, err := parseApproval(now, approval)
	if err != nil {
		return Operation{}, err
	}
	id = strings.TrimSpace(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	op, err := s.getOperationQ(ctx, tx, id)
	if err != nil {
		return Operation{}, err
	}
	if op.State != StateAwaitingApproval {
		return Operation{}, ErrOperationNotApproved
	}
	nowS := now.Format(time.RFC3339)
	res, err := tx.ExecContext(ctx, `UPDATE patch_operations SET
		state = ?, approved_by = ?, approved_at = ?, window_start = ?, window_end = ?,
		scheduled_for = ?, reboot_policy = ?, allow_reboot = ?, updated_at = ?
		WHERE id = ? AND state = ?`,
		StateApproved, strings.TrimSpace(approval.Actor), nowS, start.Format(time.RFC3339),
		end.Format(time.RFC3339), fmtTimePtr(scheduled), policy, boolInt(policy == "automatic"), nowS,
		id, StateAwaitingApproval)
	if err != nil {
		return Operation{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return Operation{}, ErrOperationNotApproved
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, err
	}
	return s.GetOperation(ctx, id)
}

// CreateCampaign approves a set of requested operations into ordered batches.
func (s *Store) CreateCampaign(ctx context.Context, req CampaignRequest) (Campaign, error) {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		return Campaign{}, fmt.Errorf("%w: campaign name is required", ErrInvalidApproval)
	}
	if req.MaxConcurrency <= 0 || req.MaxConcurrency > 100 {
		return Campaign{}, fmt.Errorf("%w: max_concurrency must be between 1 and 100", ErrInvalidApproval)
	}
	if req.CanaryCount < 0 || req.CanaryCount > len(req.OperationIDs) {
		return Campaign{}, fmt.Errorf("%w: canary_count cannot exceed the operation count", ErrInvalidApproval)
	}
	now := s.now()
	start, end, scheduled, policy, err := parseApproval(now, Approval{
		WindowStart: req.WindowStart, WindowEnd: req.WindowEnd,
		ScheduledFor: req.ScheduledFor, RebootPolicy: req.RebootPolicy,
	})
	if err != nil {
		return Campaign{}, err
	}
	// Deduplicate and reject empty operation sets.
	seen := map[string]bool{}
	ids := make([]string, 0, len(req.OperationIDs))
	for _, raw := range req.OperationIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return Campaign{}, fmt.Errorf("%w: at least one requested operation is required", ErrInvalidApproval)
	}
	campaignID, err := randomID("CAMP-")
	if err != nil {
		return Campaign{}, err
	}
	// Batch plan: canary batch (if requested), then batches of max_concurrency.
	batchOf := map[string]int{}
	pos := 0
	batch := 1
	remaining := append([]string(nil), ids...)
	if req.CanaryCount > 0 {
		for _, id := range remaining[:req.CanaryCount] {
			batchOf[id] = batch
			pos++
		}
		remaining = remaining[req.CanaryCount:]
		batch++
	}
	for len(remaining) > 0 {
		n := req.MaxConcurrency
		if n > len(remaining) {
			n = len(remaining)
		}
		for _, id := range remaining[:n] {
			batchOf[id] = batch
			pos++
		}
		remaining = remaining[n:]
		batch++
	}
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Campaign{}, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_campaigns
		(id, name, state, created_by, created_at, updated_at, window_start, window_end,
		 scheduled_for, max_concurrency, canary_count, reboot_policy, stop_on_failure)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		campaignID, req.Name, CampaignApproved, strings.TrimSpace(req.CreatedBy), nowS, nowS,
		start.Format(time.RFC3339), end.Format(time.RFC3339), fmtTimePtr(scheduled),
		req.MaxConcurrency, req.CanaryCount, policy, boolInt(req.StopOnFailure)); err != nil {
		return Campaign{}, err
	}
	posByBatch := map[int]int{}
	for _, id := range ids {
		op, err := s.getOperationQ(ctx, tx, id)
		if err != nil {
			return Campaign{}, err
		}
		if op.State != StateAwaitingApproval {
			return Campaign{}, fmt.Errorf("%w: operation %s is %s", ErrOperationNotApproved, id, op.State)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET
			state = ?, approved_by = ?, approved_at = ?, window_start = ?, window_end = ?,
			scheduled_for = ?, reboot_policy = ?, allow_reboot = ?, campaign_id = ?, updated_at = ?
			WHERE id = ? AND state = ?`,
			StateApproved, strings.TrimSpace(req.CreatedBy), nowS, start.Format(time.RFC3339),
			end.Format(time.RFC3339), fmtTimePtr(scheduled), policy, boolInt(policy == "automatic"),
			campaignID, nowS, id, StateAwaitingApproval); err != nil {
			return Campaign{}, err
		}
		b := batchOf[id]
		if _, err := tx.ExecContext(ctx, `INSERT INTO patch_campaign_items
			(campaign_id, operation_id, batch, position) VALUES (?,?,?,?)`,
			campaignID, id, b, posByBatch[b]); err != nil {
			return Campaign{}, err
		}
		posByBatch[b]++
	}
	if err := tx.Commit(); err != nil {
		return Campaign{}, err
	}
	return s.GetCampaign(ctx, campaignID)
}

const campaignColumns = `id, name, state, created_by, created_at, updated_at, window_start,
	window_end, scheduled_for, max_concurrency, canary_count, reboot_policy, stop_on_failure, note`

func scanCampaign(r interface{ Scan(dest ...any) error }) (Campaign, error) {
	var (
		c                                  Campaign
		created, updated, winStart, winEnd string
		sched                              sql.NullString
		stop                               int
	)
	if err := r.Scan(&c.ID, &c.Name, &c.State, &c.CreatedBy, &created, &updated, &winStart,
		&winEnd, &sched, &c.MaxConcurrency, &c.CanaryCount, &c.RebootPolicy, &stop, &c.Note); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Campaign{}, ErrCampaignNotFound
		}
		return Campaign{}, err
	}
	c.CreatedAt, _ = time.Parse(time.RFC3339, created)
	c.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	c.WindowStart, _ = time.Parse(time.RFC3339, winStart)
	c.WindowEnd, _ = time.Parse(time.RFC3339, winEnd)
	if sched.Valid {
		c.ScheduledFor = parseTimePtr(sched.String)
	}
	c.StopOnFailure = stop != 0
	return c, nil
}

// GetCampaign returns one campaign and its ordered items.
func (s *Store) GetCampaign(ctx context.Context, id string) (Campaign, error) {
	c, err := scanCampaign(s.db.QueryRowContext(ctx, `SELECT `+campaignColumns+` FROM patch_campaigns WHERE id = ?`, strings.TrimSpace(id)))
	if err != nil {
		return Campaign{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT operation_id, batch, position FROM patch_campaign_items
		WHERE campaign_id = ? ORDER BY batch, position`, c.ID)
	if err != nil {
		return Campaign{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var it CampaignItem
		if err := rows.Scan(&it.OperationID, &it.Batch, &it.Position); err != nil {
			return Campaign{}, err
		}
		c.Items = append(c.Items, it)
	}
	return c, rows.Err()
}

// ListCampaigns returns recent campaigns.
func (s *Store) ListCampaigns(ctx context.Context, limit int) ([]Campaign, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+campaignColumns+` FROM patch_campaigns ORDER BY updated_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	out := []Campaign{}
	for rows.Next() {
		c, err := scanCampaign(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range out {
		full, err := s.GetCampaign(ctx, out[i].ID)
		if err == nil {
			out[i] = full
		}
	}
	return out, nil
}

func (s *Store) agentCanReceivePatchTx(ctx context.Context, q queryer, agentID string, now time.Time) (bool, string, error) {
	var revoked, managed int
	err := q.QueryRowContext(ctx, `SELECT revoked, managed_patching FROM agents WHERE id = ?`, agentID).Scan(&revoked, &managed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "endpoint agent is not enrolled", nil
	}
	if err != nil {
		return false, "", err
	}
	if revoked != 0 {
		return false, "endpoint agent is revoked", nil
	}
	if managed == 0 {
		return false, "endpoint has not explicitly enabled managed patching", nil
	}
	var pending int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_tasks WHERE agent_id = ? AND status IN (?,?)`,
		agentID, fleet.TaskQueued, fleet.TaskRunning).Scan(&pending); err != nil {
		return false, "", err
	}
	if pending > 0 {
		return false, "", nil // wait for the endpoint's current task, not a failure
	}
	return true, "", nil
}

func markOperationFailedTx(ctx context.Context, q queryer, id, note string, now time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
		StateFailed, truncate(note, 500), now.Format(time.RFC3339), id)
	return err
}

func (s *Store) activeOperationsTx(ctx context.Context, q queryer, campaignID string) (int, error) {
	var n int
	if campaignID == "" {
		err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_operations WHERE state IN (?,?)`,
			StateQueued, StateRunning).Scan(&n)
		return n, err
	}
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_operations WHERE campaign_id = ? AND state IN (?,?)`,
		campaignID, StateQueued, StateRunning).Scan(&n)
	return n, err
}

func (s *Store) queueOperationTx(ctx context.Context, tx *sql.Tx, op Operation, now time.Time, maxGlobal int, currentGlobal *int) (*Queued, error) {
	if op.CampaignID != "" {
		// Campaign concurrency is enforced by the caller; check global too.
	} else if *currentGlobal >= maxGlobal {
		return nil, nil
	}
	// Re-check the action still has open findings. A queued patch whose
	// findings were resolved/accepted manually must not run stale work.
	if op.ActionID != "" {
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM remediation_items
			WHERE action_id = ? AND state NOT IN (?,?,?,?,?)`,
			op.ActionID, "resolved", "risk_accepted", "false_positive",
			"pending_verification", "remediation_applied").Scan(&open); err != nil {
			return nil, err
		}
		if open == 0 {
			return nil, markOperationFailedTx(ctx, tx, op.ID, "no open findings remain for this action", now)
		}
	}
	ok, reason, err := s.agentCanReceivePatchTx(ctx, tx, op.AgentID, now)
	if err != nil {
		return nil, err
	}
	if reason != "" {
		return nil, markOperationFailedTx(ctx, tx, op.ID, reason, now)
	}
	if !ok {
		return nil, nil // agent busy; try on the next scheduler tick
	}
	taskID, err := randomID("TASK-")
	if err != nil {
		return nil, err
	}
	nowS := now.Format(time.RFC3339)
	res, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, task_id = ?, attempts = attempts + 1, updated_at = ?
		WHERE id = ? AND state = ?`, StateQueued, taskID, nowS, op.ID, StateApproved)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil, nil // another scheduler tick already queued it
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_tasks
		(id, agent_id, kind, status, requested_at) VALUES (?,?,?,?,?)`,
		taskID, op.AgentID, fleet.TaskPatch, fleet.TaskQueued, nowS); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
		VALUES (?,?,?,?,?,?)`, op.AgentID, nowS, fleet.StateIdle, "patch", 0,
		"managed patch queued: "+truncate(op.ActionLabel, 160)); err != nil {
		return nil, err
	}
	*currentGlobal++
	task := fleet.Task{ID: taskID, AgentID: op.AgentID, Kind: fleet.TaskPatch, Status: fleet.TaskQueued, RequestedAt: now}
	return &Queued{OperationID: op.ID, AgentID: op.AgentID, Task: task}, nil
}

// QueueDue advances due approved operations and campaigns. It is idempotent:
// each operation transitions approved -> queued at most once, and duplicate
// scheduler ticks cannot create a second task.
func (s *Store) QueueDue(ctx context.Context, now time.Time, maxGlobal int) ([]Queued, error) {
	if maxGlobal <= 0 {
		maxGlobal = 4
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	currentGlobal, err := s.activeOperationsTx(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	var queued []Queued

	// Deployment campaigns first so their concurrency windows are respected.
	cRows, err := tx.QueryContext(ctx, `SELECT `+campaignColumns+` FROM patch_campaigns
		WHERE state IN (?,?) ORDER BY created_at, id`, CampaignApproved, CampaignDeploying)
	if err != nil {
		return nil, err
	}
	var campaigns []Campaign
	for cRows.Next() {
		c, err := scanCampaign(cRows)
		if err != nil {
			cRows.Close()
			return nil, err
		}
		campaigns = append(campaigns, c)
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return nil, err
	}
	cRows.Close()
	for _, c := range campaigns {
		if now.Before(c.WindowStart) {
			continue
		}
		if c.ScheduledFor != nil && now.Before(*c.ScheduledFor) {
			continue
		}
		if !now.Before(c.WindowEnd) {
			if _, err := tx.ExecContext(ctx, `UPDATE patch_campaigns SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
				CampaignStopped, "maintenance window expired", now.Format(time.RFC3339), c.ID); err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ?
				WHERE campaign_id = ? AND state = ?`, StateCanceled, "campaign maintenance window expired",
				now.Format(time.RFC3339), c.ID, StateApproved); err != nil {
				return nil, err
			}
			continue
		}
		// Load ordered campaign items and their operation states.
		iRows, err := tx.QueryContext(ctx, `SELECT i.operation_id, i.batch, i.position, o.state
			FROM patch_campaign_items i JOIN patch_operations o ON o.id = i.operation_id
			WHERE i.campaign_id = ? ORDER BY i.batch, i.position`, c.ID)
		if err != nil {
			return nil, err
		}
		type cItem struct {
			id, state  string
			batch, pos int
		}
		var items []cItem
		for iRows.Next() {
			var it cItem
			if err := iRows.Scan(&it.id, &it.batch, &it.pos, &it.state); err != nil {
				iRows.Close()
				return nil, err
			}
			items = append(items, it)
		}
		if err := iRows.Err(); err != nil {
			iRows.Close()
			return nil, err
		}
		iRows.Close()
		if len(items) == 0 {
			continue
		}
		batches := []int{}
		byBatch := map[int][]cItem{}
		for _, it := range items {
			if _, ok := byBatch[it.batch]; !ok {
				batches = append(batches, it.batch)
			}
			byBatch[it.batch] = append(byBatch[it.batch], it)
		}
		for i := 1; i < len(batches); i++ {
			for j := i; j > 0 && batches[j] < batches[j-1]; j-- {
				batches[j], batches[j-1] = batches[j-1], batches[j]
			}
		}
		stopped := false
		allVerified := true
		campaignActive, err := s.activeOperationsTx(ctx, tx, c.ID)
		if err != nil {
			return nil, err
		}
		for bi, b := range batches {
			batchItems := byBatch[b]
			bad := false
			batchVerified := true
			for _, it := range batchItems {
				switch it.state {
				case StateVerified:
				case StateFailed, StateCanceled, StateStillPresent, StateInconclusive, StatePartiallyVerified, StateRolledBack:
					bad = true
					batchVerified = false
				default:
					batchVerified = false
				}
			}
			if bad {
				// Safety invariant: a failed health check or verification outcome
				// stops all additional deployment batches regardless of policy.
				if _, err := tx.ExecContext(ctx, `UPDATE patch_campaigns SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
					CampaignStopped, fmt.Sprintf("batch %d failed health or verification; later batches stopped", b),
					now.Format(time.RFC3339), c.ID); err != nil {
					return nil, err
				}
				for _, later := range batches[bi:] {
					for _, it := range byBatch[later] {
						if it.state == StateApproved {
							if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ? WHERE id = ? AND state = ?`,
								StateCanceled, "campaign stopped: previous batch failed", now.Format(time.RFC3339), it.id, StateApproved); err != nil {
								return nil, err
							}
						}
					}
				}
				stopped = true
				allVerified = false
				break
			}
			if !batchVerified {
				allVerified = false
				// Wait for this batch to finish verifying before starting later batches.
				for _, it := range batchItems {
					if it.state != StateApproved {
						continue
					}
					if campaignActive >= c.MaxConcurrency || currentGlobal >= maxGlobal {
						break
					}
					op, err := s.getOperationQ(ctx, tx, it.id)
					if err != nil {
						return nil, err
					}
					q, err := s.queueOperationTx(ctx, tx, op, now, maxGlobal, &currentGlobal)
					if err != nil {
						return nil, err
					}
					if q != nil {
						queued = append(queued, *q)
						campaignActive++
					}
				}
				break
			}
			// Batch verified: continue to next batch.
		}
		if stopped {
			continue
		}
		if allVerified {
			if _, err := tx.ExecContext(ctx, `UPDATE patch_campaigns SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
				CampaignCompleted, "all batches verified", now.Format(time.RFC3339), c.ID); err != nil {
				return nil, err
			}
			continue
		}
		if c.State == CampaignApproved {
			if _, err := tx.ExecContext(ctx, `UPDATE patch_campaigns SET state = ?, updated_at = ? WHERE id = ?`,
				CampaignDeploying, now.Format(time.RFC3339), c.ID); err != nil {
				return nil, err
			}
		}
	}

	// Individual approved operations (not part of a campaign).
	oRows, err := tx.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations
		WHERE state = ? AND campaign_id = '' ORDER BY COALESCE(scheduled_for, window_start), created_at, id`, StateApproved)
	if err != nil {
		return nil, err
	}
	var ops []Operation
	for oRows.Next() {
		op, err := scanOperation(oRows)
		if err != nil {
			oRows.Close()
			return nil, err
		}
		ops = append(ops, op)
	}
	if err := oRows.Err(); err != nil {
		oRows.Close()
		return nil, err
	}
	oRows.Close()
	for _, op := range ops {
		if op.WindowStart == nil || op.WindowEnd == nil {
			continue
		}
		if op.ScheduledFor != nil && now.Before(*op.ScheduledFor) {
			continue
		}
		if now.Before(*op.WindowStart) {
			continue
		}
		if !now.Before(*op.WindowEnd) {
			if err := markOperationFailedTx(ctx, tx, op.ID, "maintenance window expired before the operation could start", now); err != nil {
				return nil, err
			}
			continue
		}
		q, err := s.queueOperationTx(ctx, tx, op, now, maxGlobal, &currentGlobal)
		if err != nil {
			return nil, err
		}
		if q != nil {
			queued = append(queued, *q)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return queued, nil
}

// OperationForTask returns the structured operation attached to a patch task.
func (s *Store) OperationForTask(ctx context.Context, taskID string) (*Operation, error) {
	op, err := scanOperation(s.db.QueryRowContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE task_id = ?`, strings.TrimSpace(taskID)))
	if err != nil {
		return nil, err
	}
	return &op, nil
}

// Wire converts the stored operation to the narrow agent payload.
func (op Operation) Wire() patchwire.Operation {
	return patchwire.Operation{
		ID: op.ID, AgentID: op.AgentID, ActionID: op.ActionID, Asset: op.Asset,
		Platform: op.Platform, Kind: op.Kind, Manager: op.Manager,
		PackageName: op.PackageName, InstalledVersion: op.InstalledVersion,
		TargetVersion: op.TargetVersion, TargetBuild: op.TargetBuild, KB: op.KB,
		PreviousVersion: op.PreviousVersion, RestartRequired: op.RestartRequired,
		AllowReboot: op.AllowReboot, Rollback: op.Kind == patchwire.KindRollback || op.OriginalOperationID != "",
		OriginalID: op.OriginalOperationID,
	}
}

// MarkRunning records that an agent claimed a queued patch task.
func (s *Store) MarkRunning(ctx context.Context, taskID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE patch_operations SET state = ?, updated_at = ? WHERE task_id = ? AND state = ?`,
		StateRunning, s.now().Format(time.RFC3339), strings.TrimSpace(taskID), StateQueued)
	return err
}

// CompleteOperation records an agent's patch result atomically with the task
// outcome. A duplicate delivery of the same attempt is idempotent.
func (s *Store) CompleteOperation(ctx context.Context, agentID, taskID string, attempt int, result patchwire.Result) (Operation, bool, error) {
	agentID = strings.TrimSpace(agentID)
	taskID = strings.TrimSpace(taskID)
	now := s.now()
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, false, err
	}
	defer tx.Rollback()
	var (
		taskAgent, taskKind, taskStatus, note, reportID string
		taskAttempts                                    int
		leaseRaw                                        sql.NullString
	)
	err = tx.QueryRowContext(ctx, `SELECT agent_id, kind, status, attempts, lease_expires_at, note, report_id
		FROM agent_tasks WHERE id = ?`, taskID).Scan(&taskAgent, &taskKind, &taskStatus, &taskAttempts, &leaseRaw, &note, &reportID)
	if errors.Is(err, sql.ErrNoRows) {
		return Operation{}, false, ErrNotFound
	}
	if err != nil {
		return Operation{}, false, err
	}
	if taskAgent != agentID || taskKind != fleet.TaskPatch {
		return Operation{}, false, ErrTaskStale
	}
	if taskStatus == fleet.TaskDone || taskStatus == fleet.TaskFailed {
		if taskAttempts != attempt {
			return Operation{}, false, ErrTaskStale
		}
		op, oerr := scanOperation(tx.QueryRowContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE task_id = ?`, taskID))
		if oerr != nil {
			return Operation{}, false, oerr
		}
		return op, true, nil
	}
	if taskStatus != fleet.TaskRunning || taskAttempts != attempt || attempt <= 0 {
		return Operation{}, false, ErrTaskStale
	}
	if !leaseRaw.Valid || leaseRaw.String == "" || leaseRaw.String < nowS {
		return Operation{}, false, ErrTaskStale
	}
	taskOutcome := fleet.TaskDone
	taskNote := strings.TrimSpace(result.Note)
	if result.Status != "done" || !result.Healthy {
		taskOutcome = fleet.TaskFailed
		if taskNote == "" {
			taskNote = "managed patch failed health check"
		}
	}
	if taskNote == "" {
		taskNote = "managed patch finished"
	}
	if len([]rune(taskNote)) > 500 {
		taskNote = string([]rune(taskNote)[:500])
	}
	res, err := tx.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?, note = ?, lease_expires_at = NULL
		WHERE id = ? AND agent_id = ? AND status = ? AND attempts = ? AND lease_expires_at >= ?`,
		taskOutcome, nowS, taskNote, taskID, agentID, fleet.TaskRunning, attempt, nowS)
	if err != nil {
		return Operation{}, false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return Operation{}, false, ErrTaskStale
	}
	op, err := scanOperation(tx.QueryRowContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE task_id = ?`, taskID))
	if err != nil {
		return Operation{}, false, err
	}
	resultJSON, _ := json.Marshal(result)
	state := StateFailed
	noteText := result.Note
	if result.Status == "done" && result.Healthy {
		if op.Kind == patchwire.KindRollback || op.OriginalOperationID != "" {
			state = StateRolledBack
			if op.OriginalOperationID != "" {
				if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ?
					WHERE id = ?`, StateRolledBack, "rolled back by operation "+op.ID, nowS, op.OriginalOperationID); err != nil {
					return Operation{}, false, err
				}
			}
		} else {
			state = StateApplied
		}
	}
	if !result.Healthy && noteText == "" {
		noteText = "post-installation health check failed"
	}
	if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, result_json = ?, attempts = ?, updated_at = ?
		WHERE id = ?`, state, truncate(noteText, 500), string(resultJSON), taskAttempts, nowS, op.ID); err != nil {
		return Operation{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
		VALUES (?,?,?,?,?,?)`, agentID, nowS, fleet.StateIdle, "patch", 100,
		"managed patch "+taskOutcome+": "+truncate(taskNote, 200)); err != nil {
		return Operation{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, false, err
	}
	updated, err := s.GetOperation(ctx, op.ID)
	if err != nil {
		return Operation{}, false, err
	}
	return updated, false, nil
}

// MarkVerificationPending links a successful install to its verification scan.
func (s *Store) MarkVerificationPending(ctx context.Context, id, scanTaskID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE patch_operations SET state = ?, scan_task_id = ?, updated_at = ?
		WHERE id = ? AND state IN (?,?,?)`,
		StateVerificationPending, strings.TrimSpace(scanTaskID), s.now().Format(time.RFC3339),
		strings.TrimSpace(id), StateApplied, StateVerificationPending, StateVerified)
	return err
}

// MarkVerificationLinkFailed records that the package operation succeeded but
// the server could not open a verification expectation. It is never silently
// treated as resolved.
func (s *Store) MarkVerificationLinkFailed(ctx context.Context, id, reason string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ?
		WHERE id = ?`, StateFailed, truncate("installed but verification linkage failed: "+reason, 500),
		s.now().Format(time.RFC3339), strings.TrimSpace(id))
	return err
}

// SyncActionStates maps remediation verification states back onto operations.
func (s *Store) SyncActionStates(ctx context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT o.id, o.state, a.state FROM patch_operations o
		JOIN remediation_actions a ON a.id = o.action_id
		WHERE o.action_id <> '' AND o.state IN (?,?,?,?,?,?)`,
		StateApplied, StateVerificationPending, StateVerified, StatePartiallyVerified,
		StateStillPresent, StateInconclusive)
	if err != nil {
		return 0, err
	}
	type pair struct{ id, opState, actionState string }
	var work []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.opState, &p.actionState); err != nil {
			rows.Close()
			return 0, err
		}
		work = append(work, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	nowS := s.now().Format(time.RFC3339)
	changed := 0
	for _, p := range work {
		next := ""
		switch p.actionState {
		case "verified":
			next = StateVerified
		case "partially_verified":
			next = StatePartiallyVerified
		case "still_present":
			next = StateStillPresent
		case "inconclusive":
			next = StateInconclusive
		case "awaiting_verification":
			next = StateVerificationPending
		}
		if next == "" || next == p.opState {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, updated_at = ? WHERE id = ?`, next, nowS, p.id); err != nil {
			return 0, err
		}
		changed++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return changed, nil
}

// CancelOperation safely cancels an approvable or queued operation. A running
// command cannot be interrupted safely and is reported as a conflict instead.
func (s *Store) CancelOperation(ctx context.Context, id, actor string) (Operation, error) {
	id = strings.TrimSpace(id)
	now := s.now()
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	op, err := s.getOperationQ(ctx, tx, id)
	if err != nil {
		return Operation{}, err
	}
	switch op.State {
	case StateAwaitingApproval, StateApproved:
		if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
			StateCanceled, "cancelled by "+actor, nowS, id); err != nil {
			return Operation{}, err
		}
	case StateQueued:
		if op.TaskID != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?, note = ?, lease_expires_at = NULL
				WHERE id = ? AND status = ?`, fleet.TaskFailed, nowS, "cancelled by operator", op.TaskID, fleet.TaskQueued); err != nil {
				return Operation{}, err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
				VALUES (?,?,?,?,?,?)`, op.AgentID, nowS, fleet.StateIdle, "patch", 0, "queued managed patch cancelled by operator"); err != nil {
				return Operation{}, err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
			StateCanceled, "cancelled by "+actor, nowS, id); err != nil {
			return Operation{}, err
		}
	case StateRunning:
		return Operation{}, ErrCannotCancelRunning
	default:
		return Operation{}, ErrNotCancelable
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, err
	}
	return s.GetOperation(ctx, id)
}

// RetryOperation resets a failed or cancelled operation to approved with a
// fresh maintenance window. It never duplicates a running or queued task.
func (s *Store) RetryOperation(ctx context.Context, id string, approval Approval) (Operation, error) {
	id = strings.TrimSpace(id)
	now := s.now()
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	op, err := s.getOperationQ(ctx, tx, id)
	if err != nil {
		return Operation{}, err
	}
	if op.State != StateFailed && op.State != StateCanceled {
		return Operation{}, ErrNotRetryable
	}
	// A retry needs a future window; reuse the existing one only if it is still open.
	start, end := approval.WindowStart, approval.WindowEnd
	if strings.TrimSpace(start) == "" || strings.TrimSpace(end) == "" {
		if op.WindowStart == nil || op.WindowEnd == nil || !op.WindowEnd.After(now) {
			return Operation{}, fmt.Errorf("%w: retry requires a new future maintenance window", ErrInvalidApproval)
		}
		approval.WindowStart = op.WindowStart.Format(time.RFC3339)
		approval.WindowEnd = op.WindowEnd.Format(time.RFC3339)
		approval.ScheduledFor = fmtTimePtr(op.ScheduledFor)
		approval.RebootPolicy = op.RebootPolicy
	}
	ps, pe, sched, policy, err := parseApproval(now, approval)
	if err != nil {
		return Operation{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET
		state = ?, task_id = '', scan_task_id = '', result_json = '', note = ?,
		approved_by = ?, approved_at = ?, window_start = ?, window_end = ?, scheduled_for = ?,
		reboot_policy = ?, allow_reboot = ?, updated_at = ?
		WHERE id = ? AND state IN (?,?)`,
		StateApproved, "retry requested by "+strings.TrimSpace(approval.Actor),
		strings.TrimSpace(approval.Actor), nowS, ps.Format(time.RFC3339), pe.Format(time.RFC3339),
		fmtTimePtr(sched), policy, boolInt(policy == "automatic"), nowS, id, StateFailed, StateCanceled); err != nil {
		return Operation{}, err
	}
	if op.CampaignID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE patch_campaigns SET state = ?, note = ?, updated_at = ?
			WHERE id = ? AND state = ?`, CampaignApproved, "retry requested for operation "+id,
			nowS, op.CampaignID, CampaignStopped); err != nil {
			return Operation{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, err
	}
	return s.GetOperation(ctx, id)
}

// RollbackOperation creates a controlled inverse operation for a previously
// applied package or Windows update. It requires administrator authority at
// the API layer, uses a one-hour immediate window and is queued by the normal
// scheduler (so concurrency and endpoint opt-in still apply).
func (s *Store) RollbackOperation(ctx context.Context, id, actor string) (Operation, error) {
	id = strings.TrimSpace(id)
	now := s.now()
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	op, err := s.getOperationQ(ctx, tx, id)
	if err != nil {
		return Operation{}, err
	}
	switch op.State {
	case StateApplied, StateVerificationPending, StateVerified, StatePartiallyVerified, StateStillPresent, StateInconclusive:
	default:
		return Operation{}, ErrNotRollbackable
	}
	if op.Kind == patchwire.KindRollback {
		return Operation{}, ErrNotRollbackable
	}
	switch op.Manager {
	case "apt", "dnf":
		if strings.TrimSpace(op.InstalledVersion) == "" || strings.TrimSpace(op.PackageName) == "" {
			return Operation{}, fmt.Errorf("%w: the previous package version was not recorded", ErrNotRollbackable)
		}
	case "windows_update", "wusa":
		if strings.TrimSpace(op.KB) == "" {
			return Operation{}, fmt.Errorf("%w: the Microsoft KB identifier was not recorded", ErrNotRollbackable)
		}
	default:
		return Operation{}, ErrNotRollbackable
	}
	newID, err := randomID("POP-")
	if err != nil {
		return Operation{}, err
	}
	target := strings.TrimSpace(op.KB)
	if op.Manager == "apt" || op.Manager == "dnf" {
		target = strings.TrimSpace(op.InstalledVersion)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_operations
		(id, action_id, action_label, asset, agent_id, platform, kind, manager, package_name,
		 installed_version, target_version, target_build, kb, previous_version, restart_required,
		 allow_reboot, state, requested_by, requested_at, approved_by, approved_at, window_start,
		 window_end, reboot_policy, note, plan_json, item_ids_json, original_operation_id, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		newID, "", "Rollback: "+op.ActionLabel, op.Asset, op.AgentID, op.Platform,
		patchwire.KindRollback, op.Manager, op.PackageName, op.InstalledVersion, target,
		op.TargetBuild, op.KB, op.InstalledVersion, boolInt(op.RestartRequired), 0, StateApproved,
		strings.TrimSpace(actor), nowS, strings.TrimSpace(actor), nowS, nowS,
		now.Add(time.Hour).Format(time.RFC3339), op.RebootPolicy,
		"controlled rollback requested by "+strings.TrimSpace(actor), op.PlanJSON, "[]", op.ID, nowS, nowS); err != nil {
		return Operation{}, err
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, err
	}
	return s.GetOperation(ctx, newID)
}

// AttachTaskOperation is kept for API completeness: it returns the wire payload
// for a task or nil when the task is not a managed patch task.
func (s *Store) AttachTaskOperation(ctx context.Context, taskID string) *patchwire.Operation {
	op, err := s.OperationForTask(ctx, taskID)
	if err != nil {
		return nil
	}
	w := op.Wire()
	return &w
}

// FailPendingOnDisabled cancels approved/queued managed operations and their
// queued tasks when the server starts with managed execution disabled. This
// makes the feature kill switch effective for work that was approved before a
// restart without claiming that already-running work was stopped.
func (s *Store) FailPendingOnDisabled(ctx context.Context, note string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nowS := s.now().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id, task_id FROM patch_operations WHERE state IN (?,?)`,
		StateApproved, StateQueued)
	if err != nil {
		return 0, err
	}
	type item struct{ id, taskID string }
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.id, &it.taskID); err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, it := range items {
		if it.taskID != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?, note = ?, lease_expires_at = NULL
				WHERE id = ? AND status = ?`, fleet.TaskFailed, nowS, truncate(note, 500), it.taskID, fleet.TaskQueued); err != nil {
				return 0, err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
			StateCanceled, truncate(note, 500), nowS, it.id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(items), nil
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
