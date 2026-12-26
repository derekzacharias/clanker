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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	schemapkg "github.com/bgdnvk/clanker/internal/vuln/schema"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

var (
	ErrNotFound                     = errors.New("patch operation not found")
	ErrCampaignNotFound             = errors.New("patch campaign not found")
	ErrOperationExists              = errors.New("an active managed operation already exists for this action")
	ErrOperationNotApproved         = errors.New("operation is not awaiting approval")
	ErrCannotCancelRunning          = errors.New("a running patch operation cannot be cancelled safely")
	ErrTaskStale                    = errors.New("patch task attempt is stale or no longer running")
	ErrInvalidApproval              = errors.New("invalid approval or maintenance window")
	ErrNotCancelable                = errors.New("operation cannot be cancelled in its current state")
	ErrNotRetryable                 = errors.New("operation cannot be retried in its current state")
	ErrNotRollbackable              = errors.New("operation cannot be rolled back in its current state")
	ErrAuthorizationInvalid         = errors.New("managed patch authorization is missing or no longer valid")
	ErrCampaignNotPausable          = errors.New("deployment campaign cannot be paused in its current state")
	ErrCampaignNotResumable         = errors.New("deployment campaign cannot be resumed in its current state")
	ErrCampaignNotCancelable        = errors.New("deployment campaign cannot be canceled in its current state")
	ErrCampaignWindowExpired        = errors.New("deployment campaign maintenance window has ended; create a fresh deployment preview for another window")
	ErrManifestConfirmationRequired = errors.New("deployment-preview operations require manifest-confirmed creation")
	ErrPreviewNotFound              = errors.New("deployment preview not found")
	ErrPreviewConflict              = errors.New("deployment preview confirmation conflict")
	ErrPreviewInProgress            = errors.New("deployment preview confirmation is in progress")
	ErrPreviewStale                 = errors.New("deployment preview confirmation lease expired")
)

// Operation states.
const (
	StateAwaitingApproval    = "awaiting_approval"
	StateApproved            = "approved"
	StateQueued              = "queued"
	StateRunning             = "running"
	StateApplied             = "applied"
	StateRebootRequired      = "reboot_required"
	StateVerificationPending = "verification_pending"
	StateNeedsReconciliation = "needs_reconciliation"
	StateVerified            = "verified"
	StatePartiallyVerified   = "partially_verified"
	StateStillPresent        = "still_present"
	StateInconclusive        = "inconclusive"
	StateFailed              = "failed"
	StateMissedWindow        = "missed_window"
	StateCanceled            = "canceled"
	StateRolledBack          = "rolled_back"
)

// Campaign states.
const (
	CampaignApproved  = "approved"
	CampaignDeploying = "deploying"
	CampaignPaused    = "paused"
	CampaignCompleted = "completed"
	CampaignStopped   = "stopped"
	CampaignCanceled  = "canceled"
)

const schema = `
CREATE TABLE IF NOT EXISTS patch_operations (
  id                     TEXT PRIMARY KEY,
  attempt_id             TEXT NOT NULL DEFAULT '',
  attempt_no             INTEGER NOT NULL DEFAULT 1,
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
CREATE INDEX IF NOT EXISTS idx_patch_ops_page ON patch_operations(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_patch_ops_campaign_page ON patch_operations(campaign_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_patch_ops_asset_page ON patch_operations(asset COLLATE NOCASE, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_patch_ops_agent_page ON patch_operations(agent_id COLLATE NOCASE, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_patch_ops_state_page ON patch_operations(state, created_at DESC, id DESC);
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
CREATE INDEX IF NOT EXISTS idx_patch_campaigns_page ON patch_campaigns(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_patch_campaigns_state_page ON patch_campaigns(state, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS patch_attempts (
  id                     TEXT PRIMARY KEY,
  operation_id           TEXT NOT NULL,
  attempt_no             INTEGER NOT NULL DEFAULT 1,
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
  item_ids_json          TEXT NOT NULL DEFAULT '[]',
  plan_json              TEXT NOT NULL DEFAULT '{}',
  approved_by            TEXT NOT NULL DEFAULT '',
  approved_at            TEXT,
  window_start           TEXT,
  window_end             TEXT,
  scheduled_for          TEXT,
  reboot_policy          TEXT NOT NULL DEFAULT 'manual',
  state                  TEXT NOT NULL DEFAULT 'awaiting_approval',
  task_id                TEXT NOT NULL DEFAULT '',
  task_attempt           INTEGER NOT NULL DEFAULT 0,
  scan_task_id           TEXT NOT NULL DEFAULT '',
  result_json            TEXT NOT NULL DEFAULT '',
  before_version         TEXT NOT NULL DEFAULT '',
  after_version          TEXT NOT NULL DEFAULT '',
  before_build           TEXT NOT NULL DEFAULT '',
  after_build            TEXT NOT NULL DEFAULT '',
  already_applied        INTEGER NOT NULL DEFAULT 0,
  restart_pending        INTEGER NOT NULL DEFAULT 0,
  window_overrun         INTEGER NOT NULL DEFAULT 0,
  installer_started_at   TEXT,
  installer_finished_at  TEXT,
  result_phase           TEXT NOT NULL DEFAULT '',
  change_outcome         TEXT NOT NULL DEFAULT '',
  boot_required          INTEGER NOT NULL DEFAULT 0,
  boot_marker            TEXT NOT NULL DEFAULT '',
  outcome_at             TEXT,
  original_attempt_id    TEXT NOT NULL DEFAULT '',
  legacy                 INTEGER NOT NULL DEFAULT 0,
  legacy_ambiguous       INTEGER NOT NULL DEFAULT 0,
  note                   TEXT NOT NULL DEFAULT '',
  created_at             TEXT NOT NULL,
  updated_at             TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_patch_attempts_operation ON patch_attempts(operation_id, attempt_no);
CREATE INDEX IF NOT EXISTS idx_patch_attempts_action ON patch_attempts(action_id, attempt_no);
CREATE INDEX IF NOT EXISTS idx_patch_attempts_task ON patch_attempts(task_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_patch_attempts_operation_no ON patch_attempts(operation_id, attempt_no);
CREATE TABLE IF NOT EXISTS deployment_previews (
  id                   TEXT PRIMARY KEY,
  digest               TEXT NOT NULL,
  manifest_json        TEXT NOT NULL,
  request_json         TEXT NOT NULL,
  requester            TEXT NOT NULL,
  requester_role       TEXT NOT NULL DEFAULT '',
  created_at           TEXT NOT NULL,
  expires_at           TEXT NOT NULL,
  state                TEXT NOT NULL DEFAULT 'ready',
  confirmation_digest  TEXT NOT NULL DEFAULT '',
  confirm_actor        TEXT NOT NULL DEFAULT '',
  operation_ids_json   TEXT NOT NULL DEFAULT '[]',
  campaign_id          TEXT NOT NULL DEFAULT '',
  confirmed_at         TEXT NOT NULL DEFAULT '',
  updated_at           TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_deployment_previews_expiry ON deployment_previews(expires_at);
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
	if err := ensureColumn(db, "patch_operations", "attempt_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return nil, fmt.Errorf("migrate patch operations schema: %w", err)
	}
	if err := ensureColumn(db, "patch_operations", "attempt_no", "INTEGER NOT NULL DEFAULT 1"); err != nil {
		return nil, fmt.Errorf("migrate patch operations schema: %w", err)
	}
	if err := ensureColumn(db, "patch_attempts", "window_overrun", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return nil, fmt.Errorf("migrate patch attempts schema: %w", err)
	}
	for _, col := range []struct{ name, ddl string }{
		{"installer_started_at", "TEXT"},
		{"installer_finished_at", "TEXT"},
		{"result_phase", "TEXT NOT NULL DEFAULT ''"},
		{"change_outcome", "TEXT NOT NULL DEFAULT ''"},
		{"boot_required", "INTEGER NOT NULL DEFAULT 0"},
		{"boot_marker", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureColumn(db, "patch_attempts", col.name, col.ddl); err != nil {
			return nil, fmt.Errorf("migrate patch attempts schema: %w", err)
		}
	}
	if err := migrateLegacyAttempts(context.Background(), db); err != nil {
		return nil, fmt.Errorf("migrate legacy patch attempts: %w", err)
	}
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }}, nil
}

// ensureColumn adds a column to an existing table when missing.
func ensureColumn(db *sql.DB, table, column, ddl string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	_, err = db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, ddl))
	if err != nil && strings.Contains(err.Error(), "duplicate column name") {
		return nil
	}
	return err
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
	AttemptID           string            `json:"attempt_id,omitempty"`
	AttemptNo           int               `json:"attempt_no,omitempty"`
	CreatedAt           time.Time         `json:"created_at"`
	UpdatedAt           time.Time         `json:"updated_at"`
}

// Attempt is one immutable execution attempt under an operation. Its endpoint,
// target, baseline, scope and approval are frozen at creation/approval; only
// activity fields for this attempt (state, task binding, result, observed
// versions and outcome time) change during its lifecycle. A retry or rollback
// creates a new attempt rather than rewriting history.
type Attempt struct {
	ID                  string            `json:"id"`
	OperationID         string            `json:"operation_id"`
	AttemptNo           int               `json:"attempt_no"`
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
	ItemIDs             []string          `json:"item_ids,omitempty"`
	PlanJSON            string            `json:"plan_json,omitempty"`
	ApprovedBy          string            `json:"approved_by,omitempty"`
	ApprovedAt          *time.Time        `json:"approved_at,omitempty"`
	WindowStart         *time.Time        `json:"window_start,omitempty"`
	WindowEnd           *time.Time        `json:"window_end,omitempty"`
	ScheduledFor        *time.Time        `json:"scheduled_for,omitempty"`
	RebootPolicy        string            `json:"reboot_policy"`
	State               string            `json:"state"`
	TaskID              string            `json:"task_id,omitempty"`
	TaskAttempt         int               `json:"task_attempt,omitempty"`
	ScanTaskID          string            `json:"scan_task_id,omitempty"`
	Result              *patchwire.Result `json:"result,omitempty"`
	BeforeVersion       string            `json:"before_version,omitempty"`
	AfterVersion        string            `json:"after_version,omitempty"`
	BeforeBuild         string            `json:"before_build,omitempty"`
	AfterBuild          string            `json:"after_build,omitempty"`
	AlreadyApplied      bool              `json:"already_applied,omitempty"`
	RestartPending      bool              `json:"restart_pending,omitempty"`
	WindowOverrun       bool              `json:"window_overrun,omitempty"`
	InstallerStartedAt  *time.Time        `json:"installer_started_at,omitempty"`
	InstallerFinishedAt *time.Time        `json:"installer_finished_at,omitempty"`
	ResultPhase         string            `json:"result_phase,omitempty"`
	ChangeOutcome       string            `json:"change_outcome,omitempty"`
	BootRequired        bool              `json:"boot_required,omitempty"`
	BootMarker          string            `json:"boot_marker,omitempty"`
	OutcomeAt           *time.Time        `json:"outcome_at,omitempty"`
	OriginalAttemptID   string            `json:"original_attempt_id,omitempty"`
	Legacy              bool              `json:"legacy,omitempty"`
	LegacyAmbiguous     bool              `json:"legacy_ambiguous,omitempty"`
	Note                string            `json:"note,omitempty"`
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
	Reason       string `json:"reason,omitempty"`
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
	// AllowManifestBound is set only by the deployment-preview confirmation
	// path after it has atomically reserved the preview. Legacy campaign
	// entry points leave it false and cannot approve preview-bound operations.
	AllowManifestBound bool
}

// Campaign is one ordered deployment campaign.
type Campaign struct {
	ID                            string         `json:"id"`
	Name                          string         `json:"name"`
	State                         string         `json:"state"`
	CreatedBy                     string         `json:"created_by,omitempty"`
	CreatedAt                     time.Time      `json:"created_at"`
	UpdatedAt                     time.Time      `json:"updated_at"`
	WindowStart                   time.Time      `json:"window_start"`
	WindowEnd                     time.Time      `json:"window_end"`
	ScheduledFor                  *time.Time     `json:"scheduled_for,omitempty"`
	MaxConcurrency                int            `json:"max_concurrency"`
	CanaryCount                   int            `json:"canary_count"`
	RebootPolicy                  string         `json:"reboot_policy"`
	StopOnFailure                 bool           `json:"stop_on_failure"`
	Note                          string         `json:"note,omitempty"`
	Items                         []CampaignItem `json:"items,omitempty"`
	CanaryEndpoints               []string       `json:"canary_endpoints,omitempty"`
	CanaryEndpointIDs             []string       `json:"canary_endpoint_ids,omitempty"`
	CanaryActions                 int            `json:"canary_actions,omitempty"`
	CanaryRebootImpact            int            `json:"canary_reboot_impact,omitempty"`
	TotalEndpoints                int            `json:"total_endpoints,omitempty"`
	TotalOperations               int            `json:"total_operations"`
	ActiveOperations              int            `json:"active_operations"`
	PendingOperations             int            `json:"pending_operations"`
	RunningOperations             int            `json:"running_operations"`
	VerifiedOperations            int            `json:"verified_operations"`
	FailedOperations              int            `json:"failed_operations"`
	RebootRequiredOperations      int            `json:"reboot_required_operations"`
	NeedsReconciliationOperations int            `json:"needs_reconciliation_operations"`
	NextEventAt                   *time.Time     `json:"next_event_at,omitempty"`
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
	attempts, note, plan_json, item_ids_json, result_json, original_operation_id, created_at, updated_at, attempt_id, attempt_no`

func scanOperation(r interface{ Scan(dest ...any) error }) (Operation, error) {
	var (
		op                                            Operation
		restart, allow                                int
		requested, approved, winStart, winEnd, sched  string
		approvedAt, winStartT, winEndT, schedT        sql.NullString
		plan, itemsJSON, resultJSON, created, updated string
		attemptID                                     string
		attemptNo                                     int
	)
	if err := r.Scan(&op.ID, &op.ActionID, &op.ActionKey, &op.ActionLabel, &op.Asset, &op.AgentID,
		&op.Platform, &op.Kind, &op.Manager, &op.PackageName, &op.InstalledVersion,
		&op.TargetVersion, &op.TargetBuild, &op.KB, &op.PreviousVersion, &restart, &allow,
		&op.State, &op.RequestedBy, &requested, &op.ApprovedBy, &approvedAt, &winStartT, &winEndT,
		&schedT, &op.RebootPolicy, &op.CampaignID, &op.TaskID, &op.ScanTaskID, &op.Attempts,
		&op.Note, &plan, &itemsJSON, &resultJSON, &op.OriginalOperationID, &created, &updated, &attemptID, &attemptNo); err != nil {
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
	op.AttemptID = strings.TrimSpace(attemptID)
	op.AttemptNo = attemptNo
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

const attemptColumns = `id, operation_id, attempt_no, action_id, action_key, action_label, asset, agent_id,
	platform, kind, manager, package_name, installed_version, target_version, target_build, kb,
	previous_version, restart_required, allow_reboot, item_ids_json, plan_json, approved_by, approved_at,
	window_start, window_end, scheduled_for, reboot_policy, state, task_id, task_attempt, scan_task_id,
	result_json, before_version, after_version, before_build, after_build, already_applied,
	restart_pending, window_overrun, installer_started_at, installer_finished_at, result_phase, change_outcome, boot_required, boot_marker, outcome_at, original_attempt_id, legacy, legacy_ambiguous, note, created_at, updated_at`

func scanAttempt(r interface{ Scan(dest ...any) error }) (Attempt, error) {
	var (
		a                                                                       Attempt
		restart, allow, already, restartPending, overrun, bootReq, leg, amb     int
		itemsJSON, resultJSON, note                                             string
		resultPhase, changeOutcome                                              string
		requested, created, updated, approved, winStart                         sql.NullString
		winEnd, sched, outcome, installerStarted, installerFinished, bootMarker sql.NullString
	)
	if err := r.Scan(&a.ID, &a.OperationID, &a.AttemptNo, &a.ActionID, &a.ActionKey, &a.ActionLabel,
		&a.Asset, &a.AgentID, &a.Platform, &a.Kind, &a.Manager, &a.PackageName, &a.InstalledVersion,
		&a.TargetVersion, &a.TargetBuild, &a.KB, &a.PreviousVersion, &restart, &allow, &itemsJSON,
		&a.PlanJSON, &a.ApprovedBy, &approved, &winStart, &winEnd, &sched, &a.RebootPolicy, &a.State,
		&a.TaskID, &a.TaskAttempt, &a.ScanTaskID, &resultJSON, &a.BeforeVersion, &a.AfterVersion,
		&a.BeforeBuild, &a.AfterBuild, &already, &restartPending, &overrun, &installerStarted, &installerFinished,
		&resultPhase, &changeOutcome, &bootReq, &bootMarker, &outcome, &a.OriginalAttemptID,
		&leg, &amb, &note, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Attempt{}, ErrNotFound
		}
		return Attempt{}, err
	}
	_ = requested
	a.RestartRequired = restart != 0
	a.AllowReboot = allow != 0
	a.AlreadyApplied = already != 0
	a.RestartPending = restartPending != 0
	a.WindowOverrun = overrun != 0
	a.BootRequired = bootReq != 0
	a.BootMarker = strings.TrimSpace(bootMarker.String)
	a.ResultPhase = resultPhase
	a.ChangeOutcome = strings.TrimSpace(changeOutcome)
	if installerStarted.Valid {
		a.InstallerStartedAt = parseTimePtr(installerStarted.String)
	}
	if installerFinished.Valid {
		a.InstallerFinishedAt = parseTimePtr(installerFinished.String)
	}
	a.Legacy = leg != 0
	a.LegacyAmbiguous = amb != 0
	a.Note = note
	a.CreatedAt, _ = time.Parse(time.RFC3339, created.String)
	a.UpdatedAt, _ = time.Parse(time.RFC3339, updated.String)
	if approved.Valid {
		a.ApprovedAt = parseTimePtr(approved.String)
	}
	if winStart.Valid {
		a.WindowStart = parseTimePtr(winStart.String)
	}
	if winEnd.Valid {
		a.WindowEnd = parseTimePtr(winEnd.String)
	}
	if sched.Valid {
		a.ScheduledFor = parseTimePtr(sched.String)
	}
	if outcome.Valid {
		a.OutcomeAt = parseTimePtr(outcome.String)
	}
	if itemsJSON != "" {
		_ = json.Unmarshal([]byte(itemsJSON), &a.ItemIDs)
	}
	if resultJSON != "" {
		var res patchwire.Result
		if json.Unmarshal([]byte(resultJSON), &res) == nil {
			a.Result = &res
		}
	}
	return a, nil
}

func (s *Store) getAttemptQ(ctx context.Context, q queryer, id string) (Attempt, error) {
	return scanAttempt(q.QueryRowContext(ctx, `SELECT `+attemptColumns+` FROM patch_attempts WHERE id = ?`, strings.TrimSpace(id)))
}

// GetAttempt returns one immutable attempt record.
func (s *Store) GetAttempt(ctx context.Context, id string) (Attempt, error) {
	return s.getAttemptQ(ctx, s.db, id)
}

// ListAttempts returns every attempt for an operation, oldest first.
func (s *Store) ListAttempts(ctx context.Context, operationID string) ([]Attempt, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+attemptColumns+` FROM patch_attempts
		WHERE operation_id = ? ORDER BY attempt_no, created_at, id`, strings.TrimSpace(operationID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Attempt{}
	for rows.Next() {
		a, err := scanAttempt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func legacyAttemptID(operationID string) string {
	sum := sha256.Sum256([]byte("legacy-attempt\x00" + operationID))
	return "PAT-LEGACY-" + hex.EncodeToString(sum[:8])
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
	case "apt", "dnf", "windows_update", winapps.EdgeManager:
	default:
		return Operation{}, fmt.Errorf("managed execution is not supported for manager %q", req.Manager)
	}
	id, err := randomID("POP-")
	if err != nil {
		return Operation{}, err
	}
	attemptID, err := randomID("PAT-")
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
		(id, attempt_id, attempt_no, action_id, action_key, action_label, asset, agent_id, platform, kind, manager,
		 package_name, installed_version, target_version, target_build, kb, restart_required,
		 state, requested_by, requested_at, reboot_policy, plan_json, item_ids_json, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, attemptID, 1, req.ActionID, req.ActionKey, req.ActionLabel, req.Asset, req.AgentID, req.Platform,
		req.Kind, req.Manager, req.PackageName, req.InstalledVersion, req.TargetVersion,
		req.TargetBuild, req.KB, boolInt(req.RestartRequired), StateAwaitingApproval,
		req.RequestedBy, nowS, "manual", req.PlanJSON, string(itemsJSON), nowS, nowS); err != nil {
		return Operation{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_attempts
		(id, operation_id, attempt_no, action_id, action_key, action_label, asset, agent_id, platform,
		 kind, manager, package_name, installed_version, target_version, target_build, kb, previous_version,
		 restart_required, allow_reboot, item_ids_json, plan_json, reboot_policy, state, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		attemptID, id, 1, req.ActionID, req.ActionKey, req.ActionLabel, req.Asset, req.AgentID, req.Platform,
		req.Kind, req.Manager, req.PackageName, req.InstalledVersion, req.TargetVersion, req.TargetBuild,
		req.KB, "", boolInt(req.RestartRequired), 0, string(itemsJSON), req.PlanJSON, "manual",
		StateAwaitingApproval, nowS, nowS); err != nil {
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

// PauseCampaign stops new starts for an active deployment campaign while
// allowing installers that are already running to finish safely. Queued tasks
// that have not started are returned to the approved state with their queued
// task marked failed so a resume creates a fresh claimable task.
func (s *Store) PauseCampaign(ctx context.Context, id, actor string) (Campaign, error) {
	id = strings.TrimSpace(id)
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "operator"
	}
	now := s.now().UTC()
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Campaign{}, err
	}
	defer tx.Rollback()
	c, err := scanCampaign(tx.QueryRowContext(ctx, `SELECT `+campaignColumns+` FROM patch_campaigns WHERE id = ?`, id))
	if err != nil {
		return Campaign{}, err
	}
	if c.State == CampaignPaused {
		if err := tx.Commit(); err != nil {
			return Campaign{}, err
		}
		return s.GetCampaign(ctx, id)
	}
	if c.State != CampaignApproved && c.State != CampaignDeploying {
		return Campaign{}, fmt.Errorf("%w: campaign is %s", ErrCampaignNotPausable, c.State)
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE campaign_id = ? AND state = ?`, id, StateQueued)
	if err != nil {
		return Campaign{}, err
	}
	var queued []Operation
	for rows.Next() {
		op, serr := scanOperation(rows)
		if serr != nil {
			rows.Close()
			return Campaign{}, serr
		}
		queued = append(queued, op)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return Campaign{}, err
	}
	rows.Close()
	for _, op := range queued {
		noteText := fmt.Sprintf("paused by %s before start; awaiting resume", actor)
		if strings.TrimSpace(op.TaskID) != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?, note = ?, lease_expires_at = NULL
				WHERE id = ? AND status = ?`, fleet.TaskFailed, nowS, "paused by "+actor+" before start", op.TaskID, fleet.TaskQueued); err != nil {
				return Campaign{}, err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
				VALUES (?,?,?,?,?,?)`, op.AgentID, nowS, fleet.StateIdle, "patch", 0,
				"managed patch paused before start"); err != nil {
				return Campaign{}, err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, task_id = '', note = ?, updated_at = ?
			WHERE id = ? AND state = ?`, StateApproved, noteText, nowS, op.ID, StateQueued); err != nil {
			return Campaign{}, err
		}
		if op.AttemptID != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, task_id = '', note = ?, updated_at = ?
				WHERE id = ? AND operation_id = ? AND state = ?`, StateApproved, noteText, nowS, op.AttemptID, op.ID, StateQueued); err != nil {
				return Campaign{}, err
			}
		}
	}
	var running int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_operations WHERE campaign_id = ? AND state = ?`,
		id, StateRunning).Scan(&running); err != nil {
		return Campaign{}, err
	}
	note := fmt.Sprintf("paused by %s; %d queued operation(s) returned to approved; %d running installer(s) allowed to finish", actor, len(queued), running)
	if _, err := tx.ExecContext(ctx, `UPDATE patch_campaigns SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
		CampaignPaused, note, nowS, id); err != nil {
		return Campaign{}, err
	}
	if err := tx.Commit(); err != nil {
		return Campaign{}, err
	}
	return s.GetCampaign(ctx, id)
}

// ResumeCampaign resumes a paused campaign only inside its original
// maintenance window. Expired authorization cannot be revived by resume.
func (s *Store) ResumeCampaign(ctx context.Context, id, actor string) (Campaign, error) {
	id = strings.TrimSpace(id)
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "operator"
	}
	now := s.now().UTC()
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Campaign{}, err
	}
	defer tx.Rollback()
	c, err := scanCampaign(tx.QueryRowContext(ctx, `SELECT `+campaignColumns+` FROM patch_campaigns WHERE id = ?`, id))
	if err != nil {
		return Campaign{}, err
	}
	if c.State != CampaignPaused {
		return Campaign{}, fmt.Errorf("%w: campaign is %s", ErrCampaignNotResumable, c.State)
	}
	if !now.Before(c.WindowEnd) {
		return Campaign{}, fmt.Errorf("%w (ended %s)", ErrCampaignWindowExpired, c.WindowEnd.UTC().Format(time.RFC3339))
	}
	note := fmt.Sprintf("resumed by %s within authorization window ending %s", actor, c.WindowEnd.UTC().Format(time.RFC3339))
	if _, err := tx.ExecContext(ctx, `UPDATE patch_campaigns SET state = ?, note = ?, updated_at = ? WHERE id = ? AND state = ?`,
		CampaignApproved, note, nowS, id, CampaignPaused); err != nil {
		return Campaign{}, err
	}
	if err := tx.Commit(); err != nil {
		return Campaign{}, err
	}
	return s.GetCampaign(ctx, id)
}

// CancelCampaign stops new starts for a deployment campaign: approved and
// queued operations are canceled and queued tasks are failed before claim.
// Installers already running are left untouched so they can finish safely and
// report their result.
func (s *Store) CancelCampaign(ctx context.Context, id, actor string) (Campaign, error) {
	id = strings.TrimSpace(id)
	actor = strings.TrimSpace(actor)
	if actor == "" {
		actor = "operator"
	}
	now := s.now().UTC()
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Campaign{}, err
	}
	defer tx.Rollback()
	c, err := scanCampaign(tx.QueryRowContext(ctx, `SELECT `+campaignColumns+` FROM patch_campaigns WHERE id = ?`, id))
	if err != nil {
		return Campaign{}, err
	}
	if c.State == CampaignCanceled {
		if err := tx.Commit(); err != nil {
			return Campaign{}, err
		}
		return s.GetCampaign(ctx, id)
	}
	if c.State != CampaignApproved && c.State != CampaignDeploying && c.State != CampaignPaused {
		return Campaign{}, fmt.Errorf("%w: campaign is %s", ErrCampaignNotCancelable, c.State)
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE campaign_id = ? AND state IN (?,?)`,
		id, StateApproved, StateQueued)
	if err != nil {
		return Campaign{}, err
	}
	var pending []Operation
	for rows.Next() {
		op, serr := scanOperation(rows)
		if serr != nil {
			rows.Close()
			return Campaign{}, serr
		}
		pending = append(pending, op)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return Campaign{}, err
	}
	rows.Close()
	reason := "campaign canceled by " + actor
	for _, op := range pending {
		if err := failUnstartedOperationTx(ctx, tx, op, op.AttemptID, StateCanceled, reason, now); err != nil {
			return Campaign{}, err
		}
	}
	var running int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_operations WHERE campaign_id = ? AND state = ?`,
		id, StateRunning).Scan(&running); err != nil {
		return Campaign{}, err
	}
	note := fmt.Sprintf("canceled by %s; %d pending operation(s) canceled; %d running installer(s) allowed to finish safely", actor, len(pending), running)
	if _, err := tx.ExecContext(ctx, `UPDATE patch_campaigns SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
		CampaignCanceled, note, nowS, id); err != nil {
		return Campaign{}, err
	}
	if err := tx.Commit(); err != nil {
		return Campaign{}, err
	}
	return s.GetCampaign(ctx, id)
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
	if operationHasDeploymentManifest(op.PlanJSON) {
		return Operation{}, ErrManifestConfirmationRequired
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
	if op.AttemptID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, approved_by = ?, approved_at = ?,
			window_start = ?, window_end = ?, scheduled_for = ?, reboot_policy = ?, allow_reboot = ?, updated_at = ?
			WHERE id = ? AND operation_id = ? AND state = ?`,
			StateApproved, strings.TrimSpace(approval.Actor), nowS, start.Format(time.RFC3339),
			end.Format(time.RFC3339), fmtTimePtr(scheduled), policy, boolInt(policy == "automatic"), nowS,
			op.AttemptID, id, StateAwaitingApproval); err != nil {
			return Operation{}, err
		}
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
	if req.CanaryCount < 0 {
		return Campaign{}, fmt.Errorf("%w: canary_count cannot be negative", ErrInvalidApproval)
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
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Campaign{}, err
	}
	defer tx.Rollback()
	// Load and validate operations/endpoint eligibility before planning batches.
	opsByID := make(map[string]Operation, len(ids))
	for _, id := range ids {
		op, oerr := s.getOperationQ(ctx, tx, id)
		if oerr != nil {
			return Campaign{}, oerr
		}
		if op.State != StateAwaitingApproval {
			return Campaign{}, fmt.Errorf("%w: operation %s is %s", ErrOperationNotApproved, id, op.State)
		}
		if operationHasDeploymentManifest(op.PlanJSON) && !req.AllowManifestBound {
			return Campaign{}, fmt.Errorf("%w: operation %s is bound to an immutable deployment preview", ErrManifestConfirmationRequired, id)
		}
		capReason, aerr := agentPatchCapabilityProblemTx(ctx, tx, op.AgentID, op.Platform, op.Manager, op.PlanJSON)
		if aerr != nil {
			return Campaign{}, aerr
		}
		if capReason != "" {
			return Campaign{}, fmt.Errorf("%w: endpoint %s is not an eligible managed-patching endpoint (%s)", ErrInvalidApproval, op.Asset, capReason)
		}
		opsByID[id] = op
	}
	// Group all operations per stable endpoint identity (agent ID when known,
	// otherwise normalized asset). Endpoint groups are ordered deterministically
	// and never split across batches.
	identityOf := func(op Operation) string {
		if strings.TrimSpace(op.AgentID) != "" {
			return strings.ToLower(strings.TrimSpace(op.AgentID))
		}
		return "asset:" + strings.ToLower(strings.TrimSpace(op.Asset))
	}
	groups := map[string][]string{}
	identities := make([]string, 0, len(groups))
	for _, id := range ids {
		op := opsByID[id]
		key := identityOf(op)
		if _, ok := groups[key]; !ok {
			identities = append(identities, key)
		}
		groups[key] = append(groups[key], id)
	}
	if req.CanaryCount > len(identities) {
		return Campaign{}, fmt.Errorf("%w: canary_count %d exceeds %d distinct eligible endpoint(s)", ErrInvalidApproval, req.CanaryCount, len(identities))
	}
	batchOf := map[string]int{}
	batch := 1
	groupIdx := 0
	if req.CanaryCount > 0 {
		for i := 0; i < req.CanaryCount; i++ {
			keys := identities[groupIdx]
			groupIdx++
			for _, id := range groups[keys] {
				batchOf[id] = batch
			}
		}
		batch++
	}
	for groupIdx < len(identities) {
		for count := 0; count < req.MaxConcurrency && groupIdx < len(identities); count++ {
			key := identities[groupIdx]
			groupIdx++
			for _, id := range groups[key] {
				batchOf[id] = batch
			}
		}
		batch++
	}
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
		op := opsByID[id]
		if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET
			state = ?, approved_by = ?, approved_at = ?, window_start = ?, window_end = ?,
			scheduled_for = ?, reboot_policy = ?, allow_reboot = ?, campaign_id = ?, updated_at = ?
			WHERE id = ? AND state = ?`,
			StateApproved, strings.TrimSpace(req.CreatedBy), nowS, start.Format(time.RFC3339),
			end.Format(time.RFC3339), fmtTimePtr(scheduled), policy, boolInt(policy == "automatic"),
			campaignID, nowS, id, StateAwaitingApproval); err != nil {
			return Campaign{}, err
		}
		if op.AttemptID != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, approved_by = ?, approved_at = ?,
				window_start = ?, window_end = ?, scheduled_for = ?, reboot_policy = ?, allow_reboot = ?, updated_at = ?
				WHERE id = ? AND operation_id = ? AND state = ?`,
				StateApproved, strings.TrimSpace(req.CreatedBy), nowS, start.Format(time.RFC3339),
				end.Format(time.RFC3339), fmtTimePtr(scheduled), policy, boolInt(policy == "automatic"),
				nowS, op.AttemptID, id, StateAwaitingApproval); err != nil {
				return Campaign{}, err
			}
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
	rows, err := s.db.QueryContext(ctx, `SELECT i.operation_id, i.batch, i.position, o.asset, o.agent_id,
		o.restart_required, o.state, o.scheduled_for, o.window_start
		FROM patch_campaign_items i JOIN patch_operations o ON o.id = i.operation_id
		WHERE i.campaign_id = ? ORDER BY i.batch, i.position`, c.ID)
	if err != nil {
		return Campaign{}, err
	}
	defer rows.Close()
	seenCanary := map[string]bool{}
	seenTotal := map[string]bool{}
	now := s.now().UTC()
	var earliestPending *time.Time
	consider := func(t *time.Time) {
		if t == nil || t.IsZero() || !t.After(now) {
			return
		}
		if earliestPending == nil || t.Before(*earliestPending) {
			u := t.UTC()
			earliestPending = &u
		}
	}
	for rows.Next() {
		var it CampaignItem
		var asset, agentID, state string
		var restart int
		var scheduledRaw, windowStartRaw sql.NullString
		if err := rows.Scan(&it.OperationID, &it.Batch, &it.Position, &asset, &agentID, &restart,
			&state, &scheduledRaw, &windowStartRaw); err != nil {
			return Campaign{}, err
		}
		c.Items = append(c.Items, it)
		c.TotalOperations++
		switch state {
		case StateApproved, StateQueued, StateAwaitingApproval:
			c.PendingOperations++
			if state == StateApproved || state == StateQueued {
				if scheduledRaw.Valid && strings.TrimSpace(scheduledRaw.String) != "" {
					if t, perr := time.Parse(time.RFC3339, scheduledRaw.String); perr == nil {
						consider(&t)
					}
				} else if windowStartRaw.Valid && strings.TrimSpace(windowStartRaw.String) != "" {
					if t, perr := time.Parse(time.RFC3339, windowStartRaw.String); perr == nil {
						consider(&t)
					}
				}
			}
		case StateRunning:
			c.RunningOperations++
		case StateVerified:
			c.VerifiedOperations++
		case StateFailed:
			c.FailedOperations++
		case StateRebootRequired:
			c.RebootRequiredOperations++
		case StateNeedsReconciliation:
			c.NeedsReconciliationOperations++
		}
		if activeOperationStates[state] {
			c.ActiveOperations++
		}
		identity := strings.ToLower(strings.TrimSpace(agentID))
		if identity == "" {
			identity = "asset:" + strings.ToLower(strings.TrimSpace(asset))
		}
		if !seenTotal[identity] {
			seenTotal[identity] = true
			c.TotalEndpoints++
		}
		if it.Batch == 1 {
			if !seenCanary[identity] {
				seenCanary[identity] = true
				name := strings.TrimSpace(asset)
				if name == "" {
					name = identity
				}
				c.CanaryEndpoints = append(c.CanaryEndpoints, name)
				c.CanaryEndpointIDs = append(c.CanaryEndpointIDs, identity)
			}
			c.CanaryActions++
			if restart != 0 {
				c.CanaryRebootImpact++
			}
		}
	}
	if err := rows.Err(); err != nil {
		return Campaign{}, err
	}
	if c.State == CampaignApproved || c.State == CampaignDeploying || c.State == CampaignPaused {
		if c.ScheduledFor != nil && c.ScheduledFor.After(now) {
			u := c.ScheduledFor.UTC()
			c.NextEventAt = &u
		} else if c.WindowStart.After(now) {
			u := c.WindowStart.UTC()
			c.NextEventAt = &u
		} else if c.State != CampaignPaused && earliestPending != nil {
			c.NextEventAt = earliestPending
		}
	}
	return c, nil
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

// agentPatchCapabilityProblemTx re-reads the current endpoint agent row and
// returns the operator-visible reason when the endpoint may no longer receive
// managed patch work. It never uses a cached fleet snapshot.
func agentPatchCapabilityProblemTx(ctx context.Context, q queryer, agentID, platform, manager, planJSON string) (string, error) {
	var revoked, managed int
	var capRaw string
	err := q.QueryRowContext(ctx, `SELECT revoked, managed_patching, patch_capability_json FROM agents WHERE id = ?`, agentID).Scan(&revoked, &managed, &capRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return "endpoint agent is not enrolled", nil
	}
	if err != nil {
		return "", err
	}
	if revoked != 0 {
		return "endpoint agent is revoked", nil
	}
	if managed == 0 {
		return "endpoint has not explicitly enabled managed patching", nil
	}
	var cap *patchwire.PatchCapability
	if raw := strings.TrimSpace(capRaw); raw != "" {
		var parsed patchwire.PatchCapability
		if json.Unmarshal([]byte(raw), &parsed) == nil {
			cap = &parsed
		}
	}
	if strings.EqualFold(manager, winapps.EdgeManager) {
		appID, channel, arch := operationApplicationMeta(planJSON)
		if ok, reason := patchwire.ApplicationCapabilityEligibility(cap, platform, manager, appID, channel, arch); !ok {
			if reason == "" {
				reason = patchwire.BlockedReasonUnknownStatus
			}
			return "endpoint managed patch capability unavailable: " + reason, nil
		}
		return "", nil
	}
	if ok, reason := patchwire.CapabilityEligibility(cap, platform, manager); !ok {
		if reason == "" {
			reason = patchwire.BlockedReasonUnknownStatus
		}
		return "endpoint managed patch capability unavailable: " + reason, nil
	}
	return "", nil
}

// operationApplicationMeta extracts the typed curated-application identity held
// in an operation's immutable plan JSON. Arbitrary URLs or installer arguments
// are deliberately absent from both the plan wire and the database columns.
func operationApplicationMeta(planJSON string) (appID, channel, architecture string) {
	var meta struct {
		ApplicationID       string `json:"application_id"`
		ApplicationChannel  string `json:"application_channel"`
		PackageArchitecture string `json:"package_architecture"`
	}
	if raw := strings.TrimSpace(planJSON); raw != "" && raw != "{}" && json.Unmarshal([]byte(raw), &meta) == nil {
		return strings.TrimSpace(meta.ApplicationID), strings.TrimSpace(meta.ApplicationChannel), strings.TrimSpace(meta.PackageArchitecture)
	}
	return "", "", ""
}

func (s *Store) agentCanReceivePatchTx(ctx context.Context, q queryer, agentID, platform, manager, planJSON string, now time.Time) (bool, string, error) {
	if reason, err := agentPatchCapabilityProblemTx(ctx, q, agentID, platform, manager, planJSON); err != nil || reason != "" {
		return false, reason, err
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
	nowS := now.Format(time.RFC3339)
	truncated := truncate(note, 500)
	if _, err := q.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ? WHERE id = ?`,
		StateFailed, truncated, nowS, id); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
		WHERE id = (SELECT attempt_id FROM patch_operations WHERE id = ?)`, StateFailed, truncated, nowS, id)
	return err
}

// validateAttemptAuthorization checks the immutable attempt binding and its
// start-inclusive/end-exclusive UTC window. It never reads campaign bounds as
// authority (campaign state is checked separately).
// observeChangeOutcome classifies the observed endpoint change from the final
// result. Only "changed" can authorize a later rollback.
func observeChangeOutcome(manager string, result *patchwire.Result) string {
	if result == nil {
		return "uncertain"
	}
	if result.AlreadyApplied {
		return "noop"
	}
	if result.Status != "done" || !result.Healthy {
		return "uncertain"
	}
	var before, after string
	switch manager {
	case "apt", "dnf", "windows_update", "wusa", winapps.EdgeManager:
		before, after = result.BeforeVersion, result.AfterVersion
		if manager == "windows_update" || manager == "wusa" {
			before, after = result.BeforeBuild, result.AfterBuild
		}
	default:
		before, after = result.BeforeBuild, result.AfterBuild
	}
	before, after = strings.TrimSpace(before), strings.TrimSpace(after)
	if before == "" || after == "" {
		return "uncertain"
	}
	if strings.EqualFold(before, after) {
		// A staged cumulative update may report success and a required reboot
		// before the build changes. That is deliberately not a verified change
		// (nor a no-op): post-boot evidence decides the final outcome.
		if result.RestartPending || result.RebootRequired {
			return "uncertain"
		}
		return "noop"
	}
	return "changed"
}

func validateAttemptAuthorization(op Operation, att Attempt, now time.Time) (state, reason string, ok bool) {
	if att.ID == "" || att.ID != op.AttemptID || att.OperationID != op.ID {
		return StateMissedWindow, "attempt authorization is missing or malformed", false
	}
	if att.LegacyAmbiguous {
		return StateMissedWindow, "legacy ambiguous attempt association requires reconciliation", false
	}
	if strings.TrimSpace(att.AgentID) == "" || strings.TrimSpace(att.Asset) == "" ||
		!strings.EqualFold(strings.TrimSpace(att.AgentID), strings.TrimSpace(op.AgentID)) ||
		!strings.EqualFold(strings.TrimSpace(att.Asset), strings.TrimSpace(op.Asset)) {
		return StateMissedWindow, "attempt authorization is not bound to this endpoint", false
	}
	if att.WindowStart == nil || att.WindowEnd == nil || !att.WindowEnd.After(*att.WindowStart) {
		return StateMissedWindow, "attempt authorization has malformed maintenance bounds", false
	}
	now = now.UTC()
	if now.Before(*att.WindowStart) {
		return StateMissedWindow, fmt.Sprintf("authorization window opens at %s", att.WindowStart.UTC().Format(time.RFC3339)), false
	}
	if !now.Before(*att.WindowEnd) {
		return StateMissedWindow, fmt.Sprintf("maintenance window expired at %s", att.WindowEnd.UTC().Format(time.RFC3339)), false
	}
	return "", "", true
}

// validateAttemptCampaignTx revokes authorization when the owning campaign is
// no longer active. Campaign bounds are deliberately not consulted here; the
// attempt's own authorization window is authoritative.
func validateAttemptCampaignTx(ctx context.Context, q queryer, op Operation, att Attempt) (state, reason string, ok bool, err error) {
	if strings.TrimSpace(op.CampaignID) == "" {
		return "", "", true, nil
	}
	var cstate string
	err = q.QueryRowContext(ctx, `SELECT state FROM patch_campaigns WHERE id = ?`, op.CampaignID).Scan(&cstate)
	if errors.Is(err, sql.ErrNoRows) {
		return StateCanceled, "owning campaign no longer exists; authorization revoked", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if cstate == CampaignApproved || cstate == CampaignDeploying {
		return "", "", true, nil
	}
	// A retry attempt carries its own explicit administrator approval. A parent
	// campaign that stopped because its window expired or a prior batch failed
	// does not cancel that independently approved attempt; an explicit campaign
	// cancellation still revokes authorization.
	if att.AttemptNo > 1 && cstate == CampaignStopped {
		return "", "", true, nil
	}
	return StateCanceled, fmt.Sprintf("campaign is %s; authorization revoked before execution", cstate), false, nil
}

func attemptAuthorizationProblem(ctx context.Context, q queryer, op Operation, att Attempt, now time.Time) (state, reason string, ok bool, err error) {
	if state, reason, ok := validateAttemptAuthorization(op, att, now); !ok {
		return state, reason, false, nil
	}
	return validateAttemptCampaignTx(ctx, q, op, att)
}

// failUnstartedOperationTx expires an unclaimed approved/queued operation (and
// its queued task when present), records the operator-visible reason, and frees
// concurrency capacity. Running installers are deliberately never touched here.
func failUnstartedOperationTx(ctx context.Context, q queryer, op Operation, attemptID, state, reason string, now time.Time) error {
	nowS := now.Format(time.RFC3339)
	truncated := truncate(reason, 500)
	if strings.TrimSpace(op.TaskID) != "" {
		if _, err := q.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?, note = ?, lease_expires_at = NULL
			WHERE id = ? AND status IN (?, ?)`, fleet.TaskFailed, nowS, truncated, op.TaskID, fleet.TaskQueued, fleet.TaskRunning); err != nil {
			return err
		}
	}
	if _, err := q.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ?
		WHERE id = ? AND state IN (?, ?)`, state, truncated, nowS, op.ID, StateApproved, StateQueued); err != nil {
		return err
	}
	if attemptID != "" {
		if _, err := q.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
			WHERE id = ? AND operation_id = ? AND state IN (?, ?)`, state, truncated, nowS, attemptID, op.ID, StateApproved, StateQueued); err != nil {
			return err
		}
	}
	if strings.TrimSpace(op.AgentID) != "" {
		if _, err := q.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
			VALUES (?,?,?,?,?,?)`, op.AgentID, nowS, fleet.StateIdle, "patch", 0,
			"managed patch not started: "+truncate(reason, 250)); err != nil {
			return err
		}
	}
	return nil
}

// ReconcileExpiredTaskLeases marks patch operations whose task lease expired
// without an authoritative result as needs_reconciliation. It releases their
// global concurrency slot (no longer queued/running) while holding the endpoint
// and dependent campaign batches from further patch attempts.
func (s *Store) ReconcileExpiredTaskLeases(ctx context.Context, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n, err := s.reconcileExpiredTaskLeasesTx(ctx, tx, now)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) reconcileExpiredTaskLeasesTx(ctx context.Context, q queryer, now time.Time) (int, error) {
	nowS := now.UTC().Format(time.RFC3339)
	rows, err := q.QueryContext(ctx, `SELECT `+prefixedOpColumns("o")+` FROM patch_operations o
		JOIN agent_tasks t ON t.id = o.task_id
		WHERE o.state IN (?,?) AND t.kind = ? AND (
			(t.status = ? AND (lower(t.note) LIKE 'lease expired%' OR lower(t.note) LIKE '%reconciliation%'))
			OR (t.status = ? AND t.lease_expires_at IS NOT NULL AND t.lease_expires_at < ?)
		)`,
		StateQueued, StateRunning, fleet.TaskPatch,
		fleet.TaskFailed, fleet.TaskRunning, nowS)
	if err != nil {
		return 0, err
	}
	var ops []Operation
	for rows.Next() {
		op, serr := scanOperation(rows)
		if serr != nil {
			rows.Close()
			return 0, serr
		}
		ops = append(ops, op)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	note := "task lease expired before authoritative result; installed state unknown; reconciliation required"
	changed := 0
	for _, op := range ops {
		res, err := q.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ?
			WHERE id = ? AND state IN (?,?)`, StateNeedsReconciliation, note, nowS, op.ID, StateQueued, StateRunning)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			continue
		}
		if op.AttemptID != "" {
			if _, err := q.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
				WHERE id = ? AND operation_id = ?`, StateNeedsReconciliation, note, nowS, op.AttemptID, op.ID); err != nil {
				return 0, err
			}
		}
		if _, err := q.ExecContext(ctx, `INSERT INTO agent_events (agent_id, at, state, phase, percent, message)
			VALUES (?,?,?,?,?,?)`, op.AgentID, nowS, fleet.StateIdle, "patch", 0,
			"managed patch result unknown: reconciliation required (operation "+op.ID+")"); err != nil {
			return 0, err
		}
		changed++
	}
	return changed, nil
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
	isRetry := op.AttemptNo > 1
	if op.CampaignID != "" && !isRetry {
		// Campaign concurrency is enforced by the caller; retries are scheduled
		// independently and use the global cap below.
	} else if *currentGlobal >= maxGlobal {
		return nil, nil
	}
	// Re-check the action still has open findings. A queued patch whose
	// findings were resolved/accepted manually must not run stale work.
	if op.ScheduledFor != nil && now.Before(*op.ScheduledFor) {
		return nil, nil
	}
	var att Attempt
	if op.AttemptID != "" {
		a, aerr := s.getAttemptQ(ctx, tx, op.AttemptID)
		if aerr != nil && !errors.Is(aerr, sql.ErrNoRows) {
			return nil, aerr
		}
		if aerr == nil {
			att = a
		}
	}
	// A future window is not an authorization failure; keep the operation
	// approved until its attempt's scheduled/start time arrives.
	if att.WindowStart != nil && now.Before(*att.WindowStart) {
		return nil, nil
	}
	if att.ScheduledFor != nil && now.Before(*att.ScheduledFor) {
		return nil, nil
	}
	if state, reason, ok, aerr := attemptAuthorizationProblem(ctx, tx, op, att, now); aerr != nil {
		return nil, aerr
	} else if !ok {
		return nil, failUnstartedOperationTx(ctx, tx, op, op.AttemptID, state, reason, now)
	} else if att.State != StateApproved {
		return nil, failUnstartedOperationTx(ctx, tx, op, op.AttemptID, StateMissedWindow,
			fmt.Sprintf("attempt authorization is not approved for dispatch (state %s)", att.State), now)
	}
	// Hold an endpoint that has an unresolved attempt until reconciliation;
	// leave unrelated approved work pending instead of failing it.
	if op.AgentID != "" {
		var held int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_operations WHERE agent_id = ? AND state = ?`,
			op.AgentID, StateNeedsReconciliation).Scan(&held); err != nil {
			return nil, err
		}
		if held > 0 {
			return nil, nil
		}
	}
	// Finding-derived operations must still have open remediation work. A
	// manifest-bound update-centric operation is authorized by its frozen
	// offered-update target and must not require a CVE finding.
	if op.ActionID != "" && !operationHasDeploymentManifest(op.PlanJSON) {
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
	if expiry, bound := operationManifestExpiry(op.PlanJSON); bound && (expiry.IsZero() || !now.Before(expiry)) {
		return nil, markOperationFailedTx(ctx, tx, op.ID, "deployment manifest authorization expired before dispatch", now)
	}
	ok, reason, err := s.agentCanReceivePatchTx(ctx, tx, op.AgentID, op.Platform, op.Manager, op.PlanJSON, now)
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
	if op.AttemptID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, task_id = ?, updated_at = ?
			WHERE id = ? AND operation_id = ?`, StateQueued, taskID, nowS, op.AttemptID, op.ID); err != nil {
			return nil, err
		}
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
	if _, err := s.reconcileExpiredTaskLeasesTx(ctx, tx, now); err != nil {
		return nil, err
	}
	currentGlobal, err := s.activeOperationsTx(ctx, tx, "")
	if err != nil {
		return nil, err
	}
	// Expire unclaimed queued tasks whose attempt authorization is no longer
	// valid (window closed or campaign canceled/stopped between queueing and
	// claim). Running installers are left to finish safely.
	qRows, err := tx.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE state = ?`, StateQueued)
	if err != nil {
		return nil, err
	}
	var queuedOps []Operation
	for qRows.Next() {
		op, serr := scanOperation(qRows)
		if serr != nil {
			qRows.Close()
			return nil, serr
		}
		queuedOps = append(queuedOps, op)
	}
	if err := qRows.Err(); err != nil {
		qRows.Close()
		return nil, err
	}
	qRows.Close()
	for _, op := range queuedOps {
		var att Attempt
		if op.AttemptID != "" {
			if a, aerr := s.getAttemptQ(ctx, tx, op.AttemptID); aerr == nil {
				att = a
			} else if !errors.Is(aerr, sql.ErrNoRows) {
				return nil, aerr
			}
		}
		state, reason, ok, aerr := attemptAuthorizationProblem(ctx, tx, op, att, now)
		if aerr != nil {
			return nil, aerr
		}
		if !ok {
			if err := failUnstartedOperationTx(ctx, tx, op, op.AttemptID, state, reason, now); err != nil {
				return nil, err
			}
			continue
		}
		if capReason, cerr := agentPatchCapabilityProblemTx(ctx, tx, op.AgentID, op.Platform, op.Manager, op.PlanJSON); cerr != nil {
			return nil, cerr
		} else if capReason != "" {
			if err := failUnstartedOperationTx(ctx, tx, op, op.AttemptID, StateFailed, capReason, now); err != nil {
				return nil, err
			}
		}
	}
	currentGlobal, err = s.activeOperationsTx(ctx, tx, "")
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
			if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
				WHERE state = ? AND operation_id IN (SELECT id FROM patch_operations
					WHERE campaign_id = ? AND state = ?
					AND COALESCE((SELECT attempt_no FROM patch_attempts pa WHERE pa.id = patch_operations.attempt_id), 1) = 1)`,
				StateMissedWindow, "campaign maintenance window expired before start", now.Format(time.RFC3339),
				StateApproved, c.ID, StateApproved); err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ?
				WHERE campaign_id = ? AND state = ?
				AND COALESCE((SELECT attempt_no FROM patch_attempts pa WHERE pa.id = patch_operations.attempt_id), 1) = 1`,
				StateMissedWindow, "campaign maintenance window expired before start",
				now.Format(time.RFC3339), c.ID, StateApproved); err != nil {
				return nil, err
			}
			continue
		}
		// Load ordered campaign items and their operation states.
		iRows, err := tx.QueryContext(ctx, `SELECT i.operation_id, i.batch, i.position, o.state
			FROM patch_campaign_items i JOIN patch_operations o ON o.id = i.operation_id
			WHERE i.campaign_id = ?
			AND COALESCE((SELECT attempt_no FROM patch_attempts pa WHERE pa.id = o.attempt_id), 1) = 1
			ORDER BY i.batch, i.position`, c.ID)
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
							if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
								WHERE id = (SELECT attempt_id FROM patch_operations WHERE id = ?) AND state = ?`,
								StateCanceled, "campaign stopped: previous batch failed", now.Format(time.RFC3339), it.id, StateApproved); err != nil {
								return nil, err
							}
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

	// Individual approved operations plus retries under campaign history. Retry
	// attempts are scheduled by their own attempt window, not the parent
	// campaign's window or batches.
	oRows, err := tx.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations
		WHERE state = ? AND (campaign_id = '' OR COALESCE((SELECT attempt_no FROM patch_attempts pa WHERE pa.id = patch_operations.attempt_id), 1) > 1)
		ORDER BY COALESCE(scheduled_for, window_start), created_at, id`, StateApproved)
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
		var att Attempt
		if op.AttemptID != "" {
			if a, aerr := s.getAttemptQ(ctx, tx, op.AttemptID); aerr == nil {
				att = a
			} else if !errors.Is(aerr, sql.ErrNoRows) {
				return nil, aerr
			}
		}
		if att.ID != "" {
			if att.ScheduledFor != nil && now.Before(*att.ScheduledFor) {
				continue
			}
			if att.WindowStart != nil && now.Before(*att.WindowStart) {
				continue
			}
			if att.WindowEnd != nil && !now.Before(*att.WindowEnd) {
				reason := fmt.Sprintf("maintenance window expired at %s before the operation could start", att.WindowEnd.UTC().Format(time.RFC3339))
				if err := failUnstartedOperationTx(ctx, tx, op, op.AttemptID, StateMissedWindow, reason, now); err != nil {
					return nil, err
				}
				continue
			}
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

// Wire converts the stored operation to the narrow agent payload, including
// the attempt-scoped authorization bounds. Malformed or missing authorization
// fields produce a payload without Authorization so the agent fails closed.
func (op Operation) Wire() patchwire.Operation {
	w := patchwire.Operation{
		ID: op.ID, AttemptID: op.AttemptID, AgentID: op.AgentID, ActionID: op.ActionID, Asset: op.Asset,
		Platform: op.Platform, Kind: op.Kind, Manager: op.Manager,
		PackageName: op.PackageName, InstalledVersion: op.InstalledVersion,
		TargetVersion: op.TargetVersion, TargetBuild: op.TargetBuild, KB: op.KB,
		PreviousVersion: op.PreviousVersion, RestartRequired: op.RestartRequired,
		AllowReboot: op.AllowReboot, Rollback: op.Kind == patchwire.KindRollback || op.OriginalOperationID != "",
		OriginalID: op.OriginalOperationID,
	}
	var planMeta struct {
		UpdateID                    string `json:"update_id"`
		UpdateRevision              string `json:"update_revision"`
		PackageArchitecture         string `json:"package_architecture"`
		ApplicationID               string `json:"application_id"`
		ApplicationChannel          string `json:"application_channel"`
		DeploymentManifestID        string `json:"deployment_manifest_id"`
		DeploymentManifestDigest    string `json:"deployment_manifest_digest"`
		DeploymentManifestExpiresAt string `json:"deployment_manifest_expires_at"`
	}
	if raw := strings.TrimSpace(op.PlanJSON); raw != "" && raw != "{}" && json.Unmarshal([]byte(raw), &planMeta) == nil {
		w.UpdateID = strings.TrimSpace(planMeta.UpdateID)
		w.PackageArchitecture = strings.TrimSpace(planMeta.PackageArchitecture)
		w.ApplicationID = strings.TrimSpace(planMeta.ApplicationID)
		w.ApplicationChannel = strings.TrimSpace(planMeta.ApplicationChannel)
		if rev, err := strconv.Atoi(strings.TrimSpace(planMeta.UpdateRevision)); err == nil && rev > 0 {
			w.RevisionNumber = rev
		}
	}
	if op.AttemptID != "" && op.WindowStart != nil && op.WindowEnd != nil && op.WindowEnd.After(*op.WindowStart) {
		status := patchwire.AuthorizationStatusAuthorized
		switch op.State {
		case StateApproved, StateQueued, StateRunning:
		default:
			status = "revoked"
		}
		w.Authorization = &patchwire.Authorization{
			AttemptID: op.AttemptID, OperationID: op.ID, AgentID: op.AgentID, Asset: op.Asset,
			Status: status, WindowStart: op.WindowStart.UTC(), WindowEnd: op.WindowEnd.UTC(),
			RebootPolicy: op.RebootPolicy, AllowReboot: op.AllowReboot,
			ManifestID:     strings.TrimSpace(planMeta.DeploymentManifestID),
			ManifestDigest: strings.TrimSpace(planMeta.DeploymentManifestDigest),
		}
		if rawExpiry := strings.TrimSpace(planMeta.DeploymentManifestExpiresAt); rawExpiry != "" {
			if t, err := time.Parse(time.RFC3339, rawExpiry); err == nil {
				u := t.UTC()
				w.Authorization.ManifestExpiresAt = &u
			}
		}
	}
	if w.Authorization != nil {
		w.Authorization.PayloadDigest = patchwire.ComputePayloadDigest(w)
	}
	return w
}

// operationHasDeploymentManifest reports whether a plan was frozen from a
// deployment preview manifest. Such operations can only be approved through
// the manifest confirmation path.
func operationHasDeploymentManifest(planJSON string) bool {
	raw := strings.TrimSpace(planJSON)
	if raw == "" || raw == "{}" {
		return false
	}
	var meta struct {
		ID     string `json:"deployment_manifest_id"`
		Digest string `json:"deployment_manifest_digest"`
	}
	if json.Unmarshal([]byte(raw), &meta) != nil {
		return false
	}
	return strings.TrimSpace(meta.ID) != "" || strings.TrimSpace(meta.Digest) != ""
}

// operationManifestExpiry returns the frozen deployment-manifest expiry when
// the operation plan carries a manifest binding.
func operationManifestExpiry(planJSON string) (time.Time, bool) {
	raw := strings.TrimSpace(planJSON)
	if raw == "" || raw == "{}" {
		return time.Time{}, false
	}
	var meta struct {
		ID      string `json:"deployment_manifest_id"`
		Digest  string `json:"deployment_manifest_digest"`
		Expires string `json:"deployment_manifest_expires_at"`
	}
	if json.Unmarshal([]byte(raw), &meta) != nil {
		return time.Time{}, false
	}
	if strings.TrimSpace(meta.ID) == "" && strings.TrimSpace(meta.Digest) == "" {
		return time.Time{}, false
	}
	rawExpiry := strings.TrimSpace(meta.Expires)
	if rawExpiry == "" {
		return time.Time{}, true
	}
	t, err := time.Parse(time.RFC3339, rawExpiry)
	if err != nil {
		return time.Time{}, true
	}
	return t.UTC(), true
}

// AuthorizeClaim revalidates the attempt's authoritative window and campaign
// status atomically when an endpoint claims a queued patch task. Invalid or
// expired authorization expires the task/operation instead of delivering work.
func (s *Store) AuthorizeClaim(ctx context.Context, taskID string, now time.Time) (Operation, error) {
	taskID = strings.TrimSpace(taskID)
	now = now.UTC()
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Operation{}, err
	}
	defer tx.Rollback()
	op, err := scanOperation(tx.QueryRowContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE task_id = ?`, taskID))
	if err != nil {
		return Operation{}, err
	}
	deny := func(state, reason string) (Operation, error) {
		if err := failUnstartedOperationTx(ctx, tx, op, op.AttemptID, state, reason, now); err != nil {
			return Operation{}, err
		}
		if err := tx.Commit(); err != nil {
			return Operation{}, err
		}
		return Operation{}, fmt.Errorf("%w: %s", ErrAuthorizationInvalid, reason)
	}
	if op.State != StateQueued {
		return deny(StateCanceled, fmt.Sprintf("operation is %s; authorization revoked", op.State))
	}
	var held int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_operations WHERE agent_id = ? AND state = ? AND id <> ?`,
		op.AgentID, StateNeedsReconciliation, op.ID).Scan(&held); err != nil {
		return Operation{}, err
	}
	if held > 0 {
		return deny(StateNeedsReconciliation, "endpoint has an unresolved patch attempt requiring reconciliation")
	}
	var att Attempt
	if op.AttemptID != "" {
		att, err = s.getAttemptQ(ctx, tx, op.AttemptID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return Operation{}, err
		}
	}
	if att.ID == "" || att.State != StateQueued {
		state := StateMissedWindow
		if att.State == StateCanceled {
			state = StateCanceled
		}
		return deny(state, "attempt authorization is not queued for execution")
	}
	state, reason, ok, aerr := attemptAuthorizationProblem(ctx, tx, op, att, now)
	if aerr != nil {
		return Operation{}, aerr
	}
	if !ok {
		return deny(state, reason)
	}
	if expiry, bound := operationManifestExpiry(op.PlanJSON); bound && (expiry.IsZero() || !now.Before(expiry)) {
		return deny(StateFailed, "deployment manifest authorization expired before claim")
	}
	if capReason, cerr := agentPatchCapabilityProblemTx(ctx, tx, op.AgentID, op.Platform, op.Manager, op.PlanJSON); cerr != nil {
		return Operation{}, cerr
	} else if capReason != "" {
		return deny(StateFailed, capReason)
	}
	res, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, updated_at = ? WHERE id = ? AND state = ?`,
		StateRunning, nowS, op.ID, StateQueued)
	if err != nil {
		return Operation{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return Operation{}, ErrTaskStale
	}
	if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, task_attempt = (SELECT attempts FROM agent_tasks WHERE id = ?), updated_at = ?
		WHERE id = ? AND operation_id = ? AND task_id = ?`,
		StateRunning, taskID, nowS, op.AttemptID, op.ID, taskID); err != nil {
		return Operation{}, err
	}
	updated, err := scanOperation(tx.QueryRowContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE id = ?`, op.ID))
	if err != nil {
		return Operation{}, err
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, err
	}
	return updated, nil
}

// MarkRunning records that an agent claimed a queued patch task after
// revalidating the attempt authorization at the current store time.
func (s *Store) MarkRunning(ctx context.Context, taskID string) error {
	_, err := s.AuthorizeClaim(ctx, taskID, s.now())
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
	op, oerr := scanOperation(tx.QueryRowContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE task_id = ?`, taskID))
	if errors.Is(oerr, sql.ErrNoRows) {
		return Operation{}, false, ErrTaskStale
	}
	if oerr != nil {
		return Operation{}, false, oerr
	}
	if result.OperationID != "" && result.OperationID != op.ID {
		return Operation{}, false, ErrTaskStale
	}
	if result.AttemptID != "" && result.AttemptID != op.AttemptID {
		return Operation{}, false, ErrTaskStale
	}
	lateUnknown := taskStatus == fleet.TaskFailed && taskAttempts == attempt &&
		(op.State == StateRunning || op.State == StateNeedsReconciliation) && op.Result == nil &&
		(strings.Contains(strings.ToLower(note), "lease expired") || strings.Contains(strings.ToLower(note), "reconciliation"))
	if taskStatus == fleet.TaskDone || taskStatus == fleet.TaskFailed {
		if taskAttempts != attempt {
			return Operation{}, false, ErrTaskStale
		}
		if !lateUnknown {
			return op, true, nil
		}
	} else if taskStatus != fleet.TaskRunning || taskAttempts != attempt || attempt <= 0 {
		return Operation{}, false, ErrTaskStale
	} else if !leaseRaw.Valid || leaseRaw.String == "" || leaseRaw.String < nowS {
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
	var res sql.Result
	if lateUnknown {
		// A genuine late result for an attempt whose lease already expired is
		// authoritative once its sender/task/attempt/operation bindings match.
		res, err = tx.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?, note = ?, lease_expires_at = NULL
			WHERE id = ? AND agent_id = ? AND status = ? AND attempts = ?`,
			taskOutcome, nowS, taskNote, taskID, agentID, fleet.TaskFailed, attempt)
	} else {
		res, err = tx.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, finished_at = ?, note = ?, lease_expires_at = NULL
			WHERE id = ? AND agent_id = ? AND status = ? AND attempts = ? AND lease_expires_at >= ?`,
			taskOutcome, nowS, taskNote, taskID, agentID, fleet.TaskRunning, attempt, nowS)
	}
	if err != nil {
		return Operation{}, false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return Operation{}, false, ErrTaskStale
	}
	state := StateFailed
	noteText := result.Note
	if result.Status == "done" && result.Healthy {
		if result.RestartPending {
			state = StateRebootRequired
		} else {
			state = StateApplied
		}
	}
	if !result.Healthy && noteText == "" {
		noteText = "post-installation health check failed"
	}
	var att Attempt
	hasAttempt := false
	if op.AttemptID != "" {
		if a, aerr := s.getAttemptQ(ctx, tx, op.AttemptID); aerr == nil {
			att = a
			hasAttempt = true
		} else if !errors.Is(aerr, sql.ErrNoRows) {
			return Operation{}, false, aerr
		}
	}
	overrun := result.WindowOverrun
	if hasAttempt && att.WindowEnd != nil {
		if !now.Before(*att.WindowEnd) {
			overrun = true
		}
		if !result.CompletedAt.IsZero() && !result.CompletedAt.Before(*att.WindowEnd) {
			overrun = true
		}
	}
	if overrun {
		result.WindowOverrun = true
		if !strings.Contains(strings.ToLower(noteText), "after the approved window") {
			noteText = strings.TrimSpace(noteText + " (installation completed after the approved window; a new authorization is required for another change or reboot)")
		}
	}
	result.Note = noteText
	resultJSON, _ := json.Marshal(result)
	if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, result_json = ?, attempts = ?, updated_at = ?
		WHERE id = ?`, state, truncate(noteText, 500), string(resultJSON), taskAttempts, nowS, op.ID); err != nil {
		return Operation{}, false, err
	}
	outcomeS := nowS
	if !result.CompletedAt.IsZero() {
		outcomeS = result.CompletedAt.UTC().Format(time.RFC3339)
	}
	installerStartS := nowS
	if !result.StartedAt.IsZero() {
		installerStartS = result.StartedAt.UTC().Format(time.RFC3339)
	}
	if op.AttemptID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, result_json = ?, task_attempt = ?,
			before_version = ?, after_version = ?, before_build = ?, after_build = ?, already_applied = ?, restart_pending = ?,
			window_overrun = ?, installer_started_at = ?, installer_finished_at = ?, result_phase = ?, change_outcome = ?, boot_required = ?, boot_marker = ?,
			outcome_at = ?, updated_at = ? WHERE id = ? AND operation_id = ?`,
			state, truncate(noteText, 500), string(resultJSON), taskAttempts, result.BeforeVersion, result.AfterVersion,
			result.BeforeBuild, result.AfterBuild, boolInt(result.AlreadyApplied), boolInt(result.RestartPending),
			boolInt(overrun), installerStartS, outcomeS, result.Stage, observeChangeOutcome(op.Manager, &result), boolInt(result.RestartPending), result.BootID,
			outcomeS, nowS, op.AttemptID, op.ID); err != nil {
			return Operation{}, false, err
		}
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
	id = strings.TrimSpace(id)
	scanTaskID = strings.TrimSpace(scanTaskID)
	nowS := s.now().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `UPDATE patch_operations SET state = ?, scan_task_id = ?, updated_at = ?
		WHERE id = ? AND state IN (?,?,?,?)`,
		StateVerificationPending, scanTaskID, nowS, id, StateApplied, StateRebootRequired, StateVerificationPending, StateVerified)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if _, err := s.db.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, scan_task_id = ?, updated_at = ?
			WHERE id = (SELECT attempt_id FROM patch_operations WHERE id = ?)`, StateVerificationPending, scanTaskID, nowS, id); err != nil {
			return err
		}
	}
	return nil
}

// MarkVerificationLinkFailed records that the package operation succeeded but
// the server could not open a verification expectation. It is never silently
// treated as resolved.
func (s *Store) MarkVerificationLinkFailed(ctx context.Context, id, reason string) error {
	id = strings.TrimSpace(id)
	nowS := s.now().Format(time.RFC3339)
	note := truncate("installed but verification linkage failed: "+reason, 500)
	if _, err := s.db.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ?
		WHERE id = ?`, StateFailed, note, nowS, id); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
		WHERE id = (SELECT attempt_id FROM patch_operations WHERE id = ?)`, StateFailed, note, nowS, id)
	return err
}

// RollbacksPendingVerification returns rollback operations awaiting their
// dedicated post-reversal verification scan.
func (s *Store) RollbacksPendingVerification(ctx context.Context, taskID string) ([]Operation, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations
		WHERE kind = ? AND state = ? AND scan_task_id = ? ORDER BY created_at, id`,
		patchwire.KindRollback, StateVerificationPending, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		op, serr := scanOperation(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

// ManifestOperationsPendingVerification returns update-centric manifest-bound
// operations awaiting the scan bound to scan_task_id.
func (s *Store) ManifestOperationsPendingVerification(ctx context.Context, taskID string) ([]Operation, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations
		WHERE state = ? AND scan_task_id = ? ORDER BY created_at, id`, StateVerificationPending, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		op, serr := scanOperation(rows)
		if serr != nil {
			return nil, serr
		}
		if !operationHasDeploymentManifest(op.PlanJSON) {
			continue
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

// ManifestOperationsPendingVerificationForAsset lists verification-pending
// update-centric manifest operations for an asset, allowing a fresh post-change
// assessment to settle a task whose original verification scan was lost.
func (s *Store) ManifestOperationsPendingVerificationForAsset(ctx context.Context, asset string) ([]Operation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations
		WHERE state = ? AND lower(asset) = lower(?) ORDER BY created_at, id`, StateVerificationPending, strings.TrimSpace(asset))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		op, serr := scanOperation(rows)
		if serr != nil {
			return nil, serr
		}
		if !operationHasDeploymentManifest(op.PlanJSON) {
			continue
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

// MarkManifestVerified settles an update-centric manifest operation from its
// independent post-change assessment.
func (s *Store) MarkManifestVerified(ctx context.Context, id, reportID string) error {
	id = strings.TrimSpace(id)
	reportID = strings.TrimSpace(reportID)
	if id == "" || reportID == "" {
		return errors.New("operation and verification report are required")
	}
	nowS := s.now().UTC().Format(time.RFC3339)
	note := "verified by independent assessment " + reportID
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	op, err := s.getOperationQ(ctx, tx, id)
	if err != nil {
		return err
	}
	if !operationHasDeploymentManifest(op.PlanJSON) {
		return ErrTaskStale
	}
	if op.State == StateVerified {
		return nil
	}
	if op.State != StateVerificationPending && op.State != StateRebootRequired && op.State != StateApplied {
		return ErrTaskStale
	}
	res, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ?
		WHERE id = ? AND state IN (?,?,?)`, StateVerified, note, nowS, id, StateVerificationPending, StateRebootRequired, StateApplied)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil
	}
	if op.AttemptID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
			WHERE id = ? AND operation_id = ?`, StateVerified, note, nowS, op.AttemptID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MarkRollbackVerified settles a rollback operation with its own disqualifying
// scan proof while leaving the original operation/attempt history immutable.
func (s *Store) MarkRollbackVerified(ctx context.Context, id, reportID string) error {
	id = strings.TrimSpace(id)
	reportID = strings.TrimSpace(reportID)
	if id == "" || reportID == "" {
		return errors.New("rollback operation and verification report are required")
	}
	nowS := s.now().UTC().Format(time.RFC3339)
	note := "rollback verified by independent assessment " + reportID
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	op, err := s.getOperationQ(ctx, tx, id)
	if err != nil {
		return err
	}
	if op.Kind != patchwire.KindRollback {
		return ErrNotRollbackable
	}
	if op.State != StateVerificationPending && op.State != StateApplied {
		if op.State == StateRolledBack {
			return nil
		}
		return ErrTaskStale
	}
	res, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, note = ?, updated_at = ?
		WHERE id = ? AND state IN (?,?)`, StateRolledBack, note, nowS, id, StateVerificationPending, StateApplied)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return nil
	}
	if op.AttemptID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
			WHERE id = ? AND operation_id = ?`, StateRolledBack, note, nowS, op.AttemptID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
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
	rows, err := tx.QueryContext(ctx, `SELECT o.id, o.attempt_id, o.state, a.state FROM patch_operations o
		JOIN patch_attempts pa ON pa.id = o.attempt_id AND pa.operation_id = o.id
		JOIN remediation_actions a ON a.attempt_id = o.attempt_id AND a.attempt_id <> ''
		WHERE o.attempt_id <> '' AND pa.legacy_ambiguous = 0 AND a.legacy_ambiguous = 0
		AND o.state IN (?,?,?,?,?,?,?)`,
		StateApplied, StateRebootRequired, StateVerificationPending, StateVerified, StatePartiallyVerified,
		StateStillPresent, StateInconclusive)
	if err != nil {
		return 0, err
	}
	type pair struct{ id, attemptID, opState, actionState string }
	var work []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.attemptID, &p.opState, &p.actionState); err != nil {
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
		if p.opState == StateRebootRequired && next == StateVerificationPending {
			// A reboot-required attempt stays blocked until a changed boot marker and
			// a bound post-boot verification scan are observed.
			continue
		}
		if next == "" || next == p.opState {
			continue
		}
		res, err := tx.ExecContext(ctx, `UPDATE patch_operations SET state = ?, updated_at = ?
			WHERE id = ? AND attempt_id = ? AND state = ?`, next, nowS, p.id, p.attemptID, p.opState)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, updated_at = ?
			WHERE id = ? AND operation_id = ?`, next, nowS, p.attemptID, p.id); err != nil {
			return 0, err
		}
		changed++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return changed, nil
}

// OperationsAwaitingReboot returns reboot-required operations for this endpoint
// whose recorded pre-change boot marker differs from the reconnected agent's
// current boot marker.
func (s *Store) OperationsAwaitingReboot(ctx context.Context, agentID, bootID string) ([]Operation, error) {
	agentID = strings.TrimSpace(agentID)
	bootID = strings.TrimSpace(bootID)
	if agentID == "" || bootID == "" {
		return nil, nil
	}
	// #nosec G202 -- prefixed columns come from the fixed opColumns allowlist; all filters are bound parameters.
	rows, err := s.db.QueryContext(ctx, `SELECT `+prefixedOpColumns("o")+` FROM patch_operations o
		JOIN patch_attempts pa ON pa.id = o.attempt_id AND pa.operation_id = o.id
		WHERE o.agent_id = ? AND o.state = ? AND pa.boot_required = 1
		  AND pa.boot_marker <> '' AND lower(pa.boot_marker) <> lower(?)
		ORDER BY o.created_at, o.id`, agentID, StateRebootRequired, bootID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		op, serr := scanOperation(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

func prefixedOpColumns(prefix string) string {
	parts := strings.Split(opColumns, ",")
	for i := range parts {
		name := strings.TrimSpace(parts[i])
		parts[i] = prefix + "." + name
	}
	return strings.Join(parts, ", ")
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
		if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
			WHERE id = (SELECT attempt_id FROM patch_operations WHERE id = ?)`, StateCanceled, "cancelled by "+actor, nowS, id); err != nil {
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
		if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
			WHERE id = (SELECT attempt_id FROM patch_operations WHERE id = ?)`, StateCanceled, "cancelled by "+actor, nowS, id); err != nil {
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
	var prior Attempt
	hasPrior := false
	if op.AttemptID != "" {
		if a, aerr := s.getAttemptQ(ctx, tx, op.AttemptID); aerr == nil {
			prior = a
			hasPrior = true
		}
	}
	if hasPrior {
		if prior.Result != nil {
			if prior.Result.Status == "done" && prior.Result.Healthy {
				return Operation{}, fmt.Errorf("%w: the endpoint already completed this installation successfully", ErrNotRetryable)
			}
			if prior.Result.Status == "done" && !prior.Result.Healthy {
				return Operation{}, fmt.Errorf("%w: prior install completed unhealthy and requires reconciliation", ErrNotRetryable)
			}
			if prior.Result.AlreadyApplied {
				return Operation{}, fmt.Errorf("%w: target was already applied; reconciliation is required before retry", ErrNotRetryable)
			}
		}
		noteLower := strings.ToLower(prior.Note)
		if strings.Contains(noteLower, "lease expired") || strings.Contains(noteLower, "did not report back") ||
			strings.Contains(noteLower, "interrupted") || strings.Contains(noteLower, "reconciliation") {
			return Operation{}, fmt.Errorf("%w: prior attempt outcome is uncertain and requires reconciliation before retry", ErrNotRetryable)
		}
	}
	if op.CampaignID != "" {
		var cstate string
		cerr := tx.QueryRowContext(ctx, `SELECT state FROM patch_campaigns WHERE id = ?`, op.CampaignID).Scan(&cstate)
		if cerr == nil && cstate == CampaignCanceled {
			return Operation{}, fmt.Errorf("%w: the parent campaign is canceled", ErrNotRetryable)
		} else if cerr != nil && !errors.Is(cerr, sql.ErrNoRows) {
			return Operation{}, cerr
		}
	}
	// Recheck endpoint eligibility/role before authorizing another attempt.
	capReason, capErr := agentPatchCapabilityProblemTx(ctx, tx, op.AgentID, op.Platform, op.Manager, op.PlanJSON)
	if capErr != nil {
		return Operation{}, capErr
	}
	if capReason != "" {
		return Operation{}, fmt.Errorf("%w: %s", ErrNotRetryable, capReason)
	}
	// Finding-derived operations require remaining open remediation work.
	// Manifest-bound update-centric operations are authorized by their frozen
	// target and may not be retried after the manifest expires.
	if expiry, bound := operationManifestExpiry(op.PlanJSON); bound {
		if expiry.IsZero() || !now.Before(expiry) {
			return Operation{}, fmt.Errorf("%w: deployment manifest authorization expired", ErrNotRetryable)
		}
	}
	if op.ActionID != "" && !operationHasDeploymentManifest(op.PlanJSON) {
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM remediation_items
			WHERE action_id = ? AND state NOT IN (?,?,?,?,?)`,
			op.ActionID, "resolved", "risk_accepted", "false_positive",
			"pending_verification", "remediation_applied").Scan(&open); err != nil {
			return Operation{}, err
		}
		if open == 0 {
			return Operation{}, fmt.Errorf("%w: no open findings remain for this action", ErrNotRetryable)
		}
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
	if expiry, bound := operationManifestExpiry(op.PlanJSON); bound {
		if expiry.IsZero() || pe.After(expiry) {
			return Operation{}, fmt.Errorf("%w: retry window must end within the deployment manifest authorization expiry; create a fresh deployment preview for another window", ErrNotRetryable)
		}
	}
	// Copy the frozen request/target/baseline/scope from the prior attempt (or
	// legacy operation snapshot) into a fresh immutable attempt. The prior
	// attempt row is never modified by this retry.
	var nextNo int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(attempt_no),0)+1 FROM patch_attempts WHERE operation_id = ?`, id).Scan(&nextNo); err != nil {
		return Operation{}, err
	}
	if nextNo <= 0 {
		nextNo = 1
	}
	attemptID, err := randomID("PAT-")
	if err != nil {
		return Operation{}, err
	}
	itemsJSON := func() string {
		if hasPrior && len(prior.ItemIDs) > 0 {
			b, _ := json.Marshal(prior.ItemIDs)
			return string(b)
		}
		b, _ := json.Marshal(op.ItemIDs)
		return string(b)
	}()
	planJSON := op.PlanJSON
	actionID, actionKey, actionLabel := op.ActionID, op.ActionKey, op.ActionLabel
	asset, agentID, platform, kind, manager := op.Asset, op.AgentID, op.Platform, op.Kind, op.Manager
	packageName, installed, targetVersion, targetBuild, kb, previous := op.PackageName, op.InstalledVersion, op.TargetVersion, op.TargetBuild, op.KB, op.PreviousVersion
	restartRequired, allowReboot := boolInt(op.RestartRequired), boolInt(policy == "automatic")
	if hasPrior {
		planJSON = prior.PlanJSON
		actionID, actionKey, actionLabel = prior.ActionID, prior.ActionKey, prior.ActionLabel
		asset, agentID, platform, kind, manager = prior.Asset, prior.AgentID, prior.Platform, prior.Kind, prior.Manager
		packageName, installed, targetVersion, targetBuild, kb, previous = prior.PackageName, prior.InstalledVersion, prior.TargetVersion, prior.TargetBuild, prior.KB, prior.PreviousVersion
		restartRequired = boolInt(prior.RestartRequired)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_attempts
		(id, operation_id, attempt_no, action_id, action_key, action_label, asset, agent_id, platform,
		 kind, manager, package_name, installed_version, target_version, target_build, kb, previous_version,
		 restart_required, allow_reboot, item_ids_json, plan_json, approved_by, approved_at, window_start,
		 window_end, scheduled_for, reboot_policy, state, note, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		attemptID, id, nextNo, actionID, actionKey, actionLabel, asset, agentID, platform, kind, manager,
		packageName, installed, targetVersion, targetBuild, kb, previous, restartRequired, allowReboot,
		itemsJSON, planJSON, strings.TrimSpace(approval.Actor), nowS, ps.Format(time.RFC3339),
		pe.Format(time.RFC3339), fmtTimePtr(sched), policy, StateApproved,
		"retry requested by "+strings.TrimSpace(approval.Actor), nowS, nowS); err != nil {
		return Operation{}, err
	}
	noteText := fmt.Sprintf("retry requested by %s for %s..%s", strings.TrimSpace(approval.Actor), ps.UTC().Format(time.RFC3339), pe.UTC().Format(time.RFC3339))
	if reason := strings.TrimSpace(approval.Reason); reason != "" {
		noteText += "; reason: " + reason
	}
	res, err := tx.ExecContext(ctx, `UPDATE patch_operations SET
		state = ?, attempt_id = ?, attempt_no = ?, task_id = '', scan_task_id = '', result_json = '', note = ?,
		approved_by = ?, approved_at = ?, window_start = ?, window_end = ?, scheduled_for = ?,
		reboot_policy = ?, allow_reboot = ?, updated_at = ?
		WHERE id = ? AND state IN (?,?)`,
		StateApproved, attemptID, nextNo, noteText,
		strings.TrimSpace(approval.Actor), nowS, ps.Format(time.RFC3339), pe.Format(time.RFC3339),
		fmtTimePtr(sched), policy, boolInt(policy == "automatic"), nowS, id, StateFailed, StateCanceled)
	if err != nil {
		return Operation{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return Operation{}, ErrNotRetryable
	}
	if err := tx.Commit(); err != nil {
		return Operation{}, err
	}
	return s.GetOperation(ctx, id)
}

// RollbackOperation creates a controlled inverse operation with a default
// one-hour immediate approval window. RollbackOperationWithApproval accepts an
// explicit fresh approval window from the administrator.
func (s *Store) RollbackOperation(ctx context.Context, id, actor string) (Operation, error) {
	return s.RollbackOperationWithApproval(ctx, id, actor, nil)
}

// RollbackOperationWithApproval creates a new independently approved rollback
// operation only for an exact attempt whose observed outcome changed the
// endpoint, whose observed recovery target is recorded, and which has not been
// superseded by a later successful patch operation.
func (s *Store) RollbackOperationWithApproval(ctx context.Context, id, actor string, approval *Approval) (Operation, error) {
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
	var att Attempt
	hasAtt := false
	if op.AttemptID != "" {
		a, aerr := s.getAttemptQ(ctx, tx, op.AttemptID)
		if aerr != nil && !errors.Is(aerr, ErrNotFound) {
			return Operation{}, aerr
		}
		if aerr == nil {
			att = a
			hasAtt = true
		}
	}
	if hasAtt && att.LegacyAmbiguous {
		return Operation{}, fmt.Errorf("%w: legacy attempt association requires reconciliation", ErrNotRollbackable)
	}
	switch op.State {
	case StateApplied, StateVerificationPending, StateVerified, StatePartiallyVerified, StateStillPresent, StateInconclusive:
	default:
		return Operation{}, ErrNotRollbackable
	}
	if op.Kind == patchwire.KindRollback {
		return Operation{}, fmt.Errorf("%w: a rollback operation cannot itself be rolled back", ErrNotRollbackable)
	}
	if !hasAtt {
		return Operation{}, fmt.Errorf("%w: the exact patch attempt record is missing", ErrNotRollbackable)
	}
	switch att.ChangeOutcome {
	case "changed":
	case "noop":
		return Operation{}, fmt.Errorf("%w: the patch attempt reported no change (already applied)", ErrNotRollbackable)
	default:
		return Operation{}, fmt.Errorf("%w: the patch attempt outcome is uncertain or unknown; reconciliation is required", ErrNotRollbackable)
	}
	if att.Result == nil || att.Result.Status != "done" || !att.Result.Healthy {
		return Operation{}, fmt.Errorf("%w: no successful observed patch result is available for reversal", ErrNotRollbackable)
	}
	// Check for an existing rollback chain or a newer successful operation that
	// changes the same package/OS state after this attempt.
	var existingRollback int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_operations
		WHERE original_operation_id = ? AND state NOT IN (?,?)`,
		op.ID, StateFailed, StateCanceled).Scan(&existingRollback); err != nil {
		return Operation{}, err
	}
	if existingRollback > 0 {
		return Operation{}, fmt.Errorf("%w: a rollback operation already exists for this attempt", ErrNotRollbackable)
	}
	var newer int
	err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM patch_operations
		WHERE id <> ? AND lower(asset) = lower(?) AND manager = ?
		AND state IN (?,?,?,?,?,?,?) AND created_at >= ?
		AND (? IN ('windows_update','wusa') OR package_name = ?)`,
		op.ID, op.Asset, op.Manager,
		StateApplied, StateRebootRequired, StateVerificationPending, StateVerified, StatePartiallyVerified,
		StateStillPresent, StateInconclusive, op.CreatedAt.UTC().Format(time.RFC3339), op.Manager, op.PackageName).Scan(&newer)
	if err != nil {
		return Operation{}, err
	}
	if newer > 0 {
		return Operation{}, fmt.Errorf("%w: a later patch operation changed this endpoint; reconciliation is required", ErrNotRollbackable)
	}
	var target, targetBuild, observedBefore, observedAfter string
	switch op.Manager {
	case "apt", "dnf":
		observedBefore = strings.TrimSpace(firstNonEmpty(att.BeforeVersion, att.Result.BeforeVersion))
		observedAfter = strings.TrimSpace(firstNonEmpty(att.AfterVersion, att.Result.AfterVersion))
		if strings.TrimSpace(op.PackageName) == "" || observedBefore == "" || observedAfter == "" {
			return Operation{}, fmt.Errorf("%w: observed prior and installed versions are required for a supported package rollback", ErrNotRollbackable)
		}
		if strings.EqualFold(observedBefore, observedAfter) {
			return Operation{}, fmt.Errorf("%w: no observed version change; rollback is not applicable", ErrNotRollbackable)
		}
		target = observedBefore
		targetBuild = strings.TrimSpace(att.TargetBuild)
	case "windows_update", "wusa":
		observedBefore = strings.TrimSpace(firstNonEmpty(att.BeforeBuild, att.Result.BeforeBuild))
		observedAfter = strings.TrimSpace(firstNonEmpty(att.AfterBuild, att.Result.AfterBuild))
		if strings.TrimSpace(op.KB) == "" || observedBefore == "" || observedAfter == "" {
			return Operation{}, fmt.Errorf("%w: the Microsoft KB and observed prior/installed builds are required; automated Windows rollback is unavailable otherwise", ErrNotRollbackable)
		}
		if strings.EqualFold(observedBefore, observedAfter) {
			return Operation{}, fmt.Errorf("%w: no observed Windows build change; rollback is not applicable", ErrNotRollbackable)
		}
		target = ""
		targetBuild = observedBefore
	default:
		return Operation{}, fmt.Errorf("%w: automated rollback is not supported for manager %q; use the documented recovery path", ErrNotRollbackable, op.Manager)
	}
	if approval == nil {
		approval = &Approval{}
	}
	actor = strings.TrimSpace(actor)
	if approval.Actor == "" {
		approval.Actor = actor
	}
	if strings.TrimSpace(approval.RebootPolicy) == "" {
		approval.RebootPolicy = op.RebootPolicy
	}
	if strings.TrimSpace(approval.WindowStart) == "" && strings.TrimSpace(approval.WindowEnd) == "" {
		approval.WindowStart = now.UTC().Format(time.RFC3339)
		approval.WindowEnd = now.Add(time.Hour).UTC().Format(time.RFC3339)
	}
	ps, pe, sched, policy, err := parseApproval(now, *approval)
	if err != nil {
		return Operation{}, err
	}
	newID, err := randomID("POP-")
	if err != nil {
		return Operation{}, err
	}
	attemptID, err := randomID("PAT-")
	if err != nil {
		return Operation{}, err
	}
	itemsJSON := func() string {
		if len(att.ItemIDs) > 0 {
			b, _ := json.Marshal(att.ItemIDs)
			return string(b)
		}
		if len(op.ItemIDs) > 0 {
			b, _ := json.Marshal(op.ItemIDs)
			return string(b)
		}
		return "[]"
	}()
	rollbackNote := fmt.Sprintf("rollback of %s (%s) requested by %s; observed %s -> %s; recovery target %s", op.ID, att.ID, actor, observedBefore, observedAfter, firstNonEmpty(target, targetBuild, op.KB))
	if reason := strings.TrimSpace(approval.Reason); reason != "" {
		rollbackNote += "; reason: " + reason
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_operations
		(id, attempt_id, attempt_no, action_id, action_label, asset, agent_id, platform, kind, manager, package_name,
		 installed_version, target_version, target_build, kb, previous_version, restart_required,
		 allow_reboot, state, requested_by, requested_at, approved_by, approved_at, window_start,
		 window_end, scheduled_for, reboot_policy, note, plan_json, item_ids_json, original_operation_id, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		newID, attemptID, 1, "", "Rollback: "+op.ActionLabel, op.Asset, op.AgentID, op.Platform,
		patchwire.KindRollback, op.Manager, op.PackageName, observedAfter, target,
		targetBuild, op.KB, observedBefore, boolInt(op.RestartRequired), 0, StateApproved,
		actor, nowS, actor, nowS, ps.Format(time.RFC3339),
		pe.Format(time.RFC3339), fmtTimePtr(sched), policy, rollbackNote, op.PlanJSON, itemsJSON, op.ID, nowS, nowS); err != nil {
		return Operation{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO patch_attempts
		(id, operation_id, attempt_no, action_id, action_key, action_label, asset, agent_id, platform,
		 kind, manager, package_name, installed_version, target_version, target_build, kb, previous_version,
		 restart_required, allow_reboot, item_ids_json, plan_json, approved_by, approved_at, window_start,
		 window_end, scheduled_for, reboot_policy, state, original_attempt_id, note, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		attemptID, newID, 1, "", "", "Rollback: "+op.ActionLabel, op.Asset, op.AgentID, op.Platform,
		patchwire.KindRollback, op.Manager, op.PackageName, observedAfter, target, targetBuild,
		op.KB, observedBefore, boolInt(op.RestartRequired), 0, itemsJSON, op.PlanJSON,
		actor, nowS, ps.Format(time.RFC3339), pe.Format(time.RFC3339), fmtTimePtr(sched), policy, StateApproved,
		att.ID, rollbackNote, nowS, nowS); err != nil {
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
		if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET state = ?, note = ?, updated_at = ?
			WHERE id = (SELECT attempt_id FROM patch_operations WHERE id = ?)`,
			StateCanceled, truncate(note, 500), nowS, it.id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(items), nil
}

func sqliteTableExists(db *sql.DB, table string) bool {
	var name string
	return db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name) == nil
}

func sqliteTableHasColumn(db *sql.DB, table, column string) bool {
	if !sqliteTableExists(db, table) {
		return false
	}
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err == nil && name == column {
			return true
		}
	}
	return false
}

// migrateLegacyAttempts creates immutable attempt snapshots for operations that
// predate attempt identity, marks legacy associations whose evidence cannot be
// attributed to exactly one attempt, and never rewrites historical IDs.
func migrateLegacyAttempts(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations
		WHERE attempt_id = '' OR NOT EXISTS (SELECT 1 FROM patch_attempts pa WHERE pa.id = patch_operations.attempt_id)`)
	if err != nil {
		return err
	}
	var legacyOps []Operation
	for rows.Next() {
		op, serr := scanOperation(rows)
		if serr != nil {
			rows.Close()
			return serr
		}
		legacyOps = append(legacyOps, op)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, op := range legacyOps {
		attemptID := op.AttemptID
		if attemptID == "" {
			attemptID = legacyAttemptID(op.ID)
		}
		itemsJSON, _ := json.Marshal(op.ItemIDs)
		if len(itemsJSON) == 0 || string(itemsJSON) == "null" {
			itemsJSON = []byte("[]")
		}
		plan := op.PlanJSON
		if strings.TrimSpace(plan) == "" {
			plan = "{}"
		}
		var beforeV, afterV, beforeB, afterB, outcomeS string
		var already, restartPending int
		if op.Result != nil {
			beforeV, afterV = op.Result.BeforeVersion, op.Result.AfterVersion
			beforeB, afterB = op.Result.BeforeBuild, op.Result.AfterBuild
			already, restartPending = boolInt(op.Result.AlreadyApplied), boolInt(op.Result.RestartPending)
			if !op.Result.CompletedAt.IsZero() {
				outcomeS = op.Result.CompletedAt.UTC().Format(time.RFC3339)
			}
		}
		if op.ApprovedAt != nil && outcomeS == "" && op.State != StateAwaitingApproval && op.State != StateApproved {
			outcomeS = op.UpdatedAt.UTC().Format(time.RFC3339)
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO patch_attempts
			(id, operation_id, attempt_no, action_id, action_key, action_label, asset, agent_id, platform,
			 kind, manager, package_name, installed_version, target_version, target_build, kb, previous_version,
			 restart_required, allow_reboot, item_ids_json, plan_json, approved_by, approved_at, window_start,
			 window_end, scheduled_for, reboot_policy, state, task_id, scan_task_id, result_json, before_version,
			 after_version, before_build, after_build, already_applied, restart_pending, outcome_at, legacy, note,
			 created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			attemptID, op.ID, 1, op.ActionID, op.ActionKey, op.ActionLabel, op.Asset, op.AgentID, op.Platform,
			op.Kind, op.Manager, op.PackageName, op.InstalledVersion, op.TargetVersion, op.TargetBuild, op.KB,
			op.PreviousVersion, boolInt(op.RestartRequired), boolInt(op.AllowReboot), string(itemsJSON), plan,
			op.ApprovedBy, fmtTimePtr(op.ApprovedAt), fmtTimePtr(op.WindowStart), fmtTimePtr(op.WindowEnd),
			fmtTimePtr(op.ScheduledFor), firstNonEmpty(op.RebootPolicy, "manual"), op.State, op.TaskID,
			op.ScanTaskID, func() string {
				if op.Result != nil {
					b, _ := json.Marshal(op.Result)
					return string(b)
				}
				return ""
			}(),
			beforeV, afterV, beforeB, afterB, already, restartPending, outcomeS, 1,
			"legacy snapshot migrated from operation", op.CreatedAt.UTC().Format(time.RFC3339), op.UpdatedAt.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
		if op.AttemptID != attemptID {
			if _, err := tx.ExecContext(ctx, `UPDATE patch_operations SET attempt_id = ? WHERE id = ? AND attempt_id = ?`,
				attemptID, op.ID, op.AttemptID); err != nil {
				return err
			}
		}
		if outcome := observeChangeOutcome(op.Manager, op.Result); outcome != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET change_outcome = ? WHERE id = ? AND change_outcome = ''`,
				outcome, attemptID); err != nil {
				return err
			}
		}
	}
	// Multiple legacy operations sharing an action identifier cannot be mapped
	// unambiguously to historical evidence by ID alone.
	if _, err := tx.ExecContext(ctx, `UPDATE patch_attempts SET legacy_ambiguous = 1
		WHERE legacy = 1 AND legacy_ambiguous = 0 AND action_id <> '' AND action_id IN (
			SELECT action_id FROM patch_attempts WHERE legacy = 1 AND action_id <> ''
			GROUP BY action_id HAVING COUNT(*) > 1
		)`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// Backfill remediation action/item/receipt links only when the remediation
	// store has already created its additive columns.
	if sqliteTableHasColumn(db, "remediation_actions", "attempt_id") && sqliteTableHasColumn(db, "remediation_actions", "legacy_ambiguous") {
		if err := backfillRemediationAttemptLinks(db); err != nil {
			return err
		}
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func backfillRemediationAttemptLinks(db *sql.DB) error {
	matchClause := `pa.legacy = 1 AND (
		(pa.action_id <> '' AND pa.action_id = remediation_actions.id)
		OR (remediation_actions.action_key <> '' AND pa.action_key = remediation_actions.action_key AND lower(pa.asset) = lower(remediation_actions.asset))
	)`
	// Ambiguous legacy action rows: more than one candidate attempt, or a
	// candidate already marked ambiguous.
	if _, err := db.Exec(`UPDATE remediation_actions SET legacy_ambiguous = 1
		WHERE attempt_id = '' AND legacy_ambiguous = 0 AND (
			(SELECT COUNT(*) FROM patch_attempts pa WHERE ` + matchClause + `) > 1
			OR EXISTS (SELECT 1 FROM patch_attempts pa WHERE ` + matchClause + ` AND pa.legacy_ambiguous = 1)
		)`); err != nil {
		return err
	}
	if _, err := db.Exec(`UPDATE remediation_actions SET attempt_id = (
			SELECT pa.id FROM patch_attempts pa WHERE ` + matchClause + ` ORDER BY pa.id LIMIT 1
		)
		WHERE attempt_id = '' AND legacy_ambiguous = 0 AND (
			SELECT COUNT(*) FROM patch_attempts pa WHERE ` + matchClause + `
		) = 1`); err != nil {
		return err
	}
	if _, err := db.Exec(`UPDATE patch_attempts SET legacy_ambiguous = 1
		WHERE legacy = 1 AND legacy_ambiguous = 0 AND EXISTS (
			SELECT 1 FROM remediation_actions ra
			WHERE ra.legacy_ambiguous = 1 AND (
				(ra.id = patch_attempts.action_id AND patch_attempts.action_id <> '')
				OR (ra.action_key <> '' AND ra.action_key = patch_attempts.action_key AND lower(ra.asset) = lower(patch_attempts.asset))
			)
		)`); err != nil {
		return err
	}
	if sqliteTableHasColumn(db, "verification_action_items", "attempt_id") {
		if _, err := db.Exec(`UPDATE verification_action_items SET attempt_id = (
			SELECT ra.attempt_id FROM remediation_actions ra WHERE ra.id = verification_action_items.action_id
		)
		WHERE attempt_id = '' AND EXISTS (
			SELECT 1 FROM remediation_actions ra WHERE ra.id = verification_action_items.action_id
			AND ra.attempt_id <> '' AND ra.legacy_ambiguous = 0
		)`); err != nil {
			return err
		}
	}
	if sqliteTableHasColumn(db, "verification_receipts", "attempt_id") {
		if _, err := db.Exec(`UPDATE verification_receipts SET attempt_id = (
			SELECT ra.attempt_id FROM remediation_actions ra WHERE ra.id = verification_receipts.action_id
		)
		WHERE attempt_id = '' AND EXISTS (
			SELECT 1 FROM remediation_actions ra WHERE ra.id = verification_receipts.action_id
			AND ra.attempt_id <> '' AND ra.legacy_ambiguous = 0
		)`); err != nil {
			return err
		}
	}
	return nil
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
