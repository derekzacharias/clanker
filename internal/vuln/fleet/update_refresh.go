package fleet

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// UpdateRefreshCooldownError reports the next allowed automatic refresh.
type UpdateRefreshCooldownError struct {
	Next time.Time
}

func (e *UpdateRefreshCooldownError) Error() string {
	return fmt.Sprintf("update refresh is in cadence/backoff cooldown until %s", e.Next.UTC().Format(time.RFC3339))
}

func (e *UpdateRefreshCooldownError) Is(target error) bool {
	return target == ErrUpdateRefreshCooldown
}

// UpdateRefreshState is the bounded cadence/backoff state for one endpoint.
type UpdateRefreshState struct {
	AgentID             string    `json:"agent_id"`
	LastRequestedAt     time.Time `json:"last_requested_at,omitempty"`
	LastCompletedAt     time.Time `json:"last_completed_at,omitempty"`
	LastStatus          string    `json:"last_status,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	NextAllowedAt       time.Time `json:"next_allowed_at,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
}

func refreshJitter(agentID string, seed time.Time) time.Duration {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(agentID)) + "|" + seed.UTC().Format(time.RFC3339)))
	// Up to 15% of the base interval, bounded to 5 minutes, derived deterministically.
	span := int64(UpdateRefreshMinInterval * 15 / 100)
	if span <= 0 {
		return 0
	}
	v := binary.BigEndian.Uint64(sum[:8])
	return time.Duration(v % uint64(span)) // #nosec G115 -- span is a positive bounded jitter duration; the remainder fits time.Duration
}

func refreshDelay(failures int, now time.Time, agentID string) time.Duration {
	base := UpdateRefreshMinInterval
	for i := 0; i < failures && base < UpdateRefreshMaxBackoff; i++ {
		base *= 2
		if base > UpdateRefreshMaxBackoff {
			base = UpdateRefreshMaxBackoff
			break
		}
	}
	if base > UpdateRefreshMaxBackoff {
		base = UpdateRefreshMaxBackoff
	}
	return base + refreshJitter(agentID, now)
}

func parseRefreshTime(raw string) time.Time {
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	return t
}

func capabilityListContains(jsonRaw, want string) bool {
	var caps []string
	if err := json.Unmarshal([]byte(jsonRaw), &caps); err != nil {
		return false
	}
	want = strings.ToLower(strings.TrimSpace(want))
	for _, c := range caps {
		if strings.ToLower(strings.TrimSpace(c)) == want {
			return true
		}
	}
	return false
}

// QueueUpdateRefresh requests a read-only available-update refresh task for an
// endpoint. It requires the update-refresh capability, allows only one queued/
// running refresh per endpoint and enforces bounded cadence/backoff unless
// force is used (one-concurrent still always applies). It never creates an
// install/patch task.
func (s *Store) QueueUpdateRefresh(ctx context.Context, agentID string, force bool) (Task, bool, error) {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return Task{}, false, ErrNotFound
	}
	now := s.now()
	nowS := now.UTC().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Task{}, false, err
	}
	defer tx.Rollback()
	var revoked int
	var capsRaw string
	err = tx.QueryRowContext(ctx, `SELECT revoked, capabilities_json FROM agents WHERE id = ?`, agentID).Scan(&revoked, &capsRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, false, ErrNotFound
	}
	if err != nil {
		return Task{}, false, err
	}
	if revoked != 0 {
		return Task{}, false, ErrRevoked
	}
	if !capabilityListContains(capsRaw, CapabilityUpdateRefresh) {
		return Task{}, false, ErrUpdateRefreshUnsupported
	}
	// One concurrent refresh per endpoint: queued or running.
	row := tx.QueryRowContext(ctx, `SELECT id, agent_id, kind, status, requested_at, started_at, finished_at, note, report_id,
		attempts, lease_expires_at FROM agent_tasks
		WHERE agent_id = ? AND kind = ? AND status IN (?, ?)
		ORDER BY requested_at, rowid LIMIT 1`, agentID, TaskUpdateRefresh, TaskQueued, TaskRunning)
	existing, err := scanTask(row)
	if err == nil {
		return existing, false, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return Task{}, false, err
	}
	var nextRaw string
	err = tx.QueryRowContext(ctx, `SELECT next_allowed_at FROM agent_update_refresh_state WHERE agent_id = ?`, agentID).Scan(&nextRaw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Task{}, false, err
	}
	if err == nil && !force && strings.TrimSpace(nextRaw) != "" {
		if next := parseRefreshTime(nextRaw); !next.IsZero() && now.Before(next) {
			return Task{}, false, &UpdateRefreshCooldownError{Next: next}
		}
	}
	id, err := taskID()
	if err != nil {
		return Task{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_tasks
		(id, agent_id, kind, status, requested_at, note) VALUES (?,?,?,?,?,?)`,
		id, agentID, TaskUpdateRefresh, TaskQueued, nowS, "read-only update inventory refresh"); err != nil {
		return Task{}, false, err
	}
	nextAllowed := now.Add(refreshDelay(0, now, agentID))
	if _, err := tx.ExecContext(ctx, `INSERT INTO agent_update_refresh_state
		(agent_id, last_requested_at, next_allowed_at) VALUES (?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET last_requested_at = excluded.last_requested_at,
			next_allowed_at = excluded.next_allowed_at`,
		agentID, nowS, nextAllowed.UTC().Format(time.RFC3339)); err != nil {
		return Task{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return Task{}, false, err
	}
	return Task{ID: id, AgentID: agentID, Kind: TaskUpdateRefresh, Status: TaskQueued, RequestedAt: now}, true, nil
}

type refreshFinalizeDB interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *Store) finishUpdateRefresh(ctx context.Context, agentID, status, note string, now time.Time) error {
	return finalizeUpdateRefresh(ctx, s.db, agentID, status, note, now)
}

// FinalizeUpdateRefreshTask updates cadence/backoff state inside a caller's
// transaction (used by the report receipt path for update_refresh tasks).
func FinalizeUpdateRefreshTask(ctx context.Context, tx *sql.Tx, agentID, status, note string, now time.Time) error {
	return finalizeUpdateRefresh(ctx, tx, agentID, status, note, now)
}

func finalizeUpdateRefresh(ctx context.Context, q refreshFinalizeDB, agentID, status, note string, now time.Time) error {
	var failures int
	err := q.QueryRowContext(ctx, `SELECT consecutive_failures FROM agent_update_refresh_state WHERE agent_id = ?`, agentID).Scan(&failures)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if status == TaskDone {
		failures = 0
	} else {
		failures++
	}
	next := now.Add(refreshDelay(failures, now, agentID))
	lastErr := ""
	if status != TaskDone {
		lastErr = truncate(note, 300)
	}
	_, err = q.ExecContext(ctx, `INSERT INTO agent_update_refresh_state
		(agent_id, last_completed_at, last_status, consecutive_failures, next_allowed_at, last_error)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET last_completed_at = excluded.last_completed_at,
			last_status = excluded.last_status, consecutive_failures = excluded.consecutive_failures,
			next_allowed_at = excluded.next_allowed_at, last_error = excluded.last_error`,
		agentID, now.UTC().Format(time.RFC3339), status, failures, next.UTC().Format(time.RFC3339), lastErr)
	return err
}

func (s *Store) UpdateRefreshState(ctx context.Context, agentID string) (UpdateRefreshState, error) {
	var st UpdateRefreshState
	var lastReq, lastDone, next string
	err := s.db.QueryRowContext(ctx, `SELECT agent_id, last_requested_at, last_completed_at, last_status,
		consecutive_failures, next_allowed_at, last_error FROM agent_update_refresh_state WHERE agent_id = ?`, agentID).
		Scan(&st.AgentID, &lastReq, &lastDone, &st.LastStatus, &st.ConsecutiveFailures, &next, &st.LastError)
	if errors.Is(err, sql.ErrNoRows) {
		return UpdateRefreshState{AgentID: agentID}, nil
	}
	if err != nil {
		return UpdateRefreshState{}, err
	}
	st.LastRequestedAt = parseRefreshTime(lastReq)
	st.LastCompletedAt = parseRefreshTime(lastDone)
	st.NextAllowedAt = parseRefreshTime(next)
	return st, nil
}

// ScheduleUpdateRefreshes queues refreshes for every active endpoint that
// advertises update-refresh and is not already running/queued or in cooldown.
// It is safe to call periodically and after install/boot/enrollment hooks.
func (s *Store) ScheduleUpdateRefreshes(ctx context.Context, force bool) (int, error) {
	rows, err := s.reader().QueryContext(ctx, `SELECT id, revoked, capabilities_json FROM agents WHERE revoked = 0`)
	if err != nil {
		return 0, err
	}
	var candidates []string
	for rows.Next() {
		var id, capsRaw string
		var revoked int
		if err := rows.Scan(&id, &revoked, &capsRaw); err != nil {
			rows.Close()
			return 0, err
		}
		if revoked == 0 && capabilityListContains(capsRaw, CapabilityUpdateRefresh) {
			candidates = append(candidates, id)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	created := 0
	for _, id := range candidates {
		if err := ctx.Err(); err != nil {
			return created, err
		}
		_, wasCreated, qerr := s.QueueUpdateRefresh(ctx, id, force)
		if qerr != nil {
			if errors.Is(qerr, ErrUpdateRefreshCooldown) || errors.Is(qerr, ErrUpdateRefreshUnsupported) || errors.Is(qerr, ErrRevoked) || errors.Is(qerr, ErrNotFound) {
				continue
			}
			return created, qerr
		}
		if wasCreated {
			created++
		}
	}
	return created, nil
}
