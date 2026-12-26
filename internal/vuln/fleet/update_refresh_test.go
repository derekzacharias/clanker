package fleet

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func newRefreshStore(t *testing.T) *Store {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "fleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	st, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	st.now = func() time.Time { return now }
	return st
}

func TestUpdateRefreshCapabilityOneConcurrentCadenceBackoffAndScheduler(t *testing.T) {
	st := newRefreshStore(t)
	ctx := context.Background()
	ag, _, err := st.Enroll(ctx, "refresh01", "Ubuntu", "0.5.1", "")
	if err != nil {
		t.Fatal(err)
	}
	// Old/uncapable agent is unsupported.
	if _, _, err := st.QueueUpdateRefresh(ctx, ag.ID, false); !errors.Is(err, ErrUpdateRefreshUnsupported) {
		t.Fatalf("uncapable agent queue err = %v", err)
	}
	if err := st.Checkin(ctx, ag.ID, Checkin{State: StateIdle, Capabilities: []string{CapabilityUpdateRefresh}}); err != nil {
		t.Fatal(err)
	}
	ok := false
	list, _ := st.List(ctx)
	for _, a := range list {
		if a.ID == ag.ID {
			ok = AgentHasCapability(a, CapabilityUpdateRefresh)
		}
	}
	if !ok {
		t.Fatal("capability not stored on checkin")
	}
	task, created, err := st.QueueUpdateRefresh(ctx, ag.ID, false)
	if err != nil || !created || task.Kind != TaskUpdateRefresh || task.Status != TaskQueued {
		t.Fatalf("queue refresh task = %+v created=%v err=%v", task, created, err)
	}
	// One concurrent refresh per endpoint.
	dup, created2, err := st.QueueUpdateRefresh(ctx, ag.ID, true)
	if err != nil || created2 || dup.ID != task.ID {
		t.Fatalf("duplicate refresh queue = %+v created=%v err=%v", dup, created2, err)
	}
	claimed, err := st.ClaimTask(ctx, ag.ID)
	if err != nil || claimed == nil || claimed.ID != task.ID || claimed.Kind != TaskUpdateRefresh {
		t.Fatalf("claim refresh = %+v err=%v", claimed, err)
	}
	// Failure extends cadence/backoff.
	if err := st.CompleteTaskAttempt(ctx, ag.ID, task.ID, claimed.Attempts, TaskFailed, "unreachable source", ""); err != nil {
		t.Fatal(err)
	}
	state, err := st.UpdateRefreshState(ctx, ag.ID)
	if err != nil || state.ConsecutiveFailures != 1 || state.LastStatus != TaskFailed || state.LastError == "" {
		t.Fatalf("state after failure = %+v err=%v", state, err)
	}
	if _, _, err := st.QueueUpdateRefresh(ctx, ag.ID, false); !errors.Is(err, ErrUpdateRefreshCooldown) {
		t.Fatalf("expected cooldown error, got %v", err)
	}
	// Force bypasses cadence but still respects one-concurrent and capability.
	forced, created3, err := st.QueueUpdateRefresh(ctx, ag.ID, true)
	if err != nil || !created3 {
		t.Fatalf("forced refresh = %+v created=%v err=%v", forced, created3, err)
	}
	claimed2, err := st.ClaimTask(ctx, ag.ID)
	if err != nil || claimed2 == nil {
		t.Fatalf("claim forced = %+v err=%v", claimed2, err)
	}
	if err := st.CompleteTaskAttempt(ctx, ag.ID, forced.ID, claimed2.Attempts, TaskDone, "ok", ""); err != nil {
		t.Fatal(err)
	}
	state, _ = st.UpdateRefreshState(ctx, ag.ID)
	if state.ConsecutiveFailures != 0 || state.LastStatus != TaskDone || state.LastError != "" {
		t.Fatalf("state after success = %+v", state)
	}
	if state.NextAllowedAt.Before(state.LastCompletedAt.Add(UpdateRefreshMinInterval)) {
		t.Fatalf("next allowed earlier than minimum cadence: %+v", state)
	}

	// Scheduler only queues capable active agents; incapable one is skipped.
	old, _, err := st.Enroll(ctx, "old01", "Ubuntu", "0.5.1", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = old
	// Force schedule so the successful agent's cooldown is bypassed.
	createdCount, err := st.ScheduleUpdateRefreshes(ctx, true)
	if err != nil || createdCount != 1 {
		t.Fatalf("schedule created=%d err=%v, want 1 capable agent", createdCount, err)
	}
	// No patch task was ever created.
	var patchTasks int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM agent_tasks WHERE kind = ?`, TaskPatch).Scan(&patchTasks); err != nil || patchTasks != 0 {
		t.Fatalf("unexpected patch tasks=%d err=%v", patchTasks, err)
	}
}

func TestUpdateRefreshRejectsRevokedAgent(t *testing.T) {
	st := newRefreshStore(t)
	ctx := context.Background()
	ag, _, err := st.Enroll(ctx, "revoked01", "Ubuntu", "0.5.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Checkin(ctx, ag.ID, Checkin{State: StateIdle, Capabilities: []string{CapabilityUpdateRefresh}}); err != nil {
		t.Fatal(err)
	}
	if err := st.Revoke(ctx, ag.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.QueueUpdateRefresh(ctx, ag.ID, false); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked refresh err = %v", err)
	}
}
