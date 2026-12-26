package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

func samplePatchOutcome() (Delivery, patchwire.Result) {
	return Delivery{AgentID: "AGT-1", Server: "https://server.example"},
		patchwire.Result{OperationID: "POP-1", AttemptID: "PAT-1", TaskID: "TASK-1", Status: "done", Healthy: true, AfterVersion: "2.0"}
}

func TestPatchOutcomeQueuePersistsProtectedAndDeduplicates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "patch-outcomes")
	q, err := OpenPatchOutcomeQueue(dir)
	if err != nil {
		t.Fatal(err)
	}
	delivery, result := samplePatchOutcome()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	path, err := q.Enqueue(delivery, result.OperationID, result.AttemptID, "TASK-1", 1, result, now)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("queued outcome mode = %v err=%v, want 0600", info.Mode().Perm(), err)
	}
	items, err := q.List()
	if err != nil || len(items) != 1 || items[0].TaskID != "TASK-1" || items[0].TaskAttempt != 1 || items[0].Result.AttemptID != "PAT-1" || items[0].Digest == "" {
		t.Fatalf("items = %+v err=%v", items, err)
	}
	// Identical enqueue is idempotent; differing content for the same attempt is conflict.
	again, err := q.Enqueue(delivery, result.OperationID, result.AttemptID, "TASK-1", 1, result, now.Add(time.Second))
	if err != nil || again != path || q.Len() != 1 {
		t.Fatalf("duplicate enqueue = %q err=%v len=%d", again, err, q.Len())
	}
	changed := result
	changed.Note = "different result"
	if _, err := q.Enqueue(delivery, result.OperationID, result.AttemptID, "TASK-1", 1, changed, now); !errors.Is(err, ErrPatchOutcomeConflict) {
		t.Fatalf("conflicting outcome error = %v", err)
	}
	// Reopen (process restart) and verify the record is still there.
	q2, err := OpenPatchOutcomeQueue(dir)
	if err != nil {
		t.Fatal(err)
	}
	items2, err := q2.List()
	if err != nil || len(items2) != 1 || items2[0].Digest != items[0].Digest {
		t.Fatalf("after reopen = %+v err=%v", items2, err)
	}
	if err := q2.Remove(path); err != nil || q2.Len() != 0 {
		t.Fatalf("remove = %v len=%d", err, q2.Len())
	}
	if err := q2.Remove(filepath.Join(dir, "other.json")); err == nil {
		t.Fatal("remove outside queue prefix unexpectedly allowed")
	}
}

func TestPatchOutcomeQueueBoundedNeverEvictsExisting(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "patch-outcomes")
	q, err := OpenPatchOutcomeQueue(dir)
	if err != nil {
		t.Fatal(err)
	}
	delivery, base := samplePatchOutcome()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for i := 0; i < patchOutcomeMaxEntries; i++ {
		delivery2 := delivery
		result := base
		taskID := fmt.Sprintf("TASK-%d", i)
		result.TaskID = taskID
		result.OperationID = fmt.Sprintf("POP-%d", i)
		result.AttemptID = fmt.Sprintf("PAT-%d", i)
		if _, err := q.Enqueue(delivery2, result.OperationID, result.AttemptID, taskID, 1, result, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
	}
	if q.Len() != patchOutcomeMaxEntries {
		t.Fatalf("len=%d want %d", q.Len(), patchOutcomeMaxEntries)
	}
	result := base
	result.TaskID = "TASK-OVER"
	result.OperationID = "POP-OVER"
	result.AttemptID = "PAT-OVER"
	if _, err := q.Enqueue(delivery, result.OperationID, result.AttemptID, "TASK-OVER", 1, result, now.Add(time.Hour)); !errors.Is(err, ErrPatchOutcomeQueueFull) {
		t.Fatalf("overflow error = %v, want ErrPatchOutcomeQueueFull", err)
	}
	if q.Len() != patchOutcomeMaxEntries {
		t.Fatalf("overflow evicted existing entries: len=%d", q.Len())
	}
	// Corrupt entries are quarantined, not silently counted or deleted.
	bad := filepath.Join(dir, patchOutcomeFilePrefix+"000000000000000000001.json")
	if err := os.WriteFile(bad, []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	items, err := q.List()
	if err != nil || len(items) != patchOutcomeMaxEntries {
		t.Fatalf("list after corrupt = %d err=%v", len(items), err)
	}
	if _, err := os.Stat(bad + ".corrupt"); err != nil {
		t.Fatalf("corrupt evidence not retained: %v", err)
	}
}
