package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

const (
	patchOutcomeFilePrefix = "patch-"
	patchOutcomeFileSuffix = ".json"
	patchOutcomeMaxEntries = 25
	patchOutcomeMaxBytes   = 8 << 20
)

var (
	ErrPatchOutcomeQueueFull = errors.New("pending patch outcome queue full")
	ErrPatchOutcomeConflict  = errors.New("a queued patch outcome with different content already exists for this attempt")
)

// PatchOutcome is one durable final managed-patch result waiting for server
// acknowledgement. It is bound to endpoint, task, task attempt, operation and
// immutable attempt identity.
type PatchOutcome struct {
	Delivery
	Path        string
	OperationID string
	AttemptID   string
	TaskID      string
	TaskAttempt int
	Result      patchwire.Result
	Digest      string
	EnqueuedAt  time.Time
}

type patchOutcomeEnvelope struct {
	Delivery
	OperationID string           `json:"operation_id"`
	AttemptID   string           `json:"attempt_id"`
	TaskID      string           `json:"task_id"`
	TaskAttempt int              `json:"task_attempt"`
	Result      patchwire.Result `json:"result"`
	Digest      string           `json:"digest"`
	EnqueuedAt  time.Time        `json:"enqueued_at"`
}

// PatchOutcomeQueue is a bounded directory of protected patch result records.
type PatchOutcomeQueue struct{ dir string }

// PatchOutcomeQueuePath returns the per-enrollment patch outcome directory
// beside the agent config, separate from the scan report queue.
func PatchOutcomeQueuePath(configPath string) string {
	if configPath == "" {
		configPath = ConfigPath()
	}
	dir := filepath.Dir(configPath)
	base := filepath.Base(configPath)
	name := "patch-outcomes"
	if base != "agent.json" {
		name += "-" + strings.TrimSuffix(base, filepath.Ext(base))
	}
	return filepath.Join(dir, name)
}

func OpenPatchOutcomeQueue(dir string) (*PatchOutcomeQueue, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create patch outcome queue %s: %w", dir, err)
	}
	// Tighten an existing queue directory as well as creating a new one: the
	// local result journal carries operation/attempt results and must not be
	// readable by other local users.
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- owner-only 0700 queue directory needs traverse permission for the service user
		return nil, fmt.Errorf("protect patch outcome queue %s: %w", dir, err)
	}
	return &PatchOutcomeQueue{dir: dir}, nil
}

func (q *PatchOutcomeQueue) entries() []string {
	items, err := filepath.Glob(filepath.Join(q.dir, patchOutcomeFilePrefix+"*"+patchOutcomeFileSuffix))
	if err != nil {
		return nil
	}
	sort.Strings(items)
	return items
}

func (q *PatchOutcomeQueue) Len() int { return len(q.entries()) }

func (q *PatchOutcomeQueue) List() ([]PatchOutcome, error) {
	out := []PatchOutcome{}
	for _, item := range q.entries() {
		raw, err := os.ReadFile(item) // #nosec G304 -- path is inside the agent's own protected queue directory
		if err != nil {
			return nil, fmt.Errorf("read queued patch outcome: %w", err)
		}
		var env patchOutcomeEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			if moveErr := os.Rename(item, item+".corrupt"); moveErr != nil {
				return nil, moveErr
			}
			continue
		}
		out = append(out, PatchOutcome{
			Delivery: env.Delivery, Path: item, OperationID: env.OperationID, AttemptID: env.AttemptID,
			TaskID: env.TaskID, TaskAttempt: env.TaskAttempt, Result: env.Result, Digest: env.Digest,
			EnqueuedAt: env.EnqueuedAt,
		})
	}
	return out, nil
}

func patchOutcomeDigest(operationID, attemptID, taskID string, taskAttempt int, result patchwire.Result) (string, error) {
	blob, err := json.Marshal(struct {
		OperationID string           `json:"operation_id"`
		AttemptID   string           `json:"attempt_id"`
		TaskID      string           `json:"task_id"`
		TaskAttempt int              `json:"task_attempt"`
		Result      patchwire.Result `json:"result"`
	}{operationID, attemptID, taskID, taskAttempt, result})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:]), nil
}

// Enqueue persists a final result atomically with 0600 permissions before any
// upload attempt. Existing unacknowledged outcomes are never evicted.
func (q *PatchOutcomeQueue) Enqueue(delivery Delivery, operationID, attemptID, taskID string, taskAttempt int, result patchwire.Result, now time.Time) (string, error) {
	delivery.AgentID = strings.TrimSpace(delivery.AgentID)
	delivery.Server = strings.TrimSpace(delivery.Server)
	operationID = strings.TrimSpace(operationID)
	attemptID = strings.TrimSpace(attemptID)
	taskID = strings.TrimSpace(taskID)
	if delivery.AgentID == "" || delivery.Server == "" || taskID == "" || taskAttempt <= 0 {
		return "", errors.New("endpoint, server, task and positive task attempt are required")
	}
	if result.OperationID == "" {
		result.OperationID = operationID
	}
	if result.AttemptID == "" {
		result.AttemptID = attemptID
	}
	if result.TaskID == "" {
		result.TaskID = taskID
	}
	if result.OperationID != "" && operationID != "" && result.OperationID != operationID {
		return "", errors.New("result operation id does not match queued outcome")
	}
	if result.AttemptID != "" && attemptID != "" && result.AttemptID != attemptID {
		return "", errors.New("result attempt id does not match queued outcome")
	}
	if operationID == "" {
		operationID = result.OperationID
	}
	if attemptID == "" {
		attemptID = result.AttemptID
	}
	if result.TaskID != "" && result.TaskID != taskID {
		return "", errors.New("result task id does not match queued outcome")
	}
	digest, err := patchOutcomeDigest(operationID, attemptID, taskID, taskAttempt, result)
	if err != nil {
		return "", err
	}
	entries := q.entries()
	var size int64
	for _, item := range entries {
		info, err := os.Stat(item)
		if err != nil {
			return "", err
		}
		size += info.Size()
		raw, rerr := os.ReadFile(item) // #nosec G304 -- path is inside the agent's own protected queue directory
		if rerr != nil {
			continue
		}
		var prior patchOutcomeEnvelope
		if json.Unmarshal(raw, &prior) != nil {
			continue
		}
		if prior.TaskID == taskID && prior.TaskAttempt == taskAttempt && prior.OperationID == operationID &&
			prior.AttemptID == attemptID {
			if prior.Digest == digest {
				return item, nil
			}
			return "", ErrPatchOutcomeConflict
		}
	}
	env := patchOutcomeEnvelope{
		Delivery: delivery, OperationID: operationID, AttemptID: attemptID,
		TaskID: taskID, TaskAttempt: taskAttempt, Result: result, Digest: digest, EnqueuedAt: now.UTC(),
	}
	blob, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	if len(entries) >= patchOutcomeMaxEntries || size+int64(len(blob)) > patchOutcomeMaxBytes {
		return "", fmt.Errorf("%w: %d entries / %d bytes queued (limits %d entries / %d bytes)",
			ErrPatchOutcomeQueueFull, len(entries), size, patchOutcomeMaxEntries, patchOutcomeMaxBytes)
	}
	seq := now.UTC().UnixNano()
	for {
		final := filepath.Join(q.dir, fmt.Sprintf("%s%018d%s", patchOutcomeFilePrefix, seq, patchOutcomeFileSuffix))
		if _, err := os.Stat(final); os.IsNotExist(err) {
			if err := q.write(final, blob); err != nil {
				return "", err
			}
			return final, nil
		}
		seq++
	}
}

func (q *PatchOutcomeQueue) write(final string, blob []byte) error {
	tmp, err := os.CreateTemp(q.dir, ".patch-outcome-*")
	if err != nil {
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if _, err := tmp.Write(blob); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), final); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// Remove deletes an outcome only after authoritative server acknowledgement.
func (q *PatchOutcomeQueue) Remove(path string) error {
	if !strings.HasPrefix(filepath.Base(path), patchOutcomeFilePrefix) {
		return fmt.Errorf("refusing to remove %q: not a queued patch outcome", path)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
