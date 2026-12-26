package patchops

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	PreviewStateReady      = "ready"
	PreviewStateConfirming = "confirming"
	PreviewStateConfirmed  = "confirmed"
	// PreviewConfirmationLease bounds how long a confirmation reservation may
	// remain in the confirming state before a retry may cancel recorded
	// operations and recover the preview record.
	PreviewConfirmationLease = 2 * time.Minute
)

// DeploymentPreviewRecord persists one immutable, expiring deployment preview
// and the recoverable confirmation lifecycle. The manifest JSON is never
// rewritten; only confirmation bookkeeping changes.
type DeploymentPreviewRecord struct {
	ID                 string     `json:"id"`
	Digest             string     `json:"digest"`
	ManifestJSON       string     `json:"manifest_json"`
	RequestJSON        string     `json:"request_json"`
	Requester          string     `json:"requester"`
	RequesterRole      string     `json:"requester_role"`
	CreatedAt          time.Time  `json:"created_at"`
	ExpiresAt          time.Time  `json:"expires_at"`
	State              string     `json:"state"`
	ConfirmationDigest string     `json:"confirmation_digest,omitempty"`
	ConfirmActor       string     `json:"confirm_actor,omitempty"`
	OperationIDs       []string   `json:"operation_ids,omitempty"`
	CampaignID         string     `json:"campaign_id,omitempty"`
	ConfirmedAt        *time.Time `json:"confirmed_at,omitempty"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

const previewColumns = `id, digest, manifest_json, request_json, requester, requester_role, created_at,
	expires_at, state, confirmation_digest, confirm_actor, operation_ids_json, campaign_id, confirmed_at, updated_at`

func scanPreviewRecord(r interface{ Scan(dest ...any) error }) (DeploymentPreviewRecord, error) {
	var rec DeploymentPreviewRecord
	var created, expires, updated, opIDs, confirmed string
	if err := r.Scan(&rec.ID, &rec.Digest, &rec.ManifestJSON, &rec.RequestJSON, &rec.Requester,
		&rec.RequesterRole, &created, &expires, &rec.State, &rec.ConfirmationDigest,
		&rec.ConfirmActor, &opIDs, &rec.CampaignID, &confirmed, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return DeploymentPreviewRecord{}, ErrPreviewNotFound
		}
		return DeploymentPreviewRecord{}, err
	}
	rec.CreatedAt, _ = time.Parse(time.RFC3339, created)
	rec.ExpiresAt, _ = time.Parse(time.RFC3339, expires)
	rec.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	if raw := strings.TrimSpace(confirmed); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			u := t.UTC()
			rec.ConfirmedAt = &u
		}
	}
	_ = json.Unmarshal([]byte(opIDs), &rec.OperationIDs)
	if rec.OperationIDs == nil {
		rec.OperationIDs = []string{}
	}
	return rec, nil
}

// SaveDeploymentPreview inserts a new immutable preview record.
func (s *Store) SaveDeploymentPreview(ctx context.Context, rec DeploymentPreviewRecord) error {
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Digest) == "" ||
		strings.TrimSpace(rec.ManifestJSON) == "" {
		return errors.New("preview id, digest and manifest are required")
	}
	opIDs, _ := json.Marshal(rec.OperationIDs)
	if len(opIDs) == 0 || string(opIDs) == "null" {
		opIDs = []byte("[]")
	}
	state := rec.State
	if state == "" {
		state = PreviewStateReady
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO deployment_previews
		(id, digest, manifest_json, request_json, requester, requester_role, created_at, expires_at,
		 state, confirmation_digest, confirm_actor, operation_ids_json, campaign_id, confirmed_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		strings.TrimSpace(rec.ID), rec.Digest, rec.ManifestJSON, rec.RequestJSON,
		rec.Requester, rec.RequesterRole,
		rec.CreatedAt.UTC().Format(time.RFC3339), rec.ExpiresAt.UTC().Format(time.RFC3339),
		state, rec.ConfirmationDigest, rec.ConfirmActor, string(opIDs), rec.CampaignID,
		fmtPreviewTime(rec.ConfirmedAt), rec.UpdatedAt.UTC().Format(time.RFC3339))
	return err
}

func fmtPreviewTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// GetDeploymentPreview returns one stored preview record.
func (s *Store) GetDeploymentPreview(ctx context.Context, id string) (DeploymentPreviewRecord, error) {
	return scanPreviewRecord(s.db.QueryRowContext(ctx, `SELECT `+previewColumns+`
		FROM deployment_previews WHERE id = ?`, strings.TrimSpace(id)))
}

// BeginPreviewConfirmation atomically reserves one ready preview for a
// confirmation. Repeated identical confirmation returns the already-confirmed
// record; a different confirmation digest is rejected as a conflict. A stale
// confirming lease is reported as ErrPreviewStale with the recorded operations
// so the caller can cancel them and recover.
func (s *Store) BeginPreviewConfirmation(ctx context.Context, id, confirmationDigest, actor string, now time.Time) (DeploymentPreviewRecord, bool, error) {
	id = strings.TrimSpace(id)
	now = now.UTC()
	nowS := now.Format(time.RFC3339)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DeploymentPreviewRecord{}, false, err
	}
	defer tx.Rollback()
	rec, err := scanPreviewRecord(tx.QueryRowContext(ctx, `SELECT `+previewColumns+`
		FROM deployment_previews WHERE id = ?`, id))
	if err != nil {
		return DeploymentPreviewRecord{}, false, err
	}
	if rec.State == PreviewStateConfirmed {
		if rec.ConfirmationDigest != confirmationDigest {
			return rec, false, ErrPreviewConflict
		}
		return rec, true, nil
	}
	if rec.State == PreviewStateConfirming {
		if now.Sub(rec.UpdatedAt) < PreviewConfirmationLease {
			return rec, false, ErrPreviewInProgress
		}
		return rec, false, ErrPreviewStale
	}
	if rec.State != PreviewStateReady {
		return rec, false, ErrPreviewConflict
	}
	res, err := tx.ExecContext(ctx, `UPDATE deployment_previews SET state = ?, confirmation_digest = ?,
		confirm_actor = ?, updated_at = ? WHERE id = ? AND state = ?`,
		PreviewStateConfirming, confirmationDigest, strings.TrimSpace(actor), nowS, id, PreviewStateReady)
	if err != nil {
		return DeploymentPreviewRecord{}, false, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return DeploymentPreviewRecord{}, false, ErrPreviewConflict
	}
	if err := tx.Commit(); err != nil {
		return DeploymentPreviewRecord{}, false, err
	}
	rec.State = PreviewStateConfirming
	rec.ConfirmationDigest = confirmationDigest
	rec.ConfirmActor = strings.TrimSpace(actor)
	rec.UpdatedAt = now
	return rec, false, nil
}

// RecordPreviewConfirmationOperations persists progress so a stale confirming
// reservation can be cleaned up after a crash or partial failure.
func (s *Store) RecordPreviewConfirmationOperations(ctx context.Context, id, confirmationDigest string, opIDs []string, now time.Time) error {
	raw, _ := json.Marshal(opIDs)
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("[]")
	}
	res, err := s.db.ExecContext(ctx, `UPDATE deployment_previews SET operation_ids_json = ?, updated_at = ?
		WHERE id = ? AND state = ? AND confirmation_digest = ?`,
		string(raw), now.UTC().Format(time.RFC3339), strings.TrimSpace(id), PreviewStateConfirming, confirmationDigest)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrPreviewConflict
	}
	return nil
}

// CompletePreviewConfirmation commits the confirmed state with the created
// campaign and operation IDs.
func (s *Store) CompletePreviewConfirmation(ctx context.Context, id, confirmationDigest, campaignID string, opIDs []string, now time.Time) error {
	raw, _ := json.Marshal(opIDs)
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("[]")
	}
	nowS := now.UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `UPDATE deployment_previews SET state = ?, campaign_id = ?,
		operation_ids_json = ?, confirmed_at = ?, updated_at = ?
		WHERE id = ? AND state = ? AND confirmation_digest = ?`,
		PreviewStateConfirmed, strings.TrimSpace(campaignID), string(raw), nowS, nowS,
		strings.TrimSpace(id), PreviewStateConfirming, confirmationDigest)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrPreviewConflict
	}
	return nil
}

// ResetPreviewConfirmation releases a confirming reservation after a failed
// attempt, or resets a stale reservation so a retry can proceed.
func (s *Store) ResetPreviewConfirmation(ctx context.Context, id, confirmationDigest string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE deployment_previews SET state = ?, confirmation_digest = '',
		confirm_actor = '', operation_ids_json = '[]', campaign_id = '', confirmed_at = '', updated_at = ?
		WHERE id = ? AND state = ? AND (confirmation_digest = ? OR ? = '')`,
		PreviewStateReady, now.UTC().Format(time.RFC3339), strings.TrimSpace(id),
		PreviewStateConfirming, confirmationDigest, confirmationDigest)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrPreviewConflict
	}
	return nil
}

// RecoverStalePreviewConfirmation resets a stale confirming reservation and
// returns the recorded operation IDs so the caller can cancel them before
// retrying. It is atomic with respect to other confirmation attempts.
func (s *Store) RecoverStalePreviewConfirmation(ctx context.Context, id string, now time.Time, lease time.Duration) (DeploymentPreviewRecord, bool, error) {
	id = strings.TrimSpace(id)
	now = now.UTC()
	if lease <= 0 {
		lease = PreviewConfirmationLease
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DeploymentPreviewRecord{}, false, err
	}
	defer tx.Rollback()
	rec, err := scanPreviewRecord(tx.QueryRowContext(ctx, `SELECT `+previewColumns+`
		FROM deployment_previews WHERE id = ?`, id))
	if err != nil {
		return DeploymentPreviewRecord{}, false, err
	}
	if rec.State != PreviewStateConfirming || now.Sub(rec.UpdatedAt) < lease {
		return rec, false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE deployment_previews SET state = ?, confirmation_digest = '',
		confirm_actor = '', operation_ids_json = '[]', campaign_id = '', confirmed_at = '', updated_at = ?
		WHERE id = ? AND state = ?`,
		PreviewStateReady, now.Format(time.RFC3339), id, PreviewStateConfirming); err != nil {
		return DeploymentPreviewRecord{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return DeploymentPreviewRecord{}, false, err
	}
	return rec, true, nil
}
