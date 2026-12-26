package remediate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// Verification outcomes and action roll-up states.
const (
	OutcomePending      = "pending"
	OutcomeVerified     = "verified"
	OutcomeStillPresent = "still_present"
	OutcomeInconclusive = "inconclusive"
	OutcomeRolledBack   = "rolled_back"

	ActionAwaitingVerification = "awaiting_verification"
	ActionVerified             = "verified"
	ActionPartiallyVerified    = "partially_verified"
	ActionStillPresent         = "still_present"
	ActionInconclusive         = "inconclusive"
)

// ActionApply records that an administrator applied (or authorized applying) a
// corrective action outside Clanker Guard. It opens a verification expectation
// for every targeted finding; it never marks anything resolved.
type ActionApply struct {
	ActionID            string
	AttemptID           string
	ActionKey           string
	VerificationTaskID  string
	BootRequired        bool
	BootMarker          string
	InstallerStartedAt  *time.Time
	InstallerFinishedAt *time.Time
	Asset               string
	Product             string
	Kind                string
	TargetVersion       string
	TargetBuild         string
	KB                  string
	PackageName         string
	ActionLabel         string
	PlanJSON            string
	RestartRequired     bool
	Notes               string
	Actor               string
	ItemIDs             []string
}

// ActionCounts summarizes the verification outcomes of one action.
type ActionCounts struct {
	Total        int `json:"total"`
	Pending      int `json:"pending"`
	Verified     int `json:"verified"`
	StillPresent int `json:"still_present"`
	Inconclusive int `json:"inconclusive"`
}

// VerificationAction is one applied corrective action awaiting verification.
type VerificationAction struct {
	ID                  string       `json:"id"`
	AttemptID           string       `json:"attempt_id,omitempty"`
	LegacyAmbiguous     bool         `json:"legacy_ambiguous,omitempty"`
	VerificationTaskID  string       `json:"verification_task_id,omitempty"`
	BootRequired        bool         `json:"boot_required,omitempty"`
	BootMarker          string       `json:"boot_marker,omitempty"`
	InstallerStartedAt  *time.Time   `json:"installer_started_at,omitempty"`
	InstallerFinishedAt *time.Time   `json:"installer_finished_at,omitempty"`
	ActionKey           string       `json:"-"`
	Asset               string       `json:"asset"`
	Product             string       `json:"product"`
	Kind                string       `json:"kind"`
	TargetVersion       string       `json:"target_version,omitempty"`
	TargetBuild         string       `json:"target_build,omitempty"`
	KB                  string       `json:"kb,omitempty"`
	PackageName         string       `json:"package_name,omitempty"`
	ActionLabel         string       `json:"action_label,omitempty"`
	PlanJSON            string       `json:"plan_json,omitempty"`
	RestartRequired     bool         `json:"restart_required"`
	State               string       `json:"state"`
	BaselineReport      string       `json:"baseline_report_id,omitempty"`
	AppliedBy           string       `json:"applied_by,omitempty"`
	AppliedAt           time.Time    `json:"applied_at,omitempty"`
	Notes               string       `json:"notes,omitempty"`
	CreatedAt           time.Time    `json:"created_at"`
	UpdatedAt           time.Time    `json:"updated_at"`
	Counts              ActionCounts `json:"counts"`
}

// ActionItem is one targeted finding and its current verification result.
type ActionItem struct {
	Item           Item       `json:"item"`
	Outcome        string     `json:"outcome"`
	Reason         string     `json:"reason,omitempty"`
	BaselineReport string     `json:"baseline_report_id,omitempty"`
	OutcomeReport  string     `json:"outcome_report_id,omitempty"`
	OutcomeAt      *time.Time `json:"outcome_at,omitempty"`
}

// VerificationReceipt is an immutable record of one independent verification
// outcome for one finding.
type VerificationReceipt struct {
	ID                      string    `json:"id"`
	ActionID                string    `json:"action_id,omitempty"`
	AttemptID               string    `json:"attempt_id,omitempty"`
	VerificationTaskID      string    `json:"verification_task_id,omitempty"`
	VerificationTaskAttempt int       `json:"verification_task_attempt,omitempty"`
	VerificationSequence    int64     `json:"verification_sequence,omitempty"`
	BootID                  string    `json:"boot_id,omitempty"`
	ItemID                  string    `json:"item_id,omitempty"`
	Asset                   string    `json:"asset"`
	VulnerabilityID         string    `json:"vulnerability_id"`
	Product                 string    `json:"product,omitempty"`
	ActionLabel             string    `json:"action_label,omitempty"`
	Outcome                 string    `json:"outcome"`
	Reason                  string    `json:"reason,omitempty"`
	EvidenceScope           string    `json:"evidence_scope,omitempty"`
	ReportingReportID       string    `json:"reporting_report_id,omitempty"`
	BaselineReportID        string    `json:"baseline_report_id,omitempty"`
	VerificationReportID    string    `json:"verification_report_id"`
	VerificationReportEnded string    `json:"verification_report_finished,omitempty"`
	FindingFirstSeen        time.Time `json:"finding_first_seen,omitempty"`
	FindingLastSeen         time.Time `json:"finding_last_seen,omitempty"`
	VerifiedAt              time.Time `json:"verified_at"`
	Source                  string    `json:"source"`
	Actor                   string    `json:"actor,omitempty"`
	CreatedAt               time.Time `json:"created_at"`
}

// ReceiptFilter narrows receipt listings.
type ReceiptFilter struct {
	Outcome string
	Asset   string
	Action  string
	Attempt string
	Item    string
	Since   *time.Time
	Limit   int
	Offset  int
}

// FixVerifyTotals are the five Fix & Verify summary buckets not derived from
// patch plans.
type FixVerifyTotals struct {
	WaitingForVerification int `json:"waiting_for_verification"`
	VerifiedRecently       int `json:"verified_recently"`
	VerifiedWindowDays     int `json:"verified_window_days"`
	AcceptedRisk           int `json:"accepted_risk"`
	Resolved               int `json:"resolved"`
	FalsePositive          int `json:"false_positive"`
	ActionsWaiting         int `json:"actions_waiting"`
}

// ProofMetrics is the durable, auditable reporting view.
type ProofMetrics struct {
	Since                    time.Time             `json:"since"`
	GeneratedAt              time.Time             `json:"generated_at"`
	OutcomeCounts            map[string]int        `json:"outcome_counts"`
	TargetedFindings         int                   `json:"targeted_findings"`
	VerifiedFindings         int                   `json:"verified_findings"`
	StillPresentFindings     int                   `json:"still_present_findings"`
	InconclusiveFindings     int                   `json:"inconclusive_findings"`
	VerificationRate         float64               `json:"verification_rate"`
	ActionsApplied           int                   `json:"actions_applied"`
	ActionsVerified          int                   `json:"actions_verified"`
	ActionsPartiallyVerified int                   `json:"actions_partially_verified"`
	ActionsStillOpen         int                   `json:"actions_still_open"`
	ActionsFailed            int                   `json:"actions_failed"`
	ActionsCanceled          int                   `json:"actions_canceled"`
	FailedOperationIDs       []string              `json:"failed_operation_ids,omitempty"`
	RequiresRebootAssets     []string              `json:"requires_reboot_assets,omitempty"`
	RequiresActionAssets     []string              `json:"requires_action_assets,omitempty"`
	FindingsRemaining        int                   `json:"findings_remaining"`
	PendingVerification      int                   `json:"pending_verification"`
	ReopenedFindings         int                   `json:"reopened_findings"`
	ReopenedDetails          []string              `json:"reopened_details,omitempty"`
	SystemsRequiringReboot   int                   `json:"systems_requiring_reboot"`
	SystemsRequiringAction   int                   `json:"systems_requiring_action"`
	MedianTimeToVerifyHours  float64               `json:"median_time_to_verify_hours"`
	ResolvedTotal            int                   `json:"resolved_total"`
	AcceptedRiskTotal        int                   `json:"accepted_risk_total"`
	FalsePositiveTotal       int                   `json:"false_positive_total"`
	Receipts                 []VerificationReceipt `json:"receipts,omitempty"`
}

// ApplyAction records an applied corrective action and opens verification for
// its targeted findings inside one transaction. It never resolves an item.
func (s *Store) ApplyAction(ctx context.Context, req ActionApply) (VerificationAction, []Item, error) {
	req.ActionID = strings.TrimSpace(req.ActionID)
	req.AttemptID = strings.TrimSpace(req.AttemptID)
	req.ActionKey = strings.TrimSpace(req.ActionKey)
	req.Asset = strings.TrimSpace(req.Asset)
	if req.ActionID == "" || req.Asset == "" {
		return VerificationAction{}, nil, errors.New("an action needs an id and an asset")
	}
	if req.Actor == "" {
		req.Actor = "web-ui"
	}
	if strings.TrimSpace(req.PlanJSON) == "" {
		req.PlanJSON = "{}"
	}
	seen := map[string]bool{}
	var ids []string
	for _, id := range req.ItemIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return VerificationAction{}, nil, errors.New("no findings were selected for this action")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return VerificationAction{}, nil, err
	}
	defer tx.Rollback()
	now := s.now()
	nowS := now.Format(time.RFC3339)

	effectiveActionID := req.ActionID
	var existingAsset, existingAttempt string
	var existingAmbiguous int
	err = tx.QueryRowContext(ctx, `SELECT asset, attempt_id, legacy_ambiguous FROM remediation_actions WHERE id = ?`, req.ActionID).Scan(&existingAsset, &existingAttempt, &existingAmbiguous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return VerificationAction{}, nil, err
	}
	if err == nil {
		if !strings.EqualFold(existingAsset, req.Asset) {
			return VerificationAction{}, nil, errors.New("action id belongs to a different asset")
		}
		switch {
		case req.AttemptID != "":
			if existingAttempt == req.AttemptID {
				effectiveActionID = req.ActionID
			} else {
				var byAttempt string
				aerr := tx.QueryRowContext(ctx, `SELECT id FROM remediation_actions WHERE attempt_id = ? AND lower(asset) = lower(?) ORDER BY id LIMIT 1`,
					req.AttemptID, req.Asset).Scan(&byAttempt)
				switch {
				case aerr == nil:
					effectiveActionID = byAttempt
				case errors.Is(aerr, sql.ErrNoRows):
					effectiveActionID = scopedActionID(req.ActionID, req.AttemptID)
				default:
					return VerificationAction{}, nil, aerr
				}
			}
		case existingAmbiguous != 0:
			return VerificationAction{}, nil, errors.New("legacy ambiguous action association requires reconciliation")
		case existingAttempt != "":
			// A manual apply for an action that already has managed attempts must
			// not overwrite that managed attempt's evidence.
			effectiveActionID = scopedActionID(req.ActionID, "manual:"+now.UTC().Format(time.RFC3339Nano))
		default:
			effectiveActionID = req.ActionID
		}
	}
	if effectiveActionID != req.ActionID {
		var otherAsset string
		if aerr := tx.QueryRowContext(ctx, `SELECT asset FROM remediation_actions WHERE id = ?`, effectiveActionID).Scan(&otherAsset); aerr == nil {
			if !strings.EqualFold(otherAsset, req.Asset) {
				return VerificationAction{}, nil, errors.New("action attempt belongs to a different asset")
			}
		} else if !errors.Is(aerr, sql.ErrNoRows) {
			return VerificationAction{}, nil, aerr
		}
	}
	attemptForAction := req.AttemptID
	if attemptForAction == "" {
		attemptForAction = existingAttempt
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO remediation_actions
		(id, attempt_id, legacy_ambiguous, verification_task_id, boot_required, boot_marker,
		 installer_started_at, installer_finished_at, action_key, asset, product, kind, target_version,
		 target_build, kb, package_name, action_label, plan_json, restart_required, state, baseline_report_id,
		 applied_by, applied_at, notes, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
		 action_key=excluded.action_key, asset=excluded.asset, product=excluded.product,
		 kind=excluded.kind, target_version=excluded.target_version, target_build=excluded.target_build,
		 kb=excluded.kb, package_name=excluded.package_name, action_label=excluded.action_label,
		 plan_json=excluded.plan_json, restart_required=excluded.restart_required,
		 verification_task_id=CASE WHEN excluded.verification_task_id <> '' THEN excluded.verification_task_id ELSE remediation_actions.verification_task_id END,
		 boot_required=excluded.boot_required, boot_marker=excluded.boot_marker,
		 installer_started_at=excluded.installer_started_at, installer_finished_at=excluded.installer_finished_at,
		 state=excluded.state, baseline_report_id=excluded.baseline_report_id,
		 applied_by=excluded.applied_by, applied_at=excluded.applied_at, notes=excluded.notes,
		 updated_at=excluded.updated_at`,
		effectiveActionID, attemptForAction, 0, strings.TrimSpace(req.VerificationTaskID), boolInt(req.BootRequired),
		strings.TrimSpace(req.BootMarker), timePtr(req.InstallerStartedAt), timePtr(req.InstallerFinishedAt),
		req.ActionKey, req.Asset, req.Product, req.Kind, req.TargetVersion,
		req.TargetBuild, req.KB, req.PackageName, req.ActionLabel, req.PlanJSON, boolInt(req.RestartRequired),
		ActionAwaitingVerification, "", req.Actor, nowS, req.Notes, nowS, nowS); err != nil {
		return VerificationAction{}, nil, err
	}
	updatedItems := make([]Item, 0, len(ids))
	for _, id := range ids {
		item, err := s.getItemQ(ctx, tx, id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return VerificationAction{}, nil, fmt.Errorf("finding %s no longer exists", id)
			}
			return VerificationAction{}, nil, err
		}
		if !strings.EqualFold(item.Asset, req.Asset) {
			return VerificationAction{}, nil, fmt.Errorf("finding %s belongs to %s, not %s", id, item.Asset, req.Asset)
		}
		if terminal(item.State) || item.State == StatePendingVerification || item.State == StateApplied {
			return VerificationAction{}, nil, fmt.Errorf("finding %s cannot be applied from state %s", id, item.State)
		}
		if req.ActionKey != "" {
			key, _ := actionIdentity(*item)
			if key != req.ActionKey {
				return VerificationAction{}, nil, fmt.Errorf("finding %s is not part of this corrective action", id)
			}
		}
		item.State = StatePendingVerification
		item.AppliedAt = &now
		item.AppliedBy = req.Actor
		item.AppliedNote = req.Notes
		item.VerificationActionID = effectiveActionID
		item.UpdatedAt = now
		if err := s.updateQ(ctx, tx, *item); err != nil {
			return VerificationAction{}, nil, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO verification_action_items
			(action_id, attempt_id, item_id, vulnerability_id, outcome, reason, baseline_report_id, outcome_report_id, outcome_at)
			VALUES (?,?,?,?,?,?,?,?,NULL)
			ON CONFLICT(action_id, item_id) DO UPDATE SET
			 attempt_id=excluded.attempt_id, vulnerability_id=excluded.vulnerability_id, outcome='pending', reason='',
			 baseline_report_id=excluded.baseline_report_id, outcome_report_id='', outcome_at=NULL`,
			effectiveActionID, attemptForAction, item.ID, item.VulnerabilityID, OutcomePending, "", item.ReportID, ""); err != nil {
			return VerificationAction{}, nil, err
		}
		updatedItems = append(updatedItems, *item)
	}
	if err := s.recomputeActionStateTx(ctx, tx, effectiveActionID, now); err != nil {
		return VerificationAction{}, nil, err
	}
	if err := tx.Commit(); err != nil {
		return VerificationAction{}, nil, err
	}
	action, err := s.GetAction(ctx, effectiveActionID)
	if err != nil {
		return VerificationAction{}, nil, err
	}
	return action, updatedItems, nil
}

func (s *Store) recomputeActionStateTx(ctx context.Context, q queryer, actionID string, now time.Time) error {
	rows, err := q.QueryContext(ctx, `SELECT outcome, COUNT(*) FROM verification_action_items
		WHERE action_id = ? GROUP BY outcome`, actionID)
	if err != nil {
		return err
	}
	var pending, verified, still, inconclusive int
	for rows.Next() {
		var outcome string
		var n int
		if err := rows.Scan(&outcome, &n); err != nil {
			rows.Close()
			return err
		}
		switch outcome {
		case OutcomePending:
			pending += n
		case OutcomeVerified:
			verified += n
		case OutcomeStillPresent:
			still += n
		case OutcomeInconclusive:
			inconclusive += n
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	state := ActionAwaitingVerification
	switch {
	case pending > 0:
		state = ActionAwaitingVerification
	case verified > 0 && still == 0 && inconclusive == 0:
		state = ActionVerified
	case verified > 0:
		state = ActionPartiallyVerified
	case still > 0:
		state = ActionStillPresent
	case inconclusive > 0:
		state = ActionInconclusive
	}
	_, err = q.ExecContext(ctx, `UPDATE remediation_actions SET state = ?, updated_at = ? WHERE id = ?`,
		state, now.Format(time.RFC3339), actionID)
	return err
}

// verificationEvidenceQualifies decides whether a report is causally fresh and
// attributable to this action/attempt. Pre-change, wrong-task, pre-boot and
// unknown-provenance reports are ignored (left open) rather than resolving or
// blocking later qualifying evidence.
func verificationEvidenceQualifies(action *VerificationAction, report model.Report) bool {
	if action == nil || action.LegacyAmbiguous {
		return false
	}
	md := report.Metadata
	if action.BootRequired {
		// A new boot marker is mandatory; a pre-boot or unknown-boot report must
		// never close or fail the action.
		if strings.TrimSpace(md.BootID) == "" || strings.TrimSpace(action.BootMarker) == "" ||
			strings.EqualFold(strings.TrimSpace(md.BootID), strings.TrimSpace(action.BootMarker)) {
			return false
		}
	}
	if strings.TrimSpace(action.VerificationTaskID) != "" {
		if strings.TrimSpace(md.TaskID) != strings.TrimSpace(action.VerificationTaskID) || md.TaskAttempt <= 0 {
			return false
		}
		return true
	}
	if action.BootRequired {
		return true
	}
	// Fresh manual rescan / explicit trustworthy ordering: collection must start
	// at or after the recorded fix time. Host clock alone is never used when a
	// task-bound or changed-boot causal marker is available above.
	if !action.AppliedAt.IsZero() {
		if md.StartedAt.IsZero() {
			return false
		}
		if md.StartedAt.Before(action.AppliedAt) {
			return false
		}
		if md.FinishedAt != nil && md.FinishedAt.Before(action.AppliedAt) {
			return false
		}
	}
	return true
}

// evaluateVerificationsTx evaluates open verification expectations against a
// newly reconciled assessment. It runs inside the report's reconcile transaction
// so findings, receipts and item states commit together. It never resolves a
// finding from incomplete evidence.
func (s *Store) evaluateVerificationsTx(ctx context.Context, q queryer, report model.Report, now time.Time) error {
	host := strings.TrimSpace(report.Metadata.Host)
	if host == "" || strings.EqualFold(strings.TrimSpace(report.Metadata.Mode), "network") {
		return nil
	}
	type pendingEval struct {
		actionID, itemID, outcome, outcomeReport, baselineReport string
	}
	rows, err := q.QueryContext(ctx, `SELECT ai.action_id, ai.item_id, ai.outcome, ai.outcome_report_id, ai.baseline_report_id
		FROM verification_action_items ai
		JOIN remediation_actions a ON a.id = ai.action_id
		JOIN remediation_items i ON i.id = ai.item_id
		WHERE lower(i.asset) = lower(?)
		  AND ai.outcome IN (?,?)
		  AND a.state NOT IN (?,?)
		  AND a.legacy_ambiguous = 0`,
		host, OutcomePending, OutcomeInconclusive,
		ActionVerified, ActionStillPresent)
	if err != nil {
		return err
	}
	var work []pendingEval
	for rows.Next() {
		var w pendingEval
		if err := rows.Scan(&w.actionID, &w.itemID, &w.outcome, &w.outcomeReport, &w.baselineReport); err != nil {
			rows.Close()
			return err
		}
		if w.outcomeReport == report.ReportID {
			continue // this report already produced an outcome for this target
		}
		work = append(work, w)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if len(work) == 0 {
		return nil
	}
	// Cache actions so each receipt carries its action label.
	actions := map[string]*VerificationAction{}
	for _, w := range work {
		if _, ok := actions[w.actionID]; ok {
			continue
		}
		a, err := s.getActionQ(ctx, q, w.actionID)
		if err != nil {
			return err
		}
		actions[w.actionID] = &a
	}
	touched := map[string]bool{}
	for _, w := range work {
		item, err := s.getItemQ(ctx, q, w.itemID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if terminal(item.State) {
			// A manually verified or otherwise closed item must not create a new
			// report outcome. Ensure its action item is closed consistently if it
			// was resolved with a receipt, otherwise leave it alone.
			continue
		}
		if item.VerificationActionID != "" && item.VerificationActionID != w.actionID {
			continue
		}
		action := actions[w.actionID]
		if !verificationEvidenceQualifies(action, report) {
			continue
		}
		baseline := w.baselineReport
		if baseline == "" {
			baseline = action.BaselineReport
		}
		scope := model.EvidenceScope(item.EvidenceScope)
		if scope == "" || scope == model.EvidenceScopeUnknown {
			scope = model.EvidenceScopeFromItem(item.Ecosystem, item.Category)
		}
		outcome := OutcomeVerified
		reason := ""
		if findingStillReported(report, *item) {
			outcome = OutcomeStillPresent
			reason = fmt.Sprintf("Assessment %s still reports %s on %s; the corrective action did not eliminate the finding.", report.ReportID, item.VulnerabilityID, item.Asset)
			if item.State == StatePendingVerification || item.State == StateApplied {
				item.State = StateDetected
				item.Notes = strings.TrimSpace("reopened: still present in " + report.ReportID + " " + item.Notes)
				item.UpdatedAt = now
				if err := s.updateQ(ctx, q, *item); err != nil {
					return err
				}
			}
		} else if ok, reasons := report.Metadata.ScopeVerdict(scope); !ok {
			outcome = OutcomeInconclusive
			detail := "does not declare complete " + string(scope) + " evidence"
			if len(reasons) > 0 {
				detail += " (" + strings.Join(reasons, "; ") + ")"
			}
			reason = fmt.Sprintf("Assessment %s %s; additional evidence is required before this finding can be verified.", report.ReportID, detail)
		} else {
			reason = fmt.Sprintf("Assessment %s declares complete %s evidence and no longer reports this finding.", report.ReportID, scope)
			item.State = StateResolved
			item.VerifiedReport = report.ReportID
			item.UpdatedAt = now
			marker := "verified resolved in " + report.ReportID
			if !strings.Contains(item.Notes, marker) {
				item.Notes = strings.TrimSpace(item.Notes + " | " + marker)
			}
			if err := s.updateQ(ctx, q, *item); err != nil {
				return err
			}
		}
		outcomeAt := now.Format(time.RFC3339)
		if _, err := q.ExecContext(ctx, `UPDATE verification_action_items
			SET outcome = ?, reason = ?, outcome_report_id = ?, outcome_at = ?, attempt_id = ?
			WHERE action_id = ? AND item_id = ?`,
			outcome, reason, report.ReportID, outcomeAt, action.AttemptID, w.actionID, item.ID); err != nil {
			return err
		}
		finished := ""
		if report.Metadata.FinishedAt != nil && !report.Metadata.FinishedAt.IsZero() {
			finished = report.Metadata.FinishedAt.UTC().Format(time.RFC3339)
		}
		receipt := VerificationReceipt{
			ActionID: w.actionID, AttemptID: action.AttemptID,
			VerificationTaskID: report.Metadata.TaskID, VerificationTaskAttempt: report.Metadata.TaskAttempt,
			VerificationSequence: report.Metadata.Sequence, BootID: report.Metadata.BootID,
			ItemID: item.ID, Asset: item.Asset,
			VulnerabilityID: item.VulnerabilityID, Product: item.Product,
			ActionLabel: action.ActionLabel, Outcome: outcome, Reason: reason,
			EvidenceScope: string(scope), ReportingReportID: item.ReportID,
			BaselineReportID: baseline, VerificationReportID: report.ReportID,
			VerificationReportEnded: finished, FindingFirstSeen: item.FirstSeen,
			FindingLastSeen: item.LastSeen, VerifiedAt: now, Source: "report",
			CreatedAt: now,
		}
		if err := s.insertReceiptTx(ctx, q, receipt); err != nil {
			return err
		}
		touched[w.actionID] = true
	}
	for id := range touched {
		if err := s.recomputeActionStateTx(ctx, q, id, now); err != nil {
			return err
		}
	}
	return nil
}

// findingStillReported reports whether any finding in the assessment still
// represents this vulnerability on this product/asset. Matching is deliberately
// logical rather than exact-version: if an upgrade changed the version but the
// vulnerability is still reported, the fix did not work and the old item must
// not be falsely verified.
func findingStillReported(report model.Report, item Item) bool {
	host := strings.TrimSpace(report.Metadata.Host)
	asset := strings.TrimSpace(item.Asset)
	for i := range report.Findings {
		f := &report.Findings[i]
		fa := strings.TrimSpace(f.Asset)
		if strings.EqualFold(strings.TrimSpace(report.Metadata.Mode), "network") {
			if fa != "" && !strings.EqualFold(fa, asset) {
				continue
			}
		} else if fa != "" && !strings.EqualFold(fa, host) && !strings.EqualFold(fa, asset) {
			continue
		}
		vulnMatches := strings.EqualFold(strings.TrimSpace(f.VulnerabilityID), strings.TrimSpace(item.VulnerabilityID))
		if !vulnMatches {
			for _, alias := range f.Aliases {
				if strings.EqualFold(strings.TrimSpace(alias), strings.TrimSpace(item.VulnerabilityID)) {
					vulnMatches = true
					break
				}
			}
		}
		if !vulnMatches {
			continue
		}
		if strings.TrimSpace(item.Product) != "" && strings.TrimSpace(f.Product) != "" &&
			!strings.EqualFold(strings.TrimSpace(f.Product), strings.TrimSpace(item.Product)) {
			continue
		}
		if strings.TrimSpace(item.Ecosystem) != "" && strings.TrimSpace(f.Ecosystem) != "" &&
			!strings.EqualFold(strings.TrimSpace(f.Ecosystem), strings.TrimSpace(item.Ecosystem)) {
			continue
		}
		return true
	}
	return false
}

func receiptID(r VerificationReceipt) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		r.ActionID, r.AttemptID, r.ItemID, r.VerificationReportID, r.Outcome, r.Source,
	}, "\x00")))
	return "VR-" + hex.EncodeToString(sum[:8])
}

// scopedActionID derives a deterministic remediation-action row identifier from
// a stable grouping action ID and an immutable execution identity (attempt ID
// or a manual replay discriminator). The first/legacy execution keeps the
// original API identifier; later attempts get distinct rows so history is not
// overwritten.
func scopedActionID(base, identity string) string {
	sum := sha256.Sum256([]byte(base + "\x00" + identity))
	return base + "-" + hex.EncodeToString(sum[:6])
}

func (s *Store) insertReceiptTx(ctx context.Context, q queryer, r VerificationReceipt) error {
	r.Source = strings.TrimSpace(r.Source)
	if r.Source == "" {
		r.Source = "report"
	}
	if r.ID == "" {
		r.ID = receiptID(r)
	}
	_, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO verification_receipts
		(id, action_id, attempt_id, verification_task_id, verification_task_attempt, verification_sequence, boot_id,
		 item_id, asset, vulnerability_id, product, action_label, outcome, reason,
		 evidence_scope, reporting_report_id, baseline_report_id, verification_report_id,
		 verification_report_finished, finding_first_seen, finding_last_seen, verified_at,
		 source, actor, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.ActionID, r.AttemptID, r.VerificationTaskID, r.VerificationTaskAttempt, r.VerificationSequence, r.BootID,
		r.ItemID, r.Asset, r.VulnerabilityID, r.Product, r.ActionLabel,
		r.Outcome, r.Reason, r.EvidenceScope, r.ReportingReportID, r.BaselineReportID,
		r.VerificationReportID, r.VerificationReportEnded,
		r.FindingFirstSeen.UTC().Format(time.RFC3339), r.FindingLastSeen.UTC().Format(time.RFC3339),
		r.VerifiedAt.UTC().Format(time.RFC3339), r.Source, r.Actor,
		r.CreatedAt.UTC().Format(time.RFC3339))
	return err
}

// RecordManifestReceipt stores the independent verification proof for an
// update-centric manifest operation that has no remediation action row.
func (s *Store) RecordManifestReceipt(ctx context.Context, r VerificationReceipt) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Source == "" {
		r.Source = "report"
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = r.VerifiedAt
	}
	if r.ID == "" {
		r.ID = receiptID(r)
	}
	return s.insertReceiptTx(ctx, s.db, r)
}

// MarkVerified resolves an item after a later assessment no longer reports it.
// This is the only path to "resolved" from a state that is waiting for
// verification, and it records a verification receipt.
func (s *Store) MarkVerified(ctx context.Context, id, reportID string) (Item, error) {
	return s.MarkVerifiedWithReceipt(ctx, id, reportID, "manual", "")
}

// MarkVerifiedWithReceipt is MarkVerified with provenance for the audit receipt.
// The item transition, action-item outcome/counts and attempt-specific receipt
// commit in one transaction; any failure rolls back all of them.
func (s *Store) MarkVerifiedWithReceipt(ctx context.Context, id, reportID, source, actor string) (Item, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Item{}, err
	}
	defer tx.Rollback()
	item, err := s.getItemQ(ctx, tx, id)
	if err != nil {
		return Item{}, err
	}
	if item.State != StatePendingVerification && item.State != StateApplied {
		return Item{}, fmt.Errorf("item is %s; verification resolves items that have been remediated", item.State)
	}
	reportID = strings.TrimSpace(reportID)
	if reportID == "" {
		return Item{}, errors.New("verification needs the id of the assessment that no longer reports this finding")
	}
	var action VerificationAction
	actionID := item.VerificationActionID
	if actionID != "" {
		a, aerr := s.getActionQ(ctx, tx, actionID)
		if aerr != nil && !errors.Is(aerr, ErrNotFound) {
			return Item{}, aerr
		}
		if aerr == nil {
			action = a
			if action.LegacyAmbiguous {
				return Item{}, errors.New("legacy ambiguous action association requires reconciliation")
			}
		}
	}
	now := s.now()
	item.State = StateResolved
	item.VerifiedReport = reportID
	item.UpdatedAt = now
	marker := "verified resolved in " + reportID
	if !strings.Contains(item.Notes, marker) {
		item.Notes = strings.TrimSpace(item.Notes + " | " + marker)
	}
	if err := s.updateQ(ctx, tx, *item); err != nil {
		return Item{}, err
	}
	scope := item.EvidenceScope
	if scope == "" {
		scope = string(model.EvidenceScopeFromItem(item.Ecosystem, item.Category))
	}
	if actionID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE verification_action_items
			SET outcome = ?, reason = ?, outcome_report_id = ?, outcome_at = ?, attempt_id = ?
			WHERE action_id = ? AND item_id = ?`,
			OutcomeVerified, "Verified by independent assessment "+reportID, reportID,
			now.Format(time.RFC3339), action.AttemptID, actionID, item.ID); err != nil {
			return Item{}, err
		}
		if err := s.recomputeActionStateTx(ctx, tx, actionID, now); err != nil {
			return Item{}, err
		}
	}
	receipt := VerificationReceipt{
		ActionID: action.ID, AttemptID: action.AttemptID, ItemID: item.ID, Asset: item.Asset,
		VulnerabilityID: item.VulnerabilityID, Product: item.Product,
		ActionLabel: action.ActionLabel, Outcome: OutcomeVerified,
		Reason:        "Verified by independent assessment " + reportID,
		EvidenceScope: scope, ReportingReportID: item.ReportID,
		BaselineReportID: action.BaselineReport, VerificationReportID: reportID,
		FindingFirstSeen: item.FirstSeen, FindingLastSeen: item.LastSeen,
		VerifiedAt: now, Source: firstNonEmptyString(source, "manual"),
		Actor: strings.TrimSpace(actor), CreatedAt: now,
	}
	if err := s.insertReceiptTx(ctx, tx, receipt); err != nil {
		return Item{}, err
	}
	if err := tx.Commit(); err != nil {
		return Item{}, err
	}
	return *item, nil
}

func firstNonEmptyString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func scanAction(r rowScanner) (VerificationAction, error) {
	var (
		a                                   VerificationAction
		restart, ambiguous, bootRequired    int
		created, updated, applied           string
		attemptID, verificationTaskID       string
		bootMarker                          string
		installerStarted, installerFinished sql.NullString
	)
	if err := r.Scan(&a.ID, &a.ActionKey, &a.Asset, &a.Product, &a.Kind, &a.TargetVersion,
		&a.TargetBuild, &a.KB, &a.PackageName, &a.ActionLabel, &a.PlanJSON, &restart,
		&a.State, &a.BaselineReport, &a.AppliedBy, &applied, &a.Notes, &created, &updated,
		&attemptID, &ambiguous, &verificationTaskID, &bootRequired, &bootMarker,
		&installerStarted, &installerFinished); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return VerificationAction{}, ErrNotFound
		}
		return VerificationAction{}, err
	}
	a.AttemptID = strings.TrimSpace(attemptID)
	a.VerificationTaskID = strings.TrimSpace(verificationTaskID)
	a.BootRequired = bootRequired != 0
	a.BootMarker = strings.TrimSpace(bootMarker)
	if installerStarted.Valid {
		if ts, err := time.Parse(time.RFC3339, installerStarted.String); err == nil {
			a.InstallerStartedAt = &ts
		}
	}
	if installerFinished.Valid {
		if ts, err := time.Parse(time.RFC3339, installerFinished.String); err == nil {
			a.InstallerFinishedAt = &ts
		}
	}
	a.LegacyAmbiguous = ambiguous != 0
	a.RestartRequired = restart != 0
	a.AppliedAt, _ = time.Parse(time.RFC3339, applied)
	a.CreatedAt, _ = time.Parse(time.RFC3339, created)
	a.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	return a, nil
}

const actionColumns = `id, action_key, asset, product, kind, target_version, target_build, kb,
	package_name, action_label, plan_json, restart_required, state, baseline_report_id,
	applied_by, applied_at, notes, created_at, updated_at, attempt_id, legacy_ambiguous,
	verification_task_id, boot_required, boot_marker, installer_started_at, installer_finished_at`

func (s *Store) getActionQ(ctx context.Context, q queryer, id string) (VerificationAction, error) {
	a, err := scanAction(q.QueryRowContext(ctx, `SELECT `+actionColumns+` FROM remediation_actions WHERE id = ?`, id))
	if err != nil {
		return VerificationAction{}, err
	}
	if err := s.fillActionCountsQ(ctx, q, &a); err != nil {
		return VerificationAction{}, err
	}
	return a, nil
}

func (s *Store) fillActionCountsQ(ctx context.Context, q queryer, a *VerificationAction) error {
	rows, err := q.QueryContext(ctx, `SELECT outcome, COUNT(*) FROM verification_action_items
		WHERE action_id = ? GROUP BY outcome`, a.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var outcome string
		var n int
		if err := rows.Scan(&outcome, &n); err != nil {
			return err
		}
		a.Counts.Total += n
		switch outcome {
		case OutcomePending:
			a.Counts.Pending += n
		case OutcomeVerified:
			a.Counts.Verified += n
		case OutcomeStillPresent:
			a.Counts.StillPresent += n
		case OutcomeInconclusive:
			a.Counts.Inconclusive += n
		}
	}
	return rows.Err()
}

// GetAction reads one applied action with roll-up counts.
func (s *Store) GetAction(ctx context.Context, id string) (VerificationAction, error) {
	return s.getActionQ(ctx, s.db, strings.TrimSpace(id))
}

// RecordRollbackReceipt stores the independent verification proof for a
// successful, freshly rescanned reversal. The original attempt's receipts and
// evidence are left untouched.
func (s *Store) RecordRollbackReceipt(ctx context.Context, actionID, attemptID, asset, target, kb, label, reportID, taskID string, taskAttempt int, sequence int64, bootID, scope string) error {
	now := s.now()
	targetText := strings.TrimSpace(firstNonEmptyString(target, kb))
	reason := "Rollback reversal verified by independent assessment " + reportID
	if targetText != "" {
		reason += " (recovery target " + targetText + ")"
	}
	receipt := VerificationReceipt{
		ActionID: strings.TrimSpace(actionID), AttemptID: strings.TrimSpace(attemptID),
		VerificationTaskID: strings.TrimSpace(taskID), VerificationTaskAttempt: taskAttempt,
		VerificationSequence: sequence, BootID: strings.TrimSpace(bootID),
		ItemID: "", Asset: asset, VulnerabilityID: "", Product: "", ActionLabel: label,
		Outcome: OutcomeRolledBack, Reason: reason, EvidenceScope: scope,
		VerificationReportID: strings.TrimSpace(reportID), VerifiedAt: now, Source: "report", CreatedAt: now,
	}
	if receipt.VerificationReportID == "" {
		return errors.New("rollback verification requires a report id")
	}
	return s.insertReceiptTx(ctx, s.db, receipt)
}

// BindVerificationTask records the expected post-change scan task for an
// attempt-specific verification action (for example after a reboot reconnect).
func (s *Store) BindVerificationTask(ctx context.Context, attemptID, taskID string) error {
	attemptID = strings.TrimSpace(attemptID)
	taskID = strings.TrimSpace(taskID)
	if attemptID == "" || taskID == "" {
		return errors.New("attempt and verification task are required")
	}
	res, err := s.db.ExecContext(ctx, `UPDATE remediation_actions SET verification_task_id = ?, updated_at = ?
		WHERE attempt_id = ? AND attempt_id <> ''`,
		taskID, s.now().UTC().Format(time.RFC3339), attemptID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// BindPendingManualVerificationTask links an explicit manual rescan task to
// pending external-fix actions for the asset so the resulting report has
// causal provenance even when host clocks skew.
func (s *Store) BindPendingManualVerificationTask(ctx context.Context, asset, taskID string) (int, error) {
	asset = strings.TrimSpace(asset)
	taskID = strings.TrimSpace(taskID)
	if asset == "" || taskID == "" {
		return 0, nil
	}
	res, err := s.db.ExecContext(ctx, `UPDATE remediation_actions SET verification_task_id = ?, updated_at = ?
		WHERE lower(asset) = lower(?) AND attempt_id = '' AND verification_task_id = ''
		  AND boot_required = 0 AND state = ?`,
		taskID, s.now().UTC().Format(time.RFC3339), asset, ActionAwaitingVerification)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ListActions lists applied actions, newest first, optionally filtered by asset.
func (s *Store) ListActions(ctx context.Context, asset string, limit int) ([]VerificationAction, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + actionColumns + ` FROM remediation_actions`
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
	out := []VerificationAction{}
	for rows.Next() {
		a, err := scanAction(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range out {
		if err := s.fillActionCountsQ(ctx, s.db, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ActionItems returns the targeted findings and their latest verification
// outcomes in a stable order.
func (s *Store) ActionItems(ctx context.Context, actionID string) ([]ActionItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT item_id, outcome, reason, baseline_report_id,
		outcome_report_id, outcome_at FROM verification_action_items
		WHERE action_id = ? ORDER BY vulnerability_id, item_id`, actionID)
	if err != nil {
		return nil, err
	}
	type meta struct {
		id, outcome, reason, baseline, report string
		at                                    sql.NullString
	}
	var metas []meta
	for rows.Next() {
		var m meta
		if err := rows.Scan(&m.id, &m.outcome, &m.reason, &m.baseline, &m.report, &m.at); err != nil {
			rows.Close()
			return nil, err
		}
		metas = append(metas, m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	out := make([]ActionItem, 0, len(metas))
	for _, m := range metas {
		item, err := s.Get(m.id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		ai := ActionItem{Item: *item, Outcome: m.outcome, Reason: m.reason,
			BaselineReport: m.baseline, OutcomeReport: m.report}
		if m.at.Valid && m.at.String != "" {
			if ts, err := time.Parse(time.RFC3339, m.at.String); err == nil {
				ai.OutcomeAt = &ts
			}
		}
		out = append(out, ai)
	}
	return out, nil
}

// ListReceipts returns verification receipts newest first.
func (s *Store) ListReceipts(ctx context.Context, f ReceiptFilter) ([]VerificationReceipt, error) {
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	q := `SELECT id, action_id, attempt_id, verification_task_id, verification_task_attempt, verification_sequence, boot_id,
		item_id, asset, vulnerability_id, product, action_label, outcome,
		reason, evidence_scope, reporting_report_id, baseline_report_id, verification_report_id,
		verification_report_finished, finding_first_seen, finding_last_seen, verified_at, source,
		actor, created_at FROM verification_receipts WHERE 1=1`
	args := []any{}
	if f.Outcome != "" {
		q += ` AND outcome = ?`
		args = append(args, f.Outcome)
	}
	if f.Asset != "" {
		q += ` AND lower(asset) = lower(?)`
		args = append(args, f.Asset)
	}
	if f.Action != "" {
		q += ` AND action_id = ?`
		args = append(args, f.Action)
	}
	if f.Attempt != "" {
		q += ` AND attempt_id = ?`
		args = append(args, f.Attempt)
	}
	if f.Item != "" {
		q += ` AND item_id = ?`
		args = append(args, f.Item)
	}
	if f.Since != nil {
		q += ` AND verified_at >= ?`
		args = append(args, f.Since.UTC().Format(time.RFC3339))
	}
	q += ` ORDER BY verified_at DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VerificationReceipt{}
	for rows.Next() {
		r, err := scanReceipt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func scanReceipt(r rowScanner) (VerificationReceipt, error) {
	var (
		out                                    VerificationReceipt
		firstSeen, lastSeen, verified, created string
	)
	if err := r.Scan(&out.ID, &out.ActionID, &out.AttemptID, &out.VerificationTaskID, &out.VerificationTaskAttempt,
		&out.VerificationSequence, &out.BootID, &out.ItemID, &out.Asset, &out.VulnerabilityID,
		&out.Product, &out.ActionLabel, &out.Outcome, &out.Reason, &out.EvidenceScope,
		&out.ReportingReportID, &out.BaselineReportID, &out.VerificationReportID,
		&out.VerificationReportEnded, &firstSeen, &lastSeen, &verified, &out.Source,
		&out.Actor, &created); err != nil {
		return VerificationReceipt{}, err
	}
	out.FindingFirstSeen, _ = time.Parse(time.RFC3339, firstSeen)
	out.FindingLastSeen, _ = time.Parse(time.RFC3339, lastSeen)
	out.VerifiedAt, _ = time.Parse(time.RFC3339, verified)
	out.CreatedAt, _ = time.Parse(time.RFC3339, created)
	return out, nil
}

// GetReceipt returns one receipt by id.
func (s *Store) GetReceipt(ctx context.Context, id string) (*VerificationReceipt, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, action_id, attempt_id, verification_task_id, verification_task_attempt, verification_sequence, boot_id,
		item_id, asset, vulnerability_id, product,
		action_label, outcome, reason, evidence_scope, reporting_report_id, baseline_report_id,
		verification_report_id, verification_report_finished, finding_first_seen, finding_last_seen,
		verified_at, source, actor, created_at FROM verification_receipts WHERE id = ?`, id)
	out, err := scanReceipt(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// FixVerifyTotals reads the waiting/verified/accepted buckets straight from SQL.
func (s *Store) FixVerifyTotals(ctx context.Context, now time.Time, windowDays int) (FixVerifyTotals, error) {
	if windowDays <= 0 {
		windowDays = 30
	}
	out := FixVerifyTotals{VerifiedWindowDays: windowDays}
	if err := s.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN state IN (?,?) THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state = ? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state = ? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state = ? THEN 1 ELSE 0 END),0)
		FROM remediation_items`,
		string(StatePendingVerification), string(StateApplied),
		string(StateResolved), string(StateRiskAccepted), string(StateFalsePositive)).
		Scan(&out.WaitingForVerification, &out.Resolved, &out.AcceptedRisk, &out.FalsePositive); err != nil {
		return out, err
	}
	cutoff := now.AddDate(0, 0, -windowDays).UTC().Format(time.RFC3339)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT CASE WHEN item_id <> '' THEN item_id ELSE id END)
		FROM verification_receipts WHERE outcome = ? AND verified_at >= ?`,
		OutcomeVerified, cutoff).Scan(&out.VerifiedRecently); err != nil {
		return out, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM remediation_actions
		WHERE state IN (?,?,?)`, ActionAwaitingVerification, ActionPartiallyVerified, ActionInconclusive).
		Scan(&out.ActionsWaiting); err != nil {
		return out, err
	}
	return out, nil
}

// Proof computes the P4 report from durable receipts and current work state.
func (s *Store) Proof(ctx context.Context, since time.Time) (ProofMetrics, error) {
	if since.IsZero() {
		since = time.Now().UTC().AddDate(0, -30, 0)
	}
	now := s.now()
	out := ProofMetrics{Since: since.UTC(), GeneratedAt: now, OutcomeCounts: map[string]int{}}
	sinceS := since.UTC().Format(time.RFC3339)
	rows, err := s.db.QueryContext(ctx, `SELECT outcome, COUNT(*), COUNT(DISTINCT item_id)
		FROM verification_receipts WHERE verified_at >= ? GROUP BY outcome`, sinceS)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var outcome string
		var count, distinct int
		if err := rows.Scan(&outcome, &count, &distinct); err != nil {
			rows.Close()
			return out, err
		}
		out.OutcomeCounts[outcome] = count
		switch outcome {
		case OutcomeVerified:
			out.VerifiedFindings = distinct
		case OutcomeStillPresent:
			out.StillPresentFindings = distinct
		case OutcomeInconclusive:
			out.InconclusiveFindings = distinct
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()
	totalOutcome := out.OutcomeCounts[OutcomeVerified] + out.OutcomeCounts[OutcomeStillPresent] + out.OutcomeCounts[OutcomeInconclusive]
	if totalOutcome > 0 {
		out.VerificationRate = float64(out.OutcomeCounts[OutcomeVerified]) / float64(totalOutcome)
	}
	// Current state counts are labeled clearly; they are not claims about a window.
	if err := s.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN state NOT IN (?,?,?,?,?) THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state IN (?,?) THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state = ? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state = ? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state = ? THEN 1 ELSE 0 END),0)
		FROM remediation_items`,
		string(StateResolved), string(StateRiskAccepted), string(StateFalsePositive),
		string(StatePendingVerification), string(StateApplied),
		string(StatePendingVerification), string(StateApplied),
		string(StateResolved), string(StateRiskAccepted), string(StateFalsePositive)).
		Scan(&out.FindingsRemaining, &out.PendingVerification, &out.ResolvedTotal,
			&out.AcceptedRiskTotal, &out.FalsePositiveTotal); err != nil {
		return out, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM remediation_items
		WHERE state NOT IN (?,?,?) AND notes LIKE '%reopened%'`,
		string(StateResolved), string(StateRiskAccepted), string(StateFalsePositive)).Scan(&out.ReopenedFindings); err != nil {
		return out, err
	}
	if rows, err := s.db.QueryContext(ctx, `SELECT vulnerability_id || ' on ' || asset FROM remediation_items
		WHERE state NOT IN (?,?,?) AND notes LIKE '%reopened%' ORDER BY updated_at DESC LIMIT 50`,
		string(StateResolved), string(StateRiskAccepted), string(StateFalsePositive)); err == nil {
		for rows.Next() {
			var detail string
			if rows.Scan(&detail) == nil {
				out.ReopenedDetails = append(out.ReopenedDetails, detail)
			}
		}
		rows.Close()
	}
	if err := s.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN applied_at >= ? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state = ? AND applied_at >= ? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state = ? AND applied_at >= ? THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN state IN (?,?,?,?) THEN 1 ELSE 0 END),0)
		FROM remediation_actions`,
		sinceS, ActionVerified, sinceS, ActionPartiallyVerified, sinceS,
		ActionAwaitingVerification, ActionPartiallyVerified, ActionInconclusive, ActionStillPresent).
		Scan(&out.ActionsApplied, &out.ActionsVerified, &out.ActionsPartiallyVerified, &out.ActionsStillOpen); err != nil {
		return out, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT asset) FROM remediation_actions
		WHERE restart_required = 1 AND state IN (?,?)`,
		ActionAwaitingVerification, ActionPartiallyVerified).Scan(&out.SystemsRequiringReboot); err != nil {
		return out, err
	}
	if rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT asset FROM remediation_actions
		WHERE restart_required = 1 AND state IN (?,?) ORDER BY asset LIMIT 100`,
		ActionAwaitingVerification, ActionPartiallyVerified); err != nil {
		return out, err
	} else {
		for rows.Next() {
			var asset string
			if err := rows.Scan(&asset); err != nil {
				rows.Close()
				return out, err
			}
			out.RequiresRebootAssets = append(out.RequiresRebootAssets, asset)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return out, err
		}
		rows.Close()
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT asset) FROM verification_receipts
		WHERE verified_at >= ? AND outcome IN (?,?)`,
		sinceS, OutcomeInconclusive, OutcomeStillPresent).Scan(&out.SystemsRequiringAction); err != nil {
		return out, err
	}
	var hasPatchOps int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='patch_operations'`).Scan(&hasPatchOps)
	var actionRows *sql.Rows
	var aerr error
	if hasPatchOps != 0 {
		actionRows, aerr = s.db.QueryContext(ctx, `SELECT DISTINCT asset FROM verification_receipts
			WHERE verified_at >= ? AND outcome IN (?,?)
			UNION SELECT DISTINCT asset FROM patch_operations WHERE state = ? AND updated_at >= ?
			ORDER BY asset LIMIT 100`,
			sinceS, OutcomeInconclusive, OutcomeStillPresent, "failed", sinceS)
	} else {
		actionRows, aerr = s.db.QueryContext(ctx, `SELECT DISTINCT asset FROM verification_receipts
			WHERE verified_at >= ? AND outcome IN (?,?) ORDER BY asset LIMIT 100`,
			sinceS, OutcomeInconclusive, OutcomeStillPresent)
	}
	if aerr != nil {
		return out, aerr
	} else {
		rows := actionRows
		for rows.Next() {
			var asset string
			if err := rows.Scan(&asset); err != nil {
				rows.Close()
				return out, err
			}
			out.RequiresActionAssets = append(out.RequiresActionAssets, asset)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return out, err
		}
		rows.Close()
	}
	if hasPatchOps != 0 {
		if err := s.db.QueryRowContext(ctx, `SELECT
			COALESCE(SUM(CASE WHEN state = ? AND updated_at >= ? THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN state = ? AND updated_at >= ? THEN 1 ELSE 0 END),0)
			FROM patch_operations`, "failed", sinceS, "canceled", sinceS).
			Scan(&out.ActionsFailed, &out.ActionsCanceled); err != nil {
			return out, err
		}
		if rows, err := s.db.QueryContext(ctx, `SELECT id FROM patch_operations
			WHERE state = ? AND updated_at >= ? ORDER BY updated_at DESC LIMIT 100`, "failed", sinceS); err == nil {
			for rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					out.FailedOperationIDs = append(out.FailedOperationIDs, id)
				}
			}
			rows.Close()
		}
	}
	// Median time from first detection to verified receipt in the window.
	tRows, err := s.db.QueryContext(ctx, `SELECT r.verified_at, i.first_seen
		FROM verification_receipts r JOIN remediation_items i ON i.id = r.item_id
		WHERE r.outcome = ? AND r.verified_at >= ?`, OutcomeVerified, sinceS)
	if err != nil {
		return out, err
	}
	var durations []float64
	for tRows.Next() {
		var verified, first string
		if err := tRows.Scan(&verified, &first); err != nil {
			tRows.Close()
			return out, err
		}
		vt, verr := time.Parse(time.RFC3339, verified)
		ft, ferr := time.Parse(time.RFC3339, first)
		if verr == nil && ferr == nil && vt.After(ft) {
			durations = append(durations, vt.Sub(ft).Hours())
		}
	}
	tRows.Close()
	if err := tRows.Err(); err != nil {
		return out, err
	}
	if len(durations) > 0 {
		medianHours(&durations)
		out.MedianTimeToVerifyHours = durations[len(durations)/2]
	}
	return out, nil
}

func medianHours(values *[]float64) {
	// small insertion sort avoids importing sort for one helper
	v := *values
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
	if len(v)%2 == 0 {
		v[len(v)/2] = (v[len(v)/2-1] + v[len(v)/2]) / 2
	}
}

// PlanItem is the lightweight row the Fix Plan index streams for grouping.
// It carries only metadata needed to classify an action; full evidence/guidance
// is loaded for the page rows that are actually returned.
type PlanItem struct {
	ID               string
	FindingKey       string
	Asset            string
	Product          string
	VulnerabilityID  string
	InstalledVersion string
	FixedVersion     string
	Severity         string
	Ecosystem        string
	Category         string
	EvidenceScope    string
	Applicability    string
	Confidence       string
	RequiredBuild    string
	PackageRef       string
	Source           string
	ActionKey        string
	ActionID         string
	KEV              bool
	Supersedes       []string
}

// StreamFixPlanItems streams open actionable work rows for plan grouping
// without loading report JSON, evidence JSON or an unbounded slice.
func (s *Store) StreamFixPlanItems(ctx context.Context, asset, severity, query string, fn func(PlanItem) error) error {
	q := `SELECT id, finding_key, asset, product, vulnerability_id, installed_version, fixed_version,
		severity, ecosystem, category, evidence_scope, applicability, confidence, required_build,
		package_ref, source, action_key, action_id, kev, supersedes_json
		FROM remediation_items WHERE state NOT IN (?,?,?,?,?)`
	args := []any{
		string(StateResolved), string(StateRiskAccepted), string(StateFalsePositive),
		string(StatePendingVerification), string(StateApplied),
	}
	if strings.TrimSpace(asset) != "" {
		q += ` AND lower(asset) = lower(?)`
		args = append(args, strings.TrimSpace(asset))
	}
	if strings.TrimSpace(severity) != "" {
		q += ` AND lower(severity) = lower(?)`
		args = append(args, strings.TrimSpace(severity))
	}
	if strings.TrimSpace(query) != "" {
		like := "%" + strings.ToLower(strings.TrimSpace(query)) + "%"
		q += ` AND (lower(asset) LIKE ? OR lower(product) LIKE ? OR lower(vulnerability_id) LIKE ? OR lower(fixed_version) LIKE ? OR lower(ecosystem) LIKE ?)`
		args = append(args, like, like, like, like, like)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			it      PlanItem
			kev     int
			supJSON string
		)
		if err := rows.Scan(&it.ID, &it.FindingKey, &it.Asset, &it.Product, &it.VulnerabilityID, &it.InstalledVersion,
			&it.FixedVersion, &it.Severity, &it.Ecosystem, &it.Category, &it.EvidenceScope, &it.Applicability,
			&it.Confidence, &it.RequiredBuild, &it.PackageRef, &it.Source, &it.ActionKey,
			&it.ActionID, &kev, &supJSON); err != nil {
			return err
		}
		it.KEV = kev != 0
		if strings.Contains(supJSON, "KB") {
			_ = json.Unmarshal([]byte(supJSON), &it.Supersedes)
		}
		if err := fn(it); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ItemsForActionID returns all current items with this action id (including
// resolved items) in stable order.
func (s *Store) ItemsForActionID(ctx context.Context, actionID string, includeClosed bool) ([]Item, error) {
	q := `SELECT ` + remediationItemColumns + ` FROM remediation_items WHERE action_id = ?`
	if !includeClosed {
		q += ` AND state NOT IN (?,?,?,?,?)`
	}
	q += ` ORDER BY asset, product, vulnerability_id, id`
	args := []any{actionID}
	if !includeClosed {
		args = append(args, string(StateResolved), string(StateRiskAccepted), string(StateFalsePositive),
			string(StatePendingVerification), string(StateApplied))
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Item{}
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// ItemsForActionIDs fetches open (or all) items for many action IDs in bounded
// IN chunks, returning the same per-action ordering as ItemsForActionID. It is
// used by bulk campaign creation to avoid one query per selected action.
func (s *Store) ItemsForActionIDs(ctx context.Context, actionIDs []string, includeClosed bool) (map[string][]Item, error) {
	ids := make([]string, 0, len(actionIDs))
	seen := map[string]bool{}
	for _, raw := range actionIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	out := make(map[string][]Item, len(ids))
	const chunk = 400
	for start := 0; start < len(ids); start += chunk {
		end := start + chunk
		if end > len(ids) {
			end = len(ids)
		}
		part := ids[start:end]
		ph := make([]string, len(part))
		args := make([]any, 0, len(part)+5)
		for i, id := range part {
			ph[i] = "?"
			args = append(args, id)
		}
		// #nosec G202 -- only fixed column list and generated "?" placeholders are concatenated; action IDs are bound parameters.
		q := `SELECT ` + remediationItemColumns + ` FROM remediation_items WHERE action_id IN (` + strings.Join(ph, ",") + `)`
		if !includeClosed {
			q += ` AND state NOT IN (?,?,?,?,?)`
			args = append(args, string(StateResolved), string(StateRiskAccepted), string(StateFalsePositive),
				string(StatePendingVerification), string(StateApplied))
		}
		q += ` ORDER BY action_id, asset, product, vulnerability_id, id`
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			it, serr := scanItem(rows)
			if serr != nil {
				rows.Close()
				return nil, serr
			}
			out[it.ActionID] = append(out[it.ActionID], it)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// EncodePlanJSON is a small helper used by callers to avoid null plan blobs.
func EncodePlanJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return "{}"
	}
	return string(b)
}
