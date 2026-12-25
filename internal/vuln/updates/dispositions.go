package updates

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

var (
	ErrDispositionInvalid          = errors.New("invalid update disposition")
	ErrDispositionScopeUnsupported = errors.New("update disposition scope is not supported")
	ErrDispositionScopeMismatch    = errors.New("update disposition scope does not match the update")
	ErrDispositionReasonRequired   = errors.New("a reason is required for held or declined updates")
	ErrDispositionConflict         = errors.New("update disposition version conflict")
)

const (
	DispositionPending  = "pending"
	DispositionApproved = "approved"
	DispositionHeld     = "held"
	DispositionDeclined = "declined"
	DispositionMixed    = "mixed"
)

var (
	dispositionPlatformRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	dispositionEndpointRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

// Disposition is one persisted update decision scoped to global, platform or
// endpoint scope and bound to the catalog identity key (which includes the
// revision/target). State is the stored decision; EffectiveState becomes
// pending when review/expiry time has passed.
type Disposition struct {
	ID             string     `json:"id"`
	CatalogID      string     `json:"catalog_id"`
	IdentityKey    string     `json:"identity_key"`
	Provider       string     `json:"provider,omitempty"`
	Platform       string     `json:"platform,omitempty"`
	UpdateID       string     `json:"update_id,omitempty"`
	Revision       string     `json:"revision,omitempty"`
	ScopeType      string     `json:"scope_type"`
	ScopeValue     string     `json:"scope_value,omitempty"`
	State          string     `json:"state"`
	Reason         string     `json:"reason,omitempty"`
	Actor          string     `json:"actor,omitempty"`
	PolicyRevision string     `json:"policy_revision"`
	ReviewAt       *time.Time `json:"review_at,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	Version        int        `json:"version"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	EffectiveState string     `json:"effective_state"`
	Expired        bool       `json:"expired,omitempty"`
	ExpiredReason  string     `json:"expired_reason,omitempty"`
}

type DispositionInput struct {
	CatalogID       string
	ScopeType       string
	ScopeValue      string
	State           string
	Reason          string
	Actor           string
	PolicyRevision  string
	ReviewAt        *time.Time
	ExpiresAt       *time.Time
	ExpectedVersion *int
}

type DispositionMutation struct {
	Disposition Disposition `json:"disposition"`
	Created     bool        `json:"created"`
	Unchanged   bool        `json:"unchanged"`
}

func normalizeDispositionState(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case DispositionPending:
		return DispositionPending, true
	case DispositionApproved:
		return DispositionApproved, true
	case DispositionHeld:
		return DispositionHeld, true
	case DispositionDeclined:
		return DispositionDeclined, true
	default:
		return "", false
	}
}

func dispositionTime(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		u := t.UTC()
		return &u
	}
	return nil
}

func dispositionTimeString(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func sameTimePtr(a, b *time.Time) bool {
	if a == nil || a.IsZero() {
		return b == nil || b.IsZero()
	}
	if b == nil || b.IsZero() {
		return false
	}
	return a.UTC().Equal(b.UTC())
}

func (d *Disposition) applyEffective(now time.Time) {
	d.EffectiveState = d.State
	d.Expired = false
	d.ExpiredReason = ""
	if d.ExpiresAt != nil && !d.ExpiresAt.IsZero() && !now.Before(d.ExpiresAt.UTC()) {
		d.Expired = true
		d.ExpiredReason = "expired"
		d.EffectiveState = DispositionPending
		return
	}
	if d.ReviewAt != nil && !d.ReviewAt.IsZero() && !now.Before(d.ReviewAt.UTC()) {
		d.Expired = true
		d.ExpiredReason = "review_due"
		d.EffectiveState = DispositionPending
	}
}

func dispositionID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "DSP-" + hex.EncodeToString(b[:]), nil
}

// SetDisposition creates or updates one disposition for the catalog identity
// and scope. Repeating an identical mutation is idempotent (unchanged=true);
// an optional expected_version makes concurrent/outdated mutations fail.
func (s *Store) SetDisposition(ctx context.Context, in DispositionInput) (DispositionMutation, error) {
	if s == nil || s.db == nil {
		return DispositionMutation{}, errors.New("updates: nil store")
	}
	catalogRef := strings.TrimSpace(in.CatalogID)
	if catalogRef == "" {
		return DispositionMutation{}, fmt.Errorf("%w: update id is required", ErrDispositionInvalid)
	}
	var catalogID, identityKey, provider, platform, updateID, revision string
	err := s.db.QueryRowContext(ctx, `SELECT id, identity_key, provider, platform, update_id, revision
		FROM update_catalog WHERE id = ? OR identity_key = ?
		ORDER BY CASE WHEN id = ? THEN 0 ELSE 1 END LIMIT 1`,
		catalogRef, catalogRef, catalogRef).Scan(&catalogID, &identityKey, &provider, &platform, &updateID, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return DispositionMutation{}, ErrNotFound
	}
	if err != nil {
		return DispositionMutation{}, err
	}
	scopeType := strings.ToLower(strings.TrimSpace(in.ScopeType))
	scopeValue := strings.TrimSpace(in.ScopeValue)
	switch scopeType {
	case "global":
		if scopeValue != "" {
			return DispositionMutation{}, fmt.Errorf("%w: global scope must not include a value", ErrDispositionInvalid)
		}
	case "platform":
		scopeValue = strings.ToLower(scopeValue)
		if !dispositionPlatformRe.MatchString(scopeValue) {
			return DispositionMutation{}, fmt.Errorf("%w: platform scope value is required and must be a platform identifier", ErrDispositionInvalid)
		}
		if !strings.EqualFold(scopeValue, platform) {
			return DispositionMutation{}, fmt.Errorf("%w: platform scope %q does not match update platform %q", ErrDispositionScopeMismatch, scopeValue, platform)
		}
	case "endpoint":
		if !dispositionEndpointRe.MatchString(scopeValue) {
			return DispositionMutation{}, fmt.Errorf("%w: endpoint scope requires a canonical endpoint id", ErrDispositionInvalid)
		}
	case "group":
		return DispositionMutation{}, fmt.Errorf("%w: group-scoped update dispositions arrive with persistent groups (Prompt 26); use global, platform or endpoint scope", ErrDispositionScopeUnsupported)
	default:
		return DispositionMutation{}, fmt.Errorf("%w: unsupported scope type %q", ErrDispositionInvalid, in.ScopeType)
	}
	state, ok := normalizeDispositionState(in.State)
	if !ok {
		return DispositionMutation{}, fmt.Errorf("%w: disposition state must be pending, approved, held or declined", ErrDispositionInvalid)
	}
	reason := strings.TrimSpace(in.Reason)
	if len(reason) > 500 {
		return DispositionMutation{}, fmt.Errorf("%w: reason is too long", ErrDispositionInvalid)
	}
	if (state == DispositionHeld || state == DispositionDeclined) && reason == "" {
		return DispositionMutation{}, ErrDispositionReasonRequired
	}
	actor := strings.TrimSpace(in.Actor)
	if actor == "" {
		return DispositionMutation{}, fmt.Errorf("%w: actor is required", ErrDispositionInvalid)
	}
	if len(actor) > 160 {
		actor = actor[:160]
	}
	policyRevision := strings.TrimSpace(in.PolicyRevision)
	if policyRevision == "" {
		policyRevision = "unversioned"
	}
	if len(policyRevision) > 160 {
		policyRevision = policyRevision[:160]
	}
	var reviewAt, expiresAt *time.Time
	if in.ReviewAt != nil && !in.ReviewAt.IsZero() {
		t := in.ReviewAt.UTC()
		reviewAt = &t
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.IsZero() {
		t := in.ExpiresAt.UTC()
		expiresAt = &t
	}
	if reviewAt != nil && expiresAt != nil && expiresAt.Before(*reviewAt) {
		return DispositionMutation{}, fmt.Errorf("%w: expires_at must not be before review_at", ErrDispositionInvalid)
	}
	now := s.now().UTC()
	nowS := now.Format(time.RFC3339)
	var existing Disposition
	var reviewS, expiresS, createdS, updatedS string
	err = s.db.QueryRowContext(ctx, `SELECT id, catalog_id, identity_key, provider, platform, update_id, revision,
		scope_type, scope_value, state, reason, actor, policy_revision, review_at, expires_at, version, created_at, updated_at
		FROM update_dispositions WHERE identity_key = ? AND scope_type = ? AND scope_value = ?`,
		identityKey, scopeType, scopeValue).Scan(&existing.ID, &existing.CatalogID, &existing.IdentityKey,
		&existing.Provider, &existing.Platform, &existing.UpdateID, &existing.Revision, &existing.ScopeType,
		&existing.ScopeValue, &existing.State, &existing.Reason, &existing.Actor, &existing.PolicyRevision,
		&reviewS, &expiresS, &existing.Version, &createdS, &updatedS)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return DispositionMutation{}, err
	}
	exists := err == nil
	if exists {
		existing.ReviewAt = dispositionTime(reviewS)
		existing.ExpiresAt = dispositionTime(expiresS)
		existing.CreatedAt = cleanTime(createdS)
		existing.UpdatedAt = cleanTime(updatedS)
		if in.ExpectedVersion != nil && *in.ExpectedVersion != existing.Version {
			return DispositionMutation{}, fmt.Errorf("%w: expected version %d, current version is %d", ErrDispositionConflict, *in.ExpectedVersion, existing.Version)
		}
		if existing.State == state && existing.Reason == reason && existing.PolicyRevision == policyRevision &&
			sameTimePtr(existing.ReviewAt, reviewAt) && sameTimePtr(existing.ExpiresAt, expiresAt) {
			existing.applyEffective(now)
			return DispositionMutation{Disposition: existing, Created: false, Unchanged: true}, nil
		}
		newVersion := existing.Version + 1
		if _, err := s.db.ExecContext(ctx, `UPDATE update_dispositions SET
			catalog_id = ?, provider = ?, platform = ?, update_id = ?, revision = ?,
			state = ?, reason = ?, actor = ?, policy_revision = ?, review_at = ?, expires_at = ?,
			version = ?, updated_at = ? WHERE id = ?`,
			catalogID, provider, platform, updateID, revision, state, reason, actor, policyRevision,
			dispositionTimeString(reviewAt), dispositionTimeString(expiresAt), newVersion, nowS, existing.ID); err != nil {
			return DispositionMutation{}, err
		}
		updated := existing
		updated.CatalogID, updated.Provider, updated.Platform, updated.UpdateID, updated.Revision = catalogID, provider, platform, updateID, revision
		updated.State, updated.Reason, updated.Actor, updated.PolicyRevision = state, reason, actor, policyRevision
		updated.ReviewAt, updated.ExpiresAt = reviewAt, expiresAt
		updated.Version, updated.UpdatedAt = newVersion, now
		updated.applyEffective(now)
		return DispositionMutation{Disposition: updated, Created: false, Unchanged: false}, nil
	}
	id, err := dispositionID()
	if err != nil {
		return DispositionMutation{}, err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO update_dispositions
		(id, catalog_id, identity_key, provider, platform, update_id, revision, scope_type, scope_value,
		 state, reason, actor, policy_revision, review_at, expires_at, version, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		id, catalogID, identityKey, provider, platform, updateID, revision, scopeType, scopeValue,
		state, reason, actor, policyRevision, dispositionTimeString(reviewAt), dispositionTimeString(expiresAt),
		1, nowS, nowS); err != nil {
		return DispositionMutation{}, err
	}
	d := Disposition{
		ID: id, CatalogID: catalogID, IdentityKey: identityKey, Provider: provider, Platform: platform,
		UpdateID: updateID, Revision: revision, ScopeType: scopeType, ScopeValue: scopeValue,
		State: state, Reason: reason, Actor: actor, PolicyRevision: policyRevision,
		ReviewAt: reviewAt, ExpiresAt: expiresAt, Version: 1, CreatedAt: now, UpdatedAt: now,
	}
	d.applyEffective(now)
	return DispositionMutation{Disposition: d, Created: true, Unchanged: false}, nil
}

func (s *Store) scanDispositionRows(ctx context.Context, query string, args ...any) ([]Disposition, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.now().UTC()
	out := []Disposition{}
	for rows.Next() {
		var d Disposition
		var reviewS, expiresS, createdS, updatedS string
		if err := rows.Scan(&d.ID, &d.CatalogID, &d.IdentityKey, &d.Provider, &d.Platform, &d.UpdateID,
			&d.Revision, &d.ScopeType, &d.ScopeValue, &d.State, &d.Reason, &d.Actor, &d.PolicyRevision,
			&reviewS, &expiresS, &d.Version, &createdS, &updatedS); err != nil {
			return nil, err
		}
		d.ReviewAt, d.ExpiresAt = dispositionTime(reviewS), dispositionTime(expiresS)
		d.CreatedAt, d.UpdatedAt = cleanTime(createdS), cleanTime(updatedS)
		d.applyEffective(now)
		out = append(out, d)
	}
	return out, rows.Err()
}

const dispositionSelectCols = `id, catalog_id, identity_key, provider, platform, update_id, revision,
	scope_type, scope_value, state, reason, actor, policy_revision, review_at, expires_at, version, created_at, updated_at`

// ListDispositionsForUpdate returns all stored disposition records for one
// catalog item's identity (global/platform/endpoint scopes) with expiry applied.
func (s *Store) ListDispositionsForUpdate(ctx context.Context, catalogRef string) ([]Disposition, error) {
	catalogRef = strings.TrimSpace(catalogRef)
	if catalogRef == "" {
		return []Disposition{}, nil
	}
	var identityKey string
	err := s.db.QueryRowContext(ctx, `SELECT identity_key FROM update_catalog WHERE id = ? OR identity_key = ?
		ORDER BY CASE WHEN id = ? THEN 0 ELSE 1 END LIMIT 1`, catalogRef, catalogRef, catalogRef).Scan(&identityKey)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.scanDispositionRows(ctx, `SELECT `+dispositionSelectCols+` FROM update_dispositions
		WHERE identity_key = ? ORDER BY CASE scope_type WHEN 'global' THEN 0 WHEN 'platform' THEN 1 ELSE 2 END, scope_value`, identityKey)
	if err != nil {
		return nil, err
	}
	if rows == nil {
		rows = []Disposition{}
	}
	return rows, nil
}

// AllDispositions returns every stored disposition grouped by identity key.
func (s *Store) AllDispositions(ctx context.Context) (map[string][]Disposition, error) {
	if s == nil || s.db == nil {
		return map[string][]Disposition{}, nil
	}
	rows, err := s.scanDispositionRows(ctx, `SELECT `+dispositionSelectCols+` FROM update_dispositions
		ORDER BY identity_key, CASE scope_type WHEN 'global' THEN 0 WHEN 'platform' THEN 1 ELSE 2 END, scope_value`)
	if err != nil {
		return nil, err
	}
	out := map[string][]Disposition{}
	for _, d := range rows {
		out[d.IdentityKey] = append(out[d.IdentityKey], d)
	}
	return out, nil
}

// SummarizeDispositions resolves the operator-facing effective disposition for
// one update. Endpoint-scoped records that do not resolve uniformly across the
// affected endpoint count are reported as mixed rather than overstating a
// decision for the whole update.
func SummarizeDispositions(records []Disposition, endpointCount int) model.UpdateDispositionSummary {
	sum := model.UpdateDispositionSummary{State: DispositionPending, Explicit: false}
	if len(records) == 0 {
		return sum
	}
	var platformRec, globalRec *Disposition
	var endpoints []Disposition
	for i := range records {
		r := &records[i]
		switch r.ScopeType {
		case "platform":
			if platformRec == nil || r.UpdatedAt.After(platformRec.UpdatedAt) {
				platformRec = r
			}
		case "global":
			if globalRec == nil || r.UpdatedAt.After(globalRec.UpdatedAt) {
				globalRec = r
			}
		case "endpoint":
			endpoints = append(endpoints, *r)
		}
	}
	fromRec := func(r *Disposition) model.UpdateDispositionSummary {
		out := model.UpdateDispositionSummary{
			State: r.EffectiveState, RawState: r.State, ScopeType: r.ScopeType, ScopeValue: r.ScopeValue,
			Reason: r.Reason, Actor: r.Actor, PolicyRevision: r.PolicyRevision,
			ReviewAt: r.ReviewAt, ExpiresAt: r.ExpiresAt, UpdatedAt: ptrDispositionTime(r.UpdatedAt),
			Version: r.Version, Explicit: true, Expired: r.Expired, ExpiredReason: r.ExpiredReason,
			EndpointScoped: len(endpoints),
		}
		if r.EffectiveState == "" {
			out.State = DispositionPending
		}
		return out
	}
	base := model.UpdateDispositionSummary{State: DispositionPending}
	if platformRec != nil {
		base = fromRec(platformRec)
	} else if globalRec != nil {
		base = fromRec(globalRec)
	}
	if len(endpoints) == 0 {
		return base
	}
	base.EndpointScoped = len(endpoints)
	if endpointCount == 1 && len(endpoints) >= 1 {
		// If both platform/global and endpoint records exist, endpoint wins for
		// the single affected endpoint.
		ep := endpoints[len(endpoints)-1]
		for i := range endpoints {
			if endpoints[i].UpdatedAt.After(ep.UpdatedAt) {
				ep = endpoints[i]
			}
		}
		s := fromRec(&ep)
		return s
	}
	allSame := true
	firstState := endpoints[0].EffectiveState
	if firstState == "" {
		firstState = DispositionPending
	}
	for _, r := range endpoints[1:] {
		st := r.EffectiveState
		if st == "" {
			st = DispositionPending
		}
		if st != firstState {
			allSame = false
			break
		}
	}
	if allSame && endpointCount > 0 && len(endpoints) >= endpointCount {
		chosen := endpoints[0]
		for _, r := range endpoints[1:] {
			if r.UpdatedAt.After(chosen.UpdatedAt) {
				chosen = r
			}
		}
		return fromRec(&chosen)
	}
	if allSame && base.State == firstState && base.Explicit {
		return base
	}
	latest := endpoints[0]
	for _, r := range endpoints[1:] {
		if r.UpdatedAt.After(latest.UpdatedAt) {
			latest = r
		}
	}
	mixed := fromRec(&latest)
	mixed.State = DispositionMixed
	mixed.RawState = DispositionMixed
	mixed.Mixed = true
	mixed.EndpointScoped = len(endpoints)
	return mixed
}

func ptrDispositionTime(t time.Time) *time.Time {
	u := t.UTC()
	return &u
}

// EffectiveForEndpoint resolves the disposition applying to one endpoint
// observation. The optional matcher supplies canonical-ID/host equivalence for
// endpoint-scoped records (for scan-only identities whose scope ID is opaque).
func EffectiveForEndpoint(records []Disposition, platform string, matchesEndpoint func(d Disposition) bool) (string, string, string, string, bool, string) {
	// Precedence: endpoint-specific > platform > global > pending. The most
	// recently updated record wins within a scope.
	var ep, plat, glob *Disposition
	for i := range records {
		r := &records[i]
		switch r.ScopeType {
		case "endpoint":
			if matchesEndpoint != nil && matchesEndpoint(*r) {
				if ep == nil || r.UpdatedAt.After(ep.UpdatedAt) {
					ep = r
				}
			}
		case "platform":
			if strings.EqualFold(r.ScopeValue, platform) && (plat == nil || r.UpdatedAt.After(plat.UpdatedAt)) {
				plat = r
			}
		case "global":
			if glob == nil || r.UpdatedAt.After(glob.UpdatedAt) {
				glob = r
			}
		}
	}
	chosen := glob
	if plat != nil {
		chosen = plat
	}
	if ep != nil {
		chosen = ep
	}
	if chosen == nil {
		return DispositionPending, "", "", "", false, ""
	}
	state := chosen.EffectiveState
	if state == "" {
		state = DispositionPending
	}
	return state, chosen.State, chosen.ScopeType, chosen.ScopeValue, chosen.Expired, chosen.ExpiredReason
}
