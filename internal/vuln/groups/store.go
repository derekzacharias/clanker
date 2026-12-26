// Package groups implements persistent static and dynamic endpoint groups.
//
// Groups are scoped to the whole fleet (scope=global) for now. Membership is
// always evaluated on the server from canonical endpoint records; clients never
// send SQL or a query language. Static groups store explicit endpoint IDs,
// dynamic groups store an allowlisted JSON filter, and both can carry explicit
// endpoint exclusions. Archived groups are retained as immutable history and
// may not be used as targets for new work.
package groups

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	ModeStatic  = "static"
	ModeDynamic = "dynamic"
	ScopeGlobal = "global"
)

var (
	ErrNotFound         = errors.New("endpoint group not found")
	ErrNameExists       = errors.New("an active endpoint group with that name already exists")
	ErrRevisionConflict = errors.New("endpoint group revision conflict")
	ErrInvalidName      = errors.New("endpoint group name is invalid")
	ErrInvalidScope     = errors.New("endpoint group scope must be global")
	ErrInvalidMode      = errors.New("endpoint group mode must be static or dynamic")
	ErrInvalidFilter    = errors.New("endpoint group filter is invalid")
	ErrEmptyFilter      = errors.New("dynamic endpoint groups require at least one filter rule")
	ErrInvalidRule      = errors.New("endpoint group rule does not match the selected mode")
	ErrArchived         = errors.New("endpoint group is archived")
)

var nameRE = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._:/+()-]{0,79}$`)

type Filter struct {
	OSFamily         []string `json:"os_family,omitempty"`
	Connectivity     []string `json:"connectivity,omitempty"`
	Lifecycle        []string `json:"lifecycle,omitempty"`
	AssessmentStatus []string `json:"assessment_status,omitempty"`
	Freshness        []string `json:"freshness,omitempty"`
	PatchStatus      []string `json:"patch_status,omitempty"`
	Compliance       []string `json:"compliance,omitempty"`
	Type             []string `json:"type,omitempty"`
	Arch             []string `json:"arch,omitempty"`
	DistroID         []string `json:"distro_id,omitempty"`
	Capabilities     []string `json:"capabilities,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	Managed          *bool    `json:"managed,omitempty"`
	HasUpdates       *bool    `json:"has_updates,omitempty"`
	RebootPending    *bool    `json:"reboot_pending,omitempty"`
	Failure          *bool    `json:"failure,omitempty"`
	NeedsUpdates     *bool    `json:"needs_updates,omitempty"`
	NeedsAttention   *bool    `json:"needs_attention,omitempty"`
	Q                string   `json:"q,omitempty"`
}

func (f Filter) IsEmpty() bool {
	return len(f.OSFamily) == 0 && len(f.Connectivity) == 0 && len(f.Lifecycle) == 0 &&
		len(f.AssessmentStatus) == 0 && len(f.Freshness) == 0 && len(f.PatchStatus) == 0 &&
		len(f.Compliance) == 0 && len(f.Type) == 0 && len(f.Arch) == 0 && len(f.DistroID) == 0 &&
		len(f.Capabilities) == 0 && len(f.Tags) == 0 && f.Managed == nil && f.HasUpdates == nil && f.RebootPending == nil &&
		f.Failure == nil && f.NeedsUpdates == nil && f.NeedsAttention == nil && strings.TrimSpace(f.Q) == ""
}

var allowedEnum = map[string]map[string]bool{
	"os_family":         {"windows": true, "debian": true, "rhel": true, "macos": true, "other": true},
	"connectivity":      {"online": true, "offline": true, "unknown": true},
	"lifecycle":         {"active": true, "revoked": true, "scan_only": true, "decommissioned": true},
	"assessment_status": {"assessed": true, "unassessed": true, "stale": true, "incomplete": true, "unknown": true},
	"freshness":         {"fresh": true, "stale": true, "partial": true, "unsupported": true, "unavailable": true, "unknown": true},
	"patch_status":      {"eligible": true, "no_updates": true, "blocked": true, "stale": true, "unavailable": true, "unknown": true, "decommissioned": true, "no_agent": true},
	"compliance":        {"compliant": true, "non_compliant": true, "unknown": true},
	"type":              {"agent": true, "scan_only": true, "orphaned_agent": true, "update_only": true, "conflict": true},
}

var tokenRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
var capabilityRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
var tagRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}:[A-Za-z0-9][A-Za-z0-9 _./:@+-]{0,63}$`)

func normalizeValues(raw []string, pattern *regexp.Regexp) ([]string, error) {
	if len(raw) > 50 {
		return nil, fmt.Errorf("%w: too many values", ErrInvalidFilter)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		v = strings.TrimSpace(v)
		if v == "" {
			return nil, fmt.Errorf("%w: empty value", ErrInvalidFilter)
		}
		if pattern != nil && !pattern.MatchString(v) {
			return nil, fmt.Errorf("%w: invalid value %q", ErrInvalidFilter, v)
		}
		key := strings.ToLower(v)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out, nil
}

func validateEnum(name string, values []string) ([]string, error) {
	v, err := normalizeValues(values, nil)
	if err != nil {
		return nil, err
	}
	allowed := allowedEnum[name]
	for i := range v {
		lower := strings.ToLower(v[i])
		if !allowed[lower] {
			return nil, fmt.Errorf("%w: %s has unsupported value %q", ErrInvalidFilter, name, v[i])
		}
		v[i] = lower
	}
	sort.Strings(v)
	return v, nil
}

// Normalize validates and canonicalizes a filter. It returns a copy safe to
// persist; callers must reject unknown JSON attributes before calling it.
func Normalize(f Filter) (Filter, error) {
	var err error
	if f.OSFamily, err = validateEnum("os_family", f.OSFamily); err != nil {
		return Filter{}, err
	}
	if f.Connectivity, err = validateEnum("connectivity", f.Connectivity); err != nil {
		return Filter{}, err
	}
	if f.Lifecycle, err = validateEnum("lifecycle", f.Lifecycle); err != nil {
		return Filter{}, err
	}
	if f.AssessmentStatus, err = validateEnum("assessment_status", f.AssessmentStatus); err != nil {
		return Filter{}, err
	}
	if f.Freshness, err = validateEnum("freshness", f.Freshness); err != nil {
		return Filter{}, err
	}
	if f.PatchStatus, err = validateEnum("patch_status", f.PatchStatus); err != nil {
		return Filter{}, err
	}
	if f.Compliance, err = validateEnum("compliance", f.Compliance); err != nil {
		return Filter{}, err
	}
	if f.Type, err = validateEnum("type", f.Type); err != nil {
		return Filter{}, err
	}
	if f.Arch, err = normalizeValues(f.Arch, tokenRE); err != nil {
		return Filter{}, err
	}
	if f.DistroID, err = normalizeValues(f.DistroID, tokenRE); err != nil {
		return Filter{}, err
	}
	if f.Capabilities, err = normalizeValues(f.Capabilities, capabilityRE); err != nil {
		return Filter{}, err
	}
	for i := range f.Capabilities {
		f.Capabilities[i] = strings.ToLower(f.Capabilities[i])
	}
	sort.Strings(f.Capabilities)
	if f.Tags, err = normalizeValues(f.Tags, tagRE); err != nil {
		return Filter{}, err
	}
	for i := range f.Tags {
		f.Tags[i] = strings.ToLower(f.Tags[i])
	}
	sort.Strings(f.Tags)
	f.Q = strings.TrimSpace(f.Q)
	if len(f.Q) > 100 {
		return Filter{}, fmt.Errorf("%w: q is limited to 100 characters", ErrInvalidFilter)
	}
	for _, r := range f.Q {
		if r < 0x20 && r != '\t' {
			return Filter{}, fmt.Errorf("%w: q contains control characters", ErrInvalidFilter)
		}
	}
	return f, nil
}

type Group struct {
	ID                string     `json:"id"`
	Scope             string     `json:"scope"`
	Name              string     `json:"name"`
	Description       string     `json:"description"`
	Mode              string     `json:"mode"`
	Filter            Filter     `json:"filter"`
	MemberIDs         []string   `json:"member_ids"`
	ExcludeIDs        []string   `json:"exclude_ids"`
	Revision          int        `json:"revision"`
	CreatedBy         string     `json:"created_by"`
	UpdatedBy         string     `json:"updated_by"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	ArchivedAt        *time.Time `json:"archived_at,omitempty"`
	ArchivedBy        string     `json:"archived_by,omitempty"`
	ArchivedMemberIDs []string   `json:"archived_member_ids,omitempty"`
	LastEvaluatedAt   *time.Time `json:"last_evaluated_at,omitempty"`
}

func (g Group) Archived() bool { return g.ArchivedAt != nil }

type GroupInput struct {
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	Scope            string   `json:"scope"`
	Mode             string   `json:"mode"`
	Filter           Filter   `json:"filter"`
	MemberIDs        []string `json:"member_ids"`
	ExcludeIDs       []string `json:"exclude_ids"`
	ExpectedRevision *int     `json:"expected_revision,omitempty"`
	Actor            string   `json:"-"`
}

type Revision struct {
	GroupID     string    `json:"group_id"`
	Revision    int       `json:"revision"`
	Scope       string    `json:"scope"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Mode        string    `json:"mode"`
	Filter      Filter    `json:"filter"`
	MemberIDs   []string  `json:"member_ids"`
	ExcludeIDs  []string  `json:"exclude_ids"`
	Archived    bool      `json:"archived"`
	Actor       string    `json:"actor"`
	CreatedAt   time.Time `json:"created_at"`
}

// Member is the server-side membership projection. It is intentionally built
// from canonical server state, never from client-supplied attributes.
type Member struct {
	ID               string
	Host             string
	AgentID          string
	Type             string
	OSFamily         string
	DistroID         string
	Arch             string
	OSDisplay        string
	Lifecycle        string
	Connectivity     string
	AssessmentStatus string
	Freshness        string
	PatchStatus      string
	Compliance       string
	Capabilities     []string
	Tags             []string
	Managed          bool
	HasUpdates       bool
	RebootPending    bool
	Failure          bool
	NeedsUpdates     bool
	NeedsAttention   bool
}

type Exclusion struct {
	ID     string `json:"id"`
	Host   string `json:"host,omitempty"`
	Reason string `json:"reason"`
}

type MemberResult struct {
	Members       []Member    `json:"members"`
	Total         int         `json:"total"`
	Exclusions    []Exclusion `json:"exclusions"`
	UnresolvedIDs []string    `json:"unresolved_ids"`
}

type Store struct {
	db *sql.DB
}

func New(db *sql.DB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("groups: nil database")
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS endpoint_groups (
			id TEXT PRIMARY KEY,
			scope TEXT NOT NULL DEFAULT 'global',
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			mode TEXT NOT NULL,
			filter_json TEXT NOT NULL DEFAULT '{}',
			member_ids_json TEXT NOT NULL DEFAULT '[]',
			exclude_ids_json TEXT NOT NULL DEFAULT '[]',
			revision INTEGER NOT NULL DEFAULT 1,
			created_by TEXT NOT NULL DEFAULT '',
			updated_by TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			archived_at TEXT,
			archived_by TEXT NOT NULL DEFAULT '',
			archived_member_ids_json TEXT NOT NULL DEFAULT '[]',
			last_evaluated_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS endpoint_group_revisions (
			group_id TEXT NOT NULL,
			revision INTEGER NOT NULL,
			scope TEXT NOT NULL,
			name TEXT NOT NULL,
			description TEXT NOT NULL DEFAULT '',
			mode TEXT NOT NULL,
			filter_json TEXT NOT NULL DEFAULT '{}',
			member_ids_json TEXT NOT NULL DEFAULT '[]',
			exclude_ids_json TEXT NOT NULL DEFAULT '[]',
			archived INTEGER NOT NULL DEFAULT 0,
			actor TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			PRIMARY KEY (group_id, revision)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_endpoint_groups_active_name ON endpoint_groups(archived_at, name)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return nil, err
		}
	}
	if _, err := db.Exec(`ALTER TABLE endpoint_groups ADD COLUMN archived_member_ids_json TEXT NOT NULL DEFAULT '[]'`); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
		return nil, err
	}
	return &Store{db: db}, nil
}

func normalizeIDList(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		key := strings.ToLower(id)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// NormalizeInput validates and canonicalizes group input without persisting it.
func NormalizeInput(in GroupInput) (GroupInput, error) {
	return cleanInput(in)
}

func cleanInput(in GroupInput) (GroupInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.Scope = strings.ToLower(strings.TrimSpace(in.Scope))
	if in.Scope == "" {
		in.Scope = ScopeGlobal
	}
	if in.Scope != ScopeGlobal {
		return GroupInput{}, ErrInvalidScope
	}
	if len([]rune(in.Name)) == 0 || !nameRE.MatchString(in.Name) || len(in.Name) > 120 {
		return GroupInput{}, ErrInvalidName
	}
	switch strings.ToLower(in.Name) {
	case "all endpoints", "new endpoints", "unassessed endpoints":
		return GroupInput{}, fmt.Errorf("%w: built-in group names are reserved", ErrInvalidName)
	}
	if len([]rune(in.Description)) > 500 {
		return GroupInput{}, fmt.Errorf("%w: description is limited to 500 characters", ErrInvalidFilter)
	}
	in.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
	if in.Mode != ModeStatic && in.Mode != ModeDynamic {
		return GroupInput{}, ErrInvalidMode
	}
	f, err := Normalize(in.Filter)
	if err != nil {
		return GroupInput{}, err
	}
	in.Filter = f
	in.MemberIDs = normalizeIDList(in.MemberIDs)
	in.ExcludeIDs = normalizeIDList(in.ExcludeIDs)
	if len(in.MemberIDs) > 2000 {
		return GroupInput{}, fmt.Errorf("%w: static groups are limited to 2000 endpoints", ErrInvalidFilter)
	}
	if len(in.ExcludeIDs) > 2000 {
		return GroupInput{}, fmt.Errorf("%w: exclusions are limited to 2000 endpoints", ErrInvalidFilter)
	}
	if in.Mode == ModeStatic && !in.Filter.IsEmpty() {
		return GroupInput{}, fmt.Errorf("%w: static groups cannot define dynamic filter rules", ErrInvalidRule)
	}
	if in.Mode == ModeDynamic {
		if len(in.MemberIDs) > 0 {
			return GroupInput{}, fmt.Errorf("%w: dynamic groups cannot list static member IDs", ErrInvalidRule)
		}
		if in.Filter.IsEmpty() {
			return GroupInput{}, ErrEmptyFilter
		}
	}
	return in, nil
}

func newID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "GRP-" + strings.ToUpper(hex.EncodeToString(b[:])), nil
}

func filterJSON(f Filter) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func idsJSON(ids []string) string {
	if ids == nil {
		ids = []string{}
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

func parseTime(raw string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, raw)
	return t.UTC()
}

func parseOptionalTime(raw sql.NullString) *time.Time {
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

func (s *Store) Create(ctx context.Context, in GroupInput, now time.Time) (Group, error) {
	clean, err := cleanInput(in)
	if err != nil {
		return Group{}, err
	}
	now = now.UTC()
	id, err := newID()
	if err != nil {
		return Group{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Group{}, err
	}
	defer tx.Rollback()
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM endpoint_groups WHERE lower(name)=lower(?) AND archived_at IS NULL`, clean.Name).Scan(&existing); err != nil {
		return Group{}, err
	}
	if existing > 0 {
		return Group{}, ErrNameExists
	}
	g := Group{
		ID: id, Scope: clean.Scope, Name: clean.Name, Description: clean.Description, Mode: clean.Mode,
		Filter: clean.Filter, MemberIDs: clean.MemberIDs, ExcludeIDs: clean.ExcludeIDs,
		Revision: 1, CreatedBy: clean.Actor, UpdatedBy: clean.Actor, CreatedAt: now, UpdatedAt: now,
	}
	ts := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO endpoint_groups
		(id, scope, name, description, mode, filter_json, member_ids_json, exclude_ids_json, revision, created_by, updated_by, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		g.ID, g.Scope, g.Name, g.Description, g.Mode, filterJSON(g.Filter), idsJSON(g.MemberIDs), idsJSON(g.ExcludeIDs),
		g.Revision, g.CreatedBy, g.UpdatedBy, ts, ts); err != nil {
		return Group{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO endpoint_group_revisions
		(group_id, revision, scope, name, description, mode, filter_json, member_ids_json, exclude_ids_json, archived, actor, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,0,?,?)`,
		g.ID, g.Revision, g.Scope, g.Name, g.Description, g.Mode, filterJSON(g.Filter), idsJSON(g.MemberIDs), idsJSON(g.ExcludeIDs), g.CreatedBy, ts); err != nil {
		return Group{}, err
	}
	if err := tx.Commit(); err != nil {
		return Group{}, err
	}
	return g, nil
}

const groupColumns = `id, scope, name, description, mode, filter_json, member_ids_json, exclude_ids_json,
	revision, created_by, updated_by, created_at, updated_at, archived_at, archived_by, archived_member_ids_json, last_evaluated_at`

func scanGroup(scanner interface{ Scan(...any) error }) (Group, error) {
	var g Group
	var filterRaw, membersRaw, excludesRaw, createdRaw, updatedRaw, archivedMembersRaw string
	var archivedAt, lastEval sql.NullString
	if err := scanner.Scan(&g.ID, &g.Scope, &g.Name, &g.Description, &g.Mode, &filterRaw, &membersRaw, &excludesRaw,
		&g.Revision, &g.CreatedBy, &g.UpdatedBy, &createdRaw, &updatedRaw, &archivedAt, &g.ArchivedBy, &archivedMembersRaw, &lastEval); err != nil {
		return Group{}, err
	}
	if err := json.Unmarshal([]byte(filterRaw), &g.Filter); err != nil {
		return Group{}, fmt.Errorf("groups: invalid stored filter: %w", err)
	}
	if err := json.Unmarshal([]byte(membersRaw), &g.MemberIDs); err != nil {
		return Group{}, err
	}
	if err := json.Unmarshal([]byte(excludesRaw), &g.ExcludeIDs); err != nil {
		return Group{}, err
	}
	if g.MemberIDs == nil {
		g.MemberIDs = []string{}
	}
	if g.ExcludeIDs == nil {
		g.ExcludeIDs = []string{}
	}
	if strings.TrimSpace(archivedMembersRaw) != "" {
		_ = json.Unmarshal([]byte(archivedMembersRaw), &g.ArchivedMemberIDs)
	}
	g.CreatedAt = parseTime(createdRaw)
	g.UpdatedAt = parseTime(updatedRaw)
	g.ArchivedAt = parseOptionalTime(archivedAt)
	g.LastEvaluatedAt = parseOptionalTime(lastEval)
	return g, nil
}

func (s *Store) Get(ctx context.Context, id string) (Group, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+groupColumns+` FROM endpoint_groups WHERE lower(id)=lower(?)`, strings.TrimSpace(id))
	g, err := scanGroup(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, ErrNotFound
	}
	return g, err
}

func (s *Store) List(ctx context.Context, includeArchived bool) ([]Group, error) {
	q := `SELECT ` + groupColumns + ` FROM endpoint_groups`
	if !includeArchived {
		q += ` WHERE archived_at IS NULL`
	}
	q += ` ORDER BY CASE WHEN archived_at IS NULL THEN 0 ELSE 1 END, lower(name), id`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Group{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) Update(ctx context.Context, id string, in GroupInput, now time.Time) (Group, error) {
	if strings.TrimSpace(id) == "" {
		return Group{}, ErrNotFound
	}
	clean, err := cleanInput(in)
	if err != nil {
		return Group{}, err
	}
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Group{}, err
	}
	defer tx.Rollback()
	cur, err := scanGroup(tx.QueryRowContext(ctx, `SELECT `+groupColumns+` FROM endpoint_groups WHERE lower(id)=lower(?)`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, ErrNotFound
	}
	if err != nil {
		return Group{}, err
	}
	if cur.Archived() {
		return Group{}, ErrArchived
	}
	if clean.ExpectedRevision != nil && *clean.ExpectedRevision != cur.Revision {
		return Group{}, ErrRevisionConflict
	}
	var existing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM endpoint_groups WHERE lower(name)=lower(?) AND archived_at IS NULL AND id<>?`, clean.Name, id).Scan(&existing); err != nil {
		return Group{}, err
	}
	if existing > 0 {
		return Group{}, ErrNameExists
	}
	cur.Scope, cur.Name, cur.Description, cur.Mode = clean.Scope, clean.Name, clean.Description, clean.Mode
	cur.Filter, cur.MemberIDs, cur.ExcludeIDs = clean.Filter, clean.MemberIDs, clean.ExcludeIDs
	cur.Revision++
	cur.UpdatedBy = clean.Actor
	cur.UpdatedAt = now
	ts := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `UPDATE endpoint_groups SET scope=?, name=?, description=?, mode=?, filter_json=?,
		member_ids_json=?, exclude_ids_json=?, revision=?, updated_by=?, updated_at=? WHERE lower(id)=lower(?)`,
		cur.Scope, cur.Name, cur.Description, cur.Mode, filterJSON(cur.Filter), idsJSON(cur.MemberIDs), idsJSON(cur.ExcludeIDs),
		cur.Revision, cur.UpdatedBy, ts, id); err != nil {
		return Group{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO endpoint_group_revisions
		(group_id, revision, scope, name, description, mode, filter_json, member_ids_json, exclude_ids_json, archived, actor, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,0,?,?)`,
		cur.ID, cur.Revision, cur.Scope, cur.Name, cur.Description, cur.Mode, filterJSON(cur.Filter), idsJSON(cur.MemberIDs), idsJSON(cur.ExcludeIDs), clean.Actor, ts); err != nil {
		return Group{}, err
	}
	if err := tx.Commit(); err != nil {
		return Group{}, err
	}
	return cur, nil
}

func (s *Store) Archive(ctx context.Context, id, actor string, expectedRevision *int, now time.Time) (Group, error) {
	return s.ArchiveWithMembers(ctx, id, actor, expectedRevision, now, nil)
}

// ArchiveWithMembers records a frozen member ID snapshot alongside the
// archive transition so archived dynamic groups do not silently expand as the
// fleet changes later. Passing nil keeps the historical rule behavior.
func (s *Store) ArchiveWithMembers(ctx context.Context, id, actor string, expectedRevision *int, now time.Time, frozenMemberIDs []string) (Group, error) {
	now = now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Group{}, err
	}
	defer tx.Rollback()
	cur, err := scanGroup(tx.QueryRowContext(ctx, `SELECT `+groupColumns+` FROM endpoint_groups WHERE lower(id)=lower(?)`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, ErrNotFound
	}
	if err != nil {
		return Group{}, err
	}
	if cur.Archived() {
		return cur, nil
	}
	if expectedRevision != nil && *expectedRevision != cur.Revision {
		return Group{}, ErrRevisionConflict
	}
	cur.Revision++
	cur.ArchivedAt = &now
	cur.ArchivedBy = actor
	cur.UpdatedBy = actor
	cur.UpdatedAt = now
	if frozenMemberIDs != nil {
		cur.ArchivedMemberIDs = normalizeIDList(frozenMemberIDs)
	}
	ts := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `UPDATE endpoint_groups SET revision=?, updated_by=?, updated_at=?, archived_at=?, archived_by=?, archived_member_ids_json=? WHERE lower(id)=lower(?)`,
		cur.Revision, actor, ts, ts, actor, idsJSON(cur.ArchivedMemberIDs), id); err != nil {
		return Group{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO endpoint_group_revisions
		(group_id, revision, scope, name, description, mode, filter_json, member_ids_json, exclude_ids_json, archived, actor, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,1,?,?)`,
		cur.ID, cur.Revision, cur.Scope, cur.Name, cur.Description, cur.Mode, filterJSON(cur.Filter), idsJSON(cur.MemberIDs), idsJSON(cur.ExcludeIDs), actor, ts); err != nil {
		return Group{}, err
	}
	if err := tx.Commit(); err != nil {
		return Group{}, err
	}
	return cur, nil
}

func (s *Store) Revisions(ctx context.Context, id string) ([]Revision, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT group_id, revision, scope, name, description, mode,
		filter_json, member_ids_json, exclude_ids_json, archived, actor, created_at
		FROM endpoint_group_revisions WHERE group_id=? ORDER BY revision DESC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Revision{}
	for rows.Next() {
		var r Revision
		var filterRaw, membersRaw, excludesRaw, createdRaw string
		var archived int
		if err := rows.Scan(&r.GroupID, &r.Revision, &r.Scope, &r.Name, &r.Description, &r.Mode,
			&filterRaw, &membersRaw, &excludesRaw, &archived, &r.Actor, &createdRaw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(filterRaw), &r.Filter); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(membersRaw), &r.MemberIDs)
		_ = json.Unmarshal([]byte(excludesRaw), &r.ExcludeIDs)
		if r.MemberIDs == nil {
			r.MemberIDs = []string{}
		}
		if r.ExcludeIDs == nil {
			r.ExcludeIDs = []string{}
		}
		r.Archived = archived != 0
		r.CreatedAt = parseTime(createdRaw)
		out = append(out, r)
	}
	return out, rows.Err()
}

// TouchEvaluation records when membership was last evaluated. Failures are
// deliberately returned so callers can decide whether a read should fail.
func (s *Store) TouchEvaluation(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE endpoint_groups SET last_evaluated_at=? WHERE id=?`, now.UTC().Format(time.RFC3339Nano), id)
	return err
}

func lowerSet(values []string) map[string]bool {
	out := map[string]bool{}
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			out[v] = true
		}
	}
	return out
}

func matchEnum(values []string, actual string) bool {
	if len(values) == 0 {
		return true
	}
	actual = strings.ToLower(strings.TrimSpace(actual))
	for _, v := range values {
		if strings.ToLower(v) == actual {
			return true
		}
	}
	return false
}

func matchTokenList(values []string, actual string) bool {
	if len(values) == 0 {
		return true
	}
	for _, v := range values {
		if strings.EqualFold(strings.TrimSpace(v), strings.TrimSpace(actual)) {
			return true
		}
	}
	return false
}

func boolMatch(want *bool, actual bool) bool { return want == nil || *want == actual }

func Matches(f Filter, m Member) bool {
	if !matchEnum(f.OSFamily, m.OSFamily) || !matchEnum(f.Connectivity, m.Connectivity) ||
		!matchEnum(f.Lifecycle, m.Lifecycle) || !matchEnum(f.AssessmentStatus, m.AssessmentStatus) ||
		!matchEnum(f.Freshness, m.Freshness) || !matchEnum(f.PatchStatus, m.PatchStatus) ||
		!matchEnum(f.Compliance, m.Compliance) || !matchEnum(f.Type, m.Type) {
		return false
	}
	if !matchTokenList(f.Arch, m.Arch) || !matchTokenList(f.DistroID, m.DistroID) {
		return false
	}
	if len(f.Capabilities) > 0 {
		have := lowerSet(m.Capabilities)
		for _, cap := range f.Capabilities {
			if !have[strings.ToLower(cap)] {
				return false
			}
		}
	}
	if len(f.Tags) > 0 {
		have := lowerSet(m.Tags)
		for _, tag := range f.Tags {
			if !have[strings.ToLower(tag)] {
				return false
			}
		}
	}
	if !boolMatch(f.Managed, m.Managed) || !boolMatch(f.HasUpdates, m.HasUpdates) ||
		!boolMatch(f.RebootPending, m.RebootPending) || !boolMatch(f.Failure, m.Failure) ||
		!boolMatch(f.NeedsUpdates, m.NeedsUpdates) || !boolMatch(f.NeedsAttention, m.NeedsAttention) {
		return false
	}
	if q := strings.ToLower(strings.TrimSpace(f.Q)); q != "" {
		hay := strings.ToLower(strings.Join([]string{m.ID, m.Host, m.AgentID, m.OSDisplay, m.DistroID, m.Arch}, " "))
		for _, tok := range strings.Fields(q) {
			if !strings.Contains(hay, tok) {
				return false
			}
		}
	}
	return true
}

// Evaluate resolves group membership deterministically from the canonical
// member list. Static groups match by immutable endpoint ID; dynamic groups
// evaluate their filter against server projections. Exclusions always win for
// the groups that name them. Unresolved IDs remain visible instead of silently
// disappearing.
func Evaluate(g Group, members []Member) MemberResult {
	sorted := append([]Member(nil), members...)
	sort.SliceStable(sorted, func(i, j int) bool { return strings.ToLower(sorted[i].ID) < strings.ToLower(sorted[j].ID) })
	byID := map[string]Member{}
	for _, m := range sorted {
		byID[strings.ToLower(m.ID)] = m
	}
	exclude := lowerSet(g.ExcludeIDs)
	unresolved := map[string]bool{}
	included := []Member{}
	excluded := []Exclusion{}
	seenIncluded := map[string]bool{}
	seenExcluded := map[string]bool{}
	addExcluded := func(m Member, reason string) {
		key := strings.ToLower(m.ID)
		if seenExcluded[key] || seenIncluded[key] {
			return
		}
		seenExcluded[key] = true
		excluded = append(excluded, Exclusion{ID: m.ID, Host: m.Host, Reason: reason})
	}
	if g.Mode == ModeStatic {
		for _, rawID := range g.MemberIDs {
			key := strings.ToLower(strings.TrimSpace(rawID))
			if key == "" {
				continue
			}
			m, ok := byID[key]
			if !ok {
				unresolved[rawID] = true
				continue
			}
			if exclude[key] {
				addExcluded(m, "excluded_by_group_rule")
				continue
			}
			if seenIncluded[key] {
				continue
			}
			seenIncluded[key] = true
			included = append(included, m)
		}
	} else {
		for _, m := range sorted {
			if !Matches(g.Filter, m) {
				continue
			}
			key := strings.ToLower(m.ID)
			if exclude[key] {
				addExcluded(m, "excluded_by_group_rule")
				continue
			}
			if !seenIncluded[key] {
				seenIncluded[key] = true
				included = append(included, m)
			}
		}
	}
	for _, rawID := range g.ExcludeIDs {
		key := strings.ToLower(strings.TrimSpace(rawID))
		if key == "" {
			continue
		}
		if _, ok := byID[key]; !ok {
			unresolved[rawID] = true
		} else if !seenExcluded[key] && !seenIncluded[key] {
			// The exclusion exists but did not intersect this group's base
			// membership. Keep it visible as a no-op exclusion.
			m := byID[key]
			addExcluded(m, "excluded_not_member")
		}
	}
	unresolvedList := make([]string, 0, len(unresolved))
	for id := range unresolved {
		unresolvedList = append(unresolvedList, id)
	}
	sort.Strings(unresolvedList)
	sort.Slice(excluded, func(i, j int) bool { return strings.ToLower(excluded[i].ID) < strings.ToLower(excluded[j].ID) })
	return MemberResult{Members: included, Total: len(included), Exclusions: excluded, UnresolvedIDs: unresolvedList}
}

// MembershipIDs returns lower-cased immutable endpoint IDs, deduplicated.
func MembershipIDs(res MemberResult) []string {
	out := make([]string, 0, len(res.Members))
	for _, m := range res.Members {
		out = append(out, strings.ToLower(m.ID))
	}
	sort.Strings(out)
	return out
}

func BuiltinGroups() []Group {
	return []Group{
		{ID: "all", Scope: ScopeGlobal, Name: "All endpoints", Description: "Every canonical endpoint in the fleet.", Mode: ModeDynamic, Revision: 1},
		{ID: "new", Scope: ScopeGlobal, Name: "New endpoints", Description: "Active endpoints that have not completed a report yet.", Mode: ModeDynamic,
			Filter: Filter{Lifecycle: []string{"active"}, AssessmentStatus: []string{"unassessed"}}, Revision: 1},
		{ID: "unassessed", Scope: ScopeGlobal, Name: "Unassessed endpoints", Description: "Endpoints without a fresh assessment.", Mode: ModeDynamic,
			Filter: Filter{AssessmentStatus: []string{"unassessed", "incomplete", "unknown"}}, Revision: 1},
	}
}

func IsBuiltinID(id string) bool {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "all", "new", "unassessed":
		return true
	}
	return false
}
