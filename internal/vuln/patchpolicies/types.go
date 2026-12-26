// Package patchpolicies implements reusable, versioned patch policies,
// maintenance calendars, and idempotent policy occurrences. It deliberately
// contains no command execution: policy evaluation produces immutable
// deployment preview manifests and reuses the existing patchops queue.
package patchpolicies

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	_ "time/tzdata"
)

const (
	StateDraft    = "draft"
	StateEnabled  = "enabled"
	StatePaused   = "paused"
	StateArchived = "archived"

	ApprovalManual = "manual"
	ApprovalAuto   = "auto"

	FreqDaily   = "daily"
	FreqWeekly  = "weekly"
	FreqMonthly = "monthly"

	OccurrenceEvaluating     = "evaluating"
	OccurrenceReview         = "review"
	OccurrenceQueued         = "queued"
	OccurrenceBlocked        = "blocked"
	OccurrenceHeld           = "held"
	OccurrenceSkipped        = "skipped"
	OccurrenceMissed         = "missed"
	OccurrenceWaitingRetry   = "waiting_retry"
	OccurrenceRetryScheduled = "retry_scheduled"
	OccurrenceRingRunning    = "ring_running"
	OccurrenceRingHeld       = "ring_held"
	OccurrenceRingCompleted  = "ring_completed"
)

var (
	ErrNotFound         = errors.New("patch policy not found")
	ErrNameExists       = errors.New("a patch policy with that name already exists")
	ErrRevisionConflict = errors.New("patch policy revision conflict")
	ErrInvalidState     = errors.New("patch policy state does not allow this action")
	ErrArchived         = errors.New("patch policy is archived")
	ErrInvalidPolicy    = errors.New("invalid patch policy")
	ErrAutoUnverified   = errors.New("auto approval requires server-verified lab scope")
	ErrExpired          = errors.New("patch policy approval or policy has expired")
)

var (
	nameRE  = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._:/+()-]{0,79}$`)
	labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	timeRE  = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)
	dateRE  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

type UpdateRule struct {
	Categories           []string `json:"categories,omitempty"` // os, app
	Providers            []string `json:"providers,omitempty"`
	Platforms            []string `json:"platforms,omitempty"`
	Vendors              []string `json:"vendors,omitempty"`
	Classifications      []string `json:"classifications,omitempty"`
	Severities           []string `json:"severities,omitempty"`
	KEVOnly              bool     `json:"kev_only,omitempty"`
	RequireSecurityOrCVE bool     `json:"require_security_or_cve,omitempty"`
	RequireKnownCVE      bool     `json:"require_known_cve,omitempty"`
	ExcludeUpdateIDs     []string `json:"exclude_update_ids,omitempty"`
	ExcludePackages      []string `json:"exclude_packages,omitempty"`
}

type Recurrence struct {
	Frequency  string `json:"frequency"`              // daily, weekly, monthly
	Interval   int    `json:"interval,omitempty"`     // 1..12, default 1
	Weekdays   []int  `json:"weekdays,omitempty"`     // 0=Sunday..6=Saturday
	DayOfMonth int    `json:"day_of_month,omitempty"` // 1..31, clamped to month end
	TimeOfDay  string `json:"time_of_day"`            // HH:MM local
	Timezone   string `json:"timezone"`               // IANA timezone
	StartDate  string `json:"start_date,omitempty"`   // YYYY-MM-DD local anchor
}

type Blackout struct {
	Name      string `json:"name"`
	StartDate string `json:"start_date,omitempty"`
	EndDate   string `json:"end_date,omitempty"`
	Weekdays  []int  `json:"weekdays,omitempty"`
	StartTime string `json:"start_time,omitempty"`
	EndTime   string `json:"end_time,omitempty"`
	Timezone  string `json:"timezone,omitempty"`
}

type RingStage struct {
	Name              string   `json:"name"`
	GroupIDs          []string `json:"group_ids"`
	WaitAfterMinutes  int      `json:"wait_after_minutes"`
	MinVerified       int      `json:"min_verified"`
	MinSuccessRate    float64  `json:"min_success_rate"`
	RequireNoFailures *bool    `json:"require_no_failures,omitempty"`
	RequireNoUnknown  *bool    `json:"require_no_unknown,omitempty"`
}

type RingCounts struct {
	Verified      int `json:"verified"`
	Failed        int `json:"failed"`
	PendingReboot int `json:"pending_reboot"`
	Noop          int `json:"noop"`
	Inconclusive  int `json:"inconclusive"`
	Offline       int `json:"offline"`
	Unknown       int `json:"unknown"`
	Denominator   int `json:"denominator"`
}

type RingUpdateStageState struct {
	Stage        int        `json:"stage"`
	Status       string     `json:"status"` // pending, running, promoted, held, paused, completed
	CampaignID   string     `json:"campaign_id,omitempty"`
	OperationIDs []string   `json:"operation_ids,omitempty"`
	OpenedAt     *time.Time `json:"opened_at,omitempty"`
	PromotedAt   *time.Time `json:"promoted_at,omitempty"`
	WaitUntil    *time.Time `json:"wait_until,omitempty"`
	HoldReasons  []string   `json:"hold_reasons,omitempty"`
	Counts       RingCounts `json:"counts"`
	SuccessRate  *float64   `json:"success_rate,omitempty"`
	NextAction   string     `json:"next_action,omitempty"`
}

type RingUpdateState struct {
	Key          string                 `json:"key"`
	CatalogID    string                 `json:"catalog_id"`
	Revision     string                 `json:"revision"`
	UpdateID     string                 `json:"update_id"`
	CurrentStage int                    `json:"current_stage"`
	Completed    bool                   `json:"completed"`
	Paused       bool                   `json:"paused"`
	PauseReason  string                 `json:"pause_reason,omitempty"`
	PausedBy     string                 `json:"paused_by,omitempty"`
	PausedAt     *time.Time             `json:"paused_at,omitempty"`
	ResumedBy    string                 `json:"resumed_by,omitempty"`
	ResumedAt    *time.Time             `json:"resumed_at,omitempty"`
	States       []RingUpdateStageState `json:"states"`
	HoldReasons  []string               `json:"hold_reasons,omitempty"`
}

type RolloutRingState struct {
	FrozenAt           time.Time                   `json:"frozen_at"`
	ManifestID         string                      `json:"manifest_id"`
	ManifestDigest     string                      `json:"manifest_digest"`
	Paused             bool                        `json:"paused"`
	PauseReason        string                      `json:"pause_reason,omitempty"`
	PausedBy           string                      `json:"paused_by,omitempty"`
	PausedAt           *time.Time                  `json:"paused_at,omitempty"`
	ResumedBy          string                      `json:"resumed_by,omitempty"`
	ResumedAt          *time.Time                  `json:"resumed_at,omitempty"`
	Rings              []RingStage                 `json:"rings"`
	Assignments        map[string]int              `json:"assignments"`
	Updates            map[string]*RingUpdateState `json:"updates"`
	AssignmentsByStage []int                       `json:"assignments_by_stage"`
}

type Config struct {
	GroupIDs                  []string    `json:"group_ids"`
	ExcludeGroupIDs           []string    `json:"exclude_group_ids,omitempty"`
	Update                    UpdateRule  `json:"update"`
	ReleaseDelayHours         int         `json:"release_delay_hours"`
	AllowedDispositions       []string    `json:"allowed_dispositions,omitempty"`
	SupportedTargets          []string    `json:"supported_targets"`
	ApprovalMode              string      `json:"approval_mode"`
	Recurrence                Recurrence  `json:"recurrence"`
	Blackouts                 []Blackout  `json:"blackouts,omitempty"`
	SiteCalendar              string      `json:"site_calendar,omitempty"`
	Notifications             []string    `json:"notifications,omitempty"`
	MaintenanceWindowMinutes  int         `json:"maintenance_window_minutes"`
	MissedWindowCutoffMinutes int         `json:"missed_window_cutoff_minutes"`
	OfflineRetryMinutes       int         `json:"offline_retry_minutes"`
	OfflineRetryAttempts      int         `json:"offline_retry_attempts"`
	MaxConcurrency            int         `json:"max_concurrency"`
	CanaryCount               int         `json:"canary_count"`
	StopOnFailure             bool        `json:"stop_on_failure"`
	RebootPolicy              string      `json:"reboot_policy"`
	ExpiresAt                 *time.Time  `json:"expires_at,omitempty"`
	Rings                     []RingStage `json:"rings,omitempty"`
}

func (c Config) MarshalJSON() ([]byte, error) {
	type alias Config
	return json.Marshal(alias(c))
}

var allowedTargets = map[string]bool{
	"debian:apt": true, "rhel:dnf": true, "windows:windows_update": true,
}
var allowedNotification = map[string]bool{"audit": true}
var allowedDisposition = map[string]bool{"pending": true, "approved": true}

func normalizeList(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" || seen[strings.ToLower(v)] {
			continue
		}
		seen[strings.ToLower(v)] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func normalizeFolderList(values []string) []string {
	out := normalizeList(values)
	for i := range out {
		out[i] = strings.ToLower(out[i])
	}
	sort.Strings(out)
	return out
}

func validWeekdaySet(days []int) error {
	seen := map[int]bool{}
	for _, d := range days {
		if d < 0 || d > 6 {
			return fmt.Errorf("%w: weekday must be 0 (Sunday) through 6 (Saturday)", ErrInvalidPolicy)
		}
		if seen[d] {
			return fmt.Errorf("%w: duplicate weekday", ErrInvalidPolicy)
		}
		seen[d] = true
	}
	return nil
}

func ValidateConfig(cfg Config) (Config, error) {
	cfg.GroupIDs = normalizeFolderList(cfg.GroupIDs)
	cfg.ExcludeGroupIDs = normalizeFolderList(cfg.ExcludeGroupIDs)
	if len(cfg.Rings) > 0 {
		cfg.GroupIDs = []string{}
		if len(cfg.Rings) < 2 || len(cfg.Rings) > 5 {
			return Config{}, fmt.Errorf("%w: staged rings require between 2 and 5 ordered stages", ErrInvalidPolicy)
		}
		names := map[string]bool{}
		for i := range cfg.Rings {
			r := &cfg.Rings[i]
			r.Name = strings.TrimSpace(r.Name)
			if r.Name == "" || len(r.Name) > 60 || names[strings.ToLower(r.Name)] {
				return Config{}, fmt.Errorf("%w: ring %d needs a unique readable name", ErrInvalidPolicy, i+1)
			}
			names[strings.ToLower(r.Name)] = true
			r.GroupIDs = normalizeFolderList(r.GroupIDs)
			if len(r.GroupIDs) == 0 {
				return Config{}, fmt.Errorf("%w: ring %q requires at least one endpoint group", ErrInvalidPolicy, r.Name)
			}
			if r.WaitAfterMinutes < 0 {
				r.WaitAfterMinutes = 0
			}
			if r.WaitAfterMinutes > 1440 {
				return Config{}, fmt.Errorf("%w: ring %q wait_after_minutes must be 0..1440", ErrInvalidPolicy, r.Name)
			}
			if r.MinVerified < 1 || r.MinVerified > 1000 {
				return Config{}, fmt.Errorf("%w: ring %q min_verified must be between 1 and 1000", ErrInvalidPolicy, r.Name)
			}
			if r.MinSuccessRate == 0 {
				r.MinSuccessRate = 1
			}
			if r.MinSuccessRate < 0.01 || r.MinSuccessRate > 1 {
				return Config{}, fmt.Errorf("%w: ring %q min_success_rate must be between 0.01 and 1", ErrInvalidPolicy, r.Name)
			}
			if r.RequireNoFailures == nil {
				v := true
				r.RequireNoFailures = &v
			}
			if r.RequireNoUnknown == nil {
				v := true
				r.RequireNoUnknown = &v
			}
			if i == 0 && r.WaitAfterMinutes != 0 {
				return Config{}, fmt.Errorf("%w: first ring wait_after_minutes must be 0", ErrInvalidPolicy)
			}
		}
	} else if len(cfg.GroupIDs) == 0 {
		return Config{}, fmt.Errorf("%w: policy scope requires at least one endpoint group (use builtin all explicitly for the whole fleet)", ErrInvalidPolicy)
	}
	if cfg.Update.Categories == nil {
		cfg.Update.Categories = []string{"os"}
	}
	cfg.Update.Categories = normalizeFolderList(cfg.Update.Categories)
	cfg.Update.Providers = normalizeFolderList(cfg.Update.Providers)
	cfg.Update.Platforms = normalizeFolderList(cfg.Update.Platforms)
	cfg.Update.Vendors = normalizeList(cfg.Update.Vendors)
	cfg.Update.Classifications = normalizeList(cfg.Update.Classifications)
	cfg.Update.Severities = normalizeFolderList(cfg.Update.Severities)
	cfg.Update.ExcludeUpdateIDs = normalizeList(cfg.Update.ExcludeUpdateIDs)
	cfg.Update.ExcludePackages = normalizeFolderList(cfg.Update.ExcludePackages)
	for _, cat := range cfg.Update.Categories {
		if cat != "os" && cat != "app" {
			return Config{}, fmt.Errorf("%w: update category must be os or app", ErrInvalidPolicy)
		}
	}
	for _, sev := range cfg.Update.Severities {
		switch sev {
		case "critical", "high", "medium", "low", "unknown":
		default:
			return Config{}, fmt.Errorf("%w: unsupported severity %q", ErrInvalidPolicy, sev)
		}
	}
	cfg.ReleaseDelayHours = clampNonNeg(cfg.ReleaseDelayHours)
	if cfg.ReleaseDelayHours > 24*365 {
		return Config{}, fmt.Errorf("%w: release_delay_hours must be between 0 and %d", ErrInvalidPolicy, 24*365)
	}
	if len(cfg.AllowedDispositions) == 0 {
		cfg.AllowedDispositions = []string{"pending", "approved"}
	}
	cfg.AllowedDispositions = normalizeFolderList(cfg.AllowedDispositions)
	for _, d := range cfg.AllowedDispositions {
		if !allowedDisposition[d] {
			return Config{}, fmt.Errorf("%w: allowed_dispositions may only contain pending or approved; held and declined are never auto-approved", ErrInvalidPolicy)
		}
	}
	cfg.SupportedTargets = normalizeFolderList(cfg.SupportedTargets)
	if len(cfg.SupportedTargets) == 0 {
		return Config{}, fmt.Errorf("%w: supported_targets requires at least one allowlisted adapter target", ErrInvalidPolicy)
	}
	for _, t := range cfg.SupportedTargets {
		if !allowedTargets[t] {
			return Config{}, fmt.Errorf("%w: unsupported target %q (allowed: debian:apt, rhel:dnf, windows:windows_update)", ErrInvalidPolicy, t)
		}
	}
	cfg.ApprovalMode = strings.ToLower(strings.TrimSpace(cfg.ApprovalMode))
	if cfg.ApprovalMode == "" {
		cfg.ApprovalMode = ApprovalManual
	}
	if cfg.ApprovalMode != ApprovalManual && cfg.ApprovalMode != ApprovalAuto {
		return Config{}, fmt.Errorf("%w: approval_mode must be manual or auto", ErrInvalidPolicy)
	}
	if err := validateRecurrence(&cfg.Recurrence); err != nil {
		return Config{}, err
	}
	cfg.Blackouts = append([]Blackout(nil), cfg.Blackouts...)
	if len(cfg.Blackouts) > 50 {
		return Config{}, fmt.Errorf("%w: at most 50 blackout ranges", ErrInvalidPolicy)
	}
	for i := range cfg.Blackouts {
		b := &cfg.Blackouts[i]
		b.Name = strings.TrimSpace(b.Name)
		if b.Name == "" {
			b.Name = fmt.Sprintf("Blackout %d", i+1)
		}
		if len(b.Name) > 80 {
			return Config{}, fmt.Errorf("%w: blackout name is limited to 80 characters", ErrInvalidPolicy)
		}
		if b.Timezone == "" {
			b.Timezone = cfg.Recurrence.Timezone
		}
		if _, err := time.LoadLocation(b.Timezone); err != nil {
			return Config{}, fmt.Errorf("%w: blackout %q has invalid timezone", ErrInvalidPolicy, b.Name)
		}
		b.Timezone = strings.TrimSpace(b.Timezone)
		hasDate := b.StartDate != "" || b.EndDate != ""
		hasWindow := len(b.Weekdays) > 0 || b.StartTime != "" || b.EndTime != ""
		if hasDate && hasWindow {
			return Config{}, fmt.Errorf("%w: blackout %q cannot mix date-range and weekly time-window rules", ErrInvalidPolicy, b.Name)
		}
		if !hasDate && !hasWindow {
			return Config{}, fmt.Errorf("%w: blackout %q requires a date range or weekly time window", ErrInvalidPolicy, b.Name)
		}
		if hasDate {
			if !dateRE.MatchString(b.StartDate) || !dateRE.MatchString(b.EndDate) {
				return Config{}, fmt.Errorf("%w: blackout %q needs valid start_date and end_date (YYYY-MM-DD)", ErrInvalidPolicy, b.Name)
			}
			st, err1 := time.ParseInLocation("2006-01-02", b.StartDate, time.UTC)
			et, err2 := time.ParseInLocation("2006-01-02", b.EndDate, time.UTC)
			if err1 != nil || err2 != nil || et.Before(st) {
				return Config{}, fmt.Errorf("%w: blackout %q date range is invalid", ErrInvalidPolicy, b.Name)
			}
		} else {
			if err := validWeekdaySet(b.Weekdays); err != nil {
				return Config{}, fmt.Errorf("%w: blackout %q: %v", ErrInvalidPolicy, b.Name, err)
			}
			if !timeRE.MatchString(b.StartTime) || !timeRE.MatchString(b.EndTime) {
				return Config{}, fmt.Errorf("%w: blackout %q needs HH:MM start_time and end_time", ErrInvalidPolicy, b.Name)
			}
			if b.StartTime == b.EndTime {
				return Config{}, fmt.Errorf("%w: blackout %q start_time and end_time must differ (use date range for full-day blackout)", ErrInvalidPolicy, b.Name)
			}
		}
		cfg.Blackouts[i] = *b
	}
	cfg.SiteCalendar = strings.TrimSpace(cfg.SiteCalendar)
	if cfg.SiteCalendar != "" && (!labelRE.MatchString(cfg.SiteCalendar) || len(cfg.SiteCalendar) > 64) {
		return Config{}, fmt.Errorf("%w: site_calendar must be a short calendar label", ErrInvalidPolicy)
	}
	if len(cfg.Notifications) == 0 {
		cfg.Notifications = []string{"audit"}
	}
	cfg.Notifications = normalizeFolderList(cfg.Notifications)
	for _, n := range cfg.Notifications {
		if !allowedNotification[n] {
			return Config{}, fmt.Errorf("%w: unsupported notification channel %q (approved channel: audit)", ErrInvalidPolicy, n)
		}
	}
	if cfg.MaintenanceWindowMinutes < 5 || cfg.MaintenanceWindowMinutes > 1440 {
		return Config{}, fmt.Errorf("%w: maintenance_window_minutes must be between 5 and 1440", ErrInvalidPolicy)
	}
	if cfg.MissedWindowCutoffMinutes < 0 || cfg.MissedWindowCutoffMinutes > 1440 {
		return Config{}, fmt.Errorf("%w: missed_window_cutoff_minutes must be between 0 and 1440", ErrInvalidPolicy)
	}
	if cfg.OfflineRetryMinutes < 0 || cfg.OfflineRetryMinutes > cfg.MaintenanceWindowMinutes {
		return Config{}, fmt.Errorf("%w: offline_retry_minutes must be between 0 and the maintenance window", ErrInvalidPolicy)
	}
	if cfg.OfflineRetryAttempts < 0 || cfg.OfflineRetryAttempts > 5 {
		return Config{}, fmt.Errorf("%w: offline_retry_attempts must be between 0 and 5", ErrInvalidPolicy)
	}
	if cfg.MaxConcurrency < 1 || cfg.MaxConcurrency > 100 {
		return Config{}, fmt.Errorf("%w: max_concurrency must be between 1 and 100", ErrInvalidPolicy)
	}
	if cfg.CanaryCount < 0 || cfg.CanaryCount > 100 {
		return Config{}, fmt.Errorf("%w: canary_count must be between 0 and 100", ErrInvalidPolicy)
	}
	cfg.RebootPolicy = strings.ToLower(strings.TrimSpace(cfg.RebootPolicy))
	if cfg.RebootPolicy == "" {
		cfg.RebootPolicy = "manual"
	}
	switch cfg.RebootPolicy {
	case "manual", "defer", "automatic":
	default:
		return Config{}, fmt.Errorf("%w: reboot_policy must be manual, defer or automatic", ErrInvalidPolicy)
	}
	if cfg.ExpiresAt != nil {
		e := cfg.ExpiresAt.UTC()
		cfg.ExpiresAt = &e
	}
	if cfg.ApprovalMode == ApprovalAuto {
		// Auto policy must explicitly constrain itself to adapter targets and may
		// never opt into held/declined decisions.
		for _, d := range cfg.AllowedDispositions {
			if d == "held" || d == "declined" {
				return Config{}, fmt.Errorf("%w: auto policies cannot approve held or declined updates", ErrInvalidPolicy)
			}
		}
	}
	return cfg, nil
}

func clampNonNeg(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func validateRecurrence(r *Recurrence) error {
	r.Frequency = strings.ToLower(strings.TrimSpace(r.Frequency))
	if r.Frequency != FreqDaily && r.Frequency != FreqWeekly && r.Frequency != FreqMonthly {
		return fmt.Errorf("%w: recurrence frequency must be daily, weekly or monthly", ErrInvalidPolicy)
	}
	if r.Interval == 0 {
		r.Interval = 1
	}
	if r.Interval < 1 || r.Interval > 12 {
		return fmt.Errorf("%w: recurrence interval must be between 1 and 12", ErrInvalidPolicy)
	}
	r.Timezone = strings.TrimSpace(r.Timezone)
	if r.Timezone == "" {
		return fmt.Errorf("%w: recurrence timezone must be an IANA timezone", ErrInvalidPolicy)
	}
	if _, err := time.LoadLocation(r.Timezone); err != nil {
		return fmt.Errorf("%w: unknown IANA timezone %q", ErrInvalidPolicy, r.Timezone)
	}
	if !timeRE.MatchString(r.TimeOfDay) {
		return fmt.Errorf("%w: recurrence time_of_day must be HH:MM", ErrInvalidPolicy)
	}
	if r.StartDate != "" {
		if !dateRE.MatchString(r.StartDate) {
			return fmt.Errorf("%w: recurrence start_date must be YYYY-MM-DD", ErrInvalidPolicy)
		}
		if _, err := time.ParseInLocation("2006-01-02", r.StartDate, time.UTC); err != nil {
			return fmt.Errorf("%w: recurrence start_date is not a real date", ErrInvalidPolicy)
		}
	}
	switch r.Frequency {
	case FreqDaily:
		r.Weekdays = nil
		r.DayOfMonth = 0
		if r.Interval > 1 && r.StartDate == "" {
			return fmt.Errorf("%w: daily interval greater than 1 requires start_date", ErrInvalidPolicy)
		}
	case FreqWeekly:
		r.DayOfMonth = 0
		r.Weekdays = normalizeInts(r.Weekdays)
		if len(r.Weekdays) == 0 {
			return fmt.Errorf("%w: weekly recurrence requires at least one weekday", ErrInvalidPolicy)
		}
		if err := validWeekdaySet(r.Weekdays); err != nil {
			return err
		}
		if r.Interval > 1 && r.StartDate == "" {
			return fmt.Errorf("%w: weekly interval greater than 1 requires start_date", ErrInvalidPolicy)
		}
	case FreqMonthly:
		r.Weekdays = nil
		if r.DayOfMonth < 1 || r.DayOfMonth > 31 {
			return fmt.Errorf("%w: monthly recurrence day_of_month must be between 1 and 31", ErrInvalidPolicy)
		}
		if r.Interval > 1 && r.StartDate == "" {
			return fmt.Errorf("%w: monthly interval greater than 1 requires start_date", ErrInvalidPolicy)
		}
	}
	return nil
}

func normalizeInts(days []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(days))
	for _, d := range days {
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	sort.Ints(out)
	return out
}

type Template struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Config      Config `json:"config"`
}

// Templates returns safe draft-only starting points. None of them enables
// automatic approval or unattended execution by default.
func Templates() []Template {
	manual := func(cfg Config) Config {
		cfg.ApprovalMode = ApprovalManual
		cfg.RebootPolicy = "manual"
		cfg.StopOnFailure = true
		cfg.OfflineRetryMinutes = 0
		cfg.OfflineRetryAttempts = 0
		cfg.Notifications = []string{"audit"}
		cfg.AllowedDispositions = []string{"pending", "approved"}
		cfg.SupportedTargets = []string{"debian:apt", "rhel:dnf", "windows:windows_update"}
		return cfg
	}
	critical := manual(Config{
		GroupIDs:                 []string{"all"},
		Update:                   UpdateRule{Categories: []string{"os"}, Severities: []string{"critical", "high"}, RequireSecurityOrCVE: true},
		Recurrence:               Recurrence{Frequency: FreqDaily, TimeOfDay: "02:00", Timezone: "UTC", Interval: 1},
		MaintenanceWindowMinutes: 60, MissedWindowCutoffMinutes: 15, MaxConcurrency: 1, CanaryCount: 1, SiteCalendar: "site-default",
	})
	weekly := manual(Config{
		GroupIDs:                 []string{"all"},
		Update:                   UpdateRule{Categories: []string{"os", "app"}},
		Recurrence:               Recurrence{Frequency: FreqWeekly, Weekdays: []int{1}, TimeOfDay: "03:00", Timezone: "UTC", Interval: 1},
		MaintenanceWindowMinutes: 60, MissedWindowCutoffMinutes: 15, MaxConcurrency: 1, CanaryCount: 1, SiteCalendar: "site-default",
	})
	monthly := manual(Config{
		GroupIDs:                 []string{"all"},
		Update:                   UpdateRule{Categories: []string{"os"}},
		Recurrence:               Recurrence{Frequency: FreqMonthly, DayOfMonth: 1, TimeOfDay: "02:00", Timezone: "UTC", Interval: 1},
		MaintenanceWindowMinutes: 120, MissedWindowCutoffMinutes: 30, MaxConcurrency: 1, CanaryCount: 1, SiteCalendar: "site-default",
	})
	staged := manual(Config{
		Update:                   UpdateRule{Categories: []string{"os"}, Severities: []string{"critical", "high"}, RequireSecurityOrCVE: true},
		Recurrence:               Recurrence{Frequency: FreqDaily, TimeOfDay: "02:00", Timezone: "UTC", Interval: 1},
		MaintenanceWindowMinutes: 120, MissedWindowCutoffMinutes: 15, MaxConcurrency: 1, CanaryCount: 1, SiteCalendar: "site-default",
		Rings: []RingStage{
			{Name: "Pilot", GroupIDs: []string{"pilot"}, WaitAfterMinutes: 0, MinVerified: 2, MinSuccessRate: 1},
			{Name: "Early", GroupIDs: []string{"early"}, WaitAfterMinutes: 30, MinVerified: 2, MinSuccessRate: 1},
			{Name: "Broad", GroupIDs: []string{"broad"}, WaitAfterMinutes: 60, MinVerified: 2, MinSuccessRate: 1},
		},
	})
	return []Template{
		{Key: "critical-security", Name: "Critical security", Description: "Daily critical/high security update review; manual approval, manual reboot.", Config: critical},
		{Key: "weekly-workstations", Name: "Weekly workstations", Description: "Weekly workstation review window; manual approval, manual reboot.", Config: weekly},
		{Key: "monthly-servers", Name: "Monthly servers", Description: "Monthly server maintenance review window; manual approval, manual reboot.", Config: monthly},
		{Key: "staged-rollout", Name: "Staged rollout rings (pilot / early / broad)", Description: "Draft-only ordered Pilot/Early/Broad ring configuration. Replace placeholder groups with real endpoint groups and switch approval mode to automatic after verified lab scope is recorded; never activates automatically.", Config: staged},
	}
}
