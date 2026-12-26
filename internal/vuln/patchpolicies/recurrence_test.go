package patchpolicies

import (
	"testing"
	"time"
)

func basePolicyConfig() Config {
	return Config{
		GroupIDs: []string{"all"}, Update: UpdateRule{Categories: []string{"os"}},
		SupportedTargets: []string{"debian:apt"}, ApprovalMode: ApprovalManual,
		Recurrence:               Recurrence{Frequency: FreqDaily, TimeOfDay: "02:30", Timezone: "America/New_York"},
		MaintenanceWindowMinutes: 60, MissedWindowCutoffMinutes: 15, MaxConcurrency: 1, CanaryCount: 1,
		StopOnFailure: true, RebootPolicy: "manual",
	}
}

func TestRecurrenceDSTSpringForwardAndFallBackHandling(t *testing.T) {
	cfg, err := ValidateConfig(basePolicyConfig())
	if err != nil {
		t.Fatal(err)
	}
	// 2026-03-08 02:30 America/New_York does not exist. Fixed rule: first valid
	// local minute at/after nominal time (03:00 EDT = 07:00 UTC).
	springAfter := time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC)
	start, err := NextOccurrenceAfter(cfg, springAfter)
	if err != nil {
		t.Fatal(err)
	}
	if start.Format(time.RFC3339) != "2026-03-08T07:00:00Z" {
		t.Fatalf("spring-forward occurrence = %s want 2026-03-08T07:00:00Z", start.Format(time.RFC3339))
	}
	loc, _ := time.LoadLocation("America/New_York")
	if got := start.In(loc).Format("15:04"); got != "03:00" {
		t.Fatalf("spring-forward local = %s", got)
	}
	preview, err := PreviewOccurrences(cfg, springAfter, 1)
	if err != nil || len(preview) != 1 || !preview[0].NonexistentTimeAdjusted {
		t.Fatalf("spring preview = %+v err=%v", preview, err)
	}
	_, end := OccurrenceWindow(cfg, start)
	if end.Sub(start) != time.Hour {
		t.Fatalf("elapsed window = %s", end.Sub(start))
	}

	// 2026-11-01 01:30 America/New_York is ambiguous. Fixed rule: earlier
	// occurrence (EDT, 05:30 UTC), never the repeated EST instant (06:30 UTC).
	fallCfg := cfg
	fallCfg.Recurrence.TimeOfDay = "01:30"
	fallCfg, err = ValidateConfig(fallCfg)
	if err != nil {
		t.Fatal(err)
	}
	fallAfter := time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)
	fall, err := NextOccurrenceAfter(fallCfg, fallAfter)
	if err != nil {
		t.Fatal(err)
	}
	if fall.Format(time.RFC3339) != "2026-11-01T05:30:00Z" {
		t.Fatalf("fall-back occurrence = %s want 2026-11-01T05:30:00Z", fall.Format(time.RFC3339))
	}
	// Duration is elapsed minutes: 01:30 EDT + 60m ends 01:30 EST (06:30 UTC).
	_, fallEnd := OccurrenceWindow(fallCfg, fall)
	if fallEnd.Format(time.RFC3339) != "2026-11-01T06:30:00Z" {
		t.Fatalf("fall-back end = %s", fallEnd.Format(time.RFC3339))
	}
	if got := fall.In(loc).Format("15:04"); got != "01:30" {
		t.Fatalf("fall-back local = %s", got)
	}
}

func TestRecurrenceWeeklyMonthlyClampingAndBlackouts(t *testing.T) {
	weeklyCfg := basePolicyConfig()
	weeklyCfg.Recurrence = Recurrence{Frequency: FreqWeekly, Weekdays: []int{1}, TimeOfDay: "09:00", Timezone: "Asia/Tokyo", Interval: 1}
	weeklyCfg.MaintenanceWindowMinutes = 120
	cfg, err := ValidateConfig(weeklyCfg)
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC) // Sunday UTC; Monday 09:00 JST is 00:00 UTC
	next, err := NextOccurrenceAfter(cfg, from)
	if err != nil {
		t.Fatal(err)
	}
	if next.Format(time.RFC3339) != "2026-03-02T00:00:00Z" {
		t.Fatalf("weekly occurrence = %s", next.Format(time.RFC3339))
	}

	monthlyCfg := basePolicyConfig()
	monthlyCfg.Recurrence = Recurrence{Frequency: FreqMonthly, DayOfMonth: 31, TimeOfDay: "02:00", Timezone: "UTC", Interval: 1}
	mcfg, err := ValidateConfig(monthlyCfg)
	if err != nil {
		t.Fatal(err)
	}
	// February 2026 has 28 days: day 31 clamps to the last day of month.
	mNext, err := NextOccurrenceAfter(mcfg, time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || mNext.Format(time.RFC3339) != "2026-02-28T02:00:00Z" {
		t.Fatalf("monthly clamp = %v err=%v", mNext, err)
	}
	mNext2, err := NextOccurrenceAfter(mcfg, mNext)
	if err != nil || mNext2.Format(time.RFC3339) != "2026-03-31T02:00:00Z" {
		t.Fatalf("monthly next = %v err=%v", mNext2, err)
	}

	blackoutCfg := basePolicyConfig()
	blackoutCfg.Recurrence = Recurrence{Frequency: FreqDaily, TimeOfDay: "02:00", Timezone: "UTC"}
	blackoutCfg.Blackouts = []Blackout{
		{Name: "Month-end freeze", StartDate: "2026-03-01", EndDate: "2026-03-01", Timezone: "UTC"},
		{Name: "Nightly window", Weekdays: []int{1}, StartTime: "23:00", EndTime: "03:00", Timezone: "UTC"},
	}
	bcfg, err := ValidateConfig(blackoutCfg)
	if err != nil {
		t.Fatal(err)
	}
	// 2026-03-01 is Sunday: date blackout. 2026-03-02 Monday allowed.
	previews, err := PreviewOccurrences(bcfg, time.Date(2026, 2, 28, 3, 0, 0, 0, time.UTC), 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(previews) != 3 || !previews[0].Blackout || previews[0].UTCStart != "2026-03-01T02:00:00Z" || previews[0].BlackoutReasons[0] != "Month-end freeze" {
		t.Fatalf("blackout preview = %+v", previews)
	}
	if previews[1].Blackout || previews[1].UTCStart != "2026-03-02T02:00:00Z" {
		t.Fatalf("allowed preview = %+v", previews[1])
	}
	// Tuesday 2026-03-03 02:00 overlaps Monday-overnight window 23:00-03:00.
	if !previews[2].Blackout || previews[2].BlackoutReasons[0] != "Nightly window" {
		t.Fatalf("overnight blackout = %+v", previews[2])
	}
	nextDispatch, err := NextDispatchableOccurrence(bcfg, time.Date(2026, 2, 28, 3, 0, 0, 0, time.UTC))
	if err != nil || nextDispatch == nil || nextDispatch.Format(time.RFC3339) != "2026-03-02T02:00:00Z" {
		t.Fatalf("next dispatchable = %v err=%v", nextDispatch, err)
	}
}

func TestConfigValidationAndTemplates(t *testing.T) {
	bad := []Config{
		func() Config { c := basePolicyConfig(); c.GroupIDs = nil; return c }(),
		func() Config { c := basePolicyConfig(); c.SupportedTargets = []string{"shell"}; return c }(),
		func() Config { c := basePolicyConfig(); c.Recurrence.Timezone = "Mars/Olympus"; return c }(),
		func() Config { c := basePolicyConfig(); c.Recurrence.TimeOfDay = "25:99"; return c }(),
		func() Config {
			c := basePolicyConfig()
			c.ApprovalMode = ApprovalAuto
			c.SupportedTargets = []string{"debian:apt"}
			c.AllowedDispositions = []string{"held"}
			return c
		}(),
		func() Config { c := basePolicyConfig(); c.Notifications = []string{"email-anywhere"}; return c }(),
		func() Config {
			c := basePolicyConfig()
			c.Blackouts = []Blackout{{Name: "bad", StartDate: "2026-01-01"}}
			return c
		}(),
		func() Config {
			c := basePolicyConfig()
			c.Recurrence = Recurrence{Frequency: FreqMonthly, DayOfMonth: 0, TimeOfDay: "02:00", Timezone: "UTC"}
			return c
		}(),
	}
	for i, cfg := range bad {
		if _, err := ValidateConfig(cfg); err == nil {
			t.Fatalf("invalid config %d accepted", i)
		}
	}
	for _, tpl := range Templates() {
		cfg, err := ValidateConfig(tpl.Config)
		if err != nil {
			t.Fatalf("template %s invalid: %v", tpl.Key, err)
		}
		if cfg.ApprovalMode != ApprovalManual || cfg.RebootPolicy != "manual" || cfg.OfflineRetryMinutes != 0 {
			t.Fatalf("template %s unsafe defaults: %+v", tpl.Key, cfg)
		}
	}
}
