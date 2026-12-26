package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestParseWindowsUpdateRawFixtureStatesIdentityAndMultipleKBs(t *testing.T) {
	raw := []byte(`{
	  "status":"ok","source":"wsus:https://wsus.lab.local","collected_at":"2026-12-25T12:00:00Z",
	  "hidden_updates":["Hidden Security Update"],
	  "updates":[
	    {"title":"Cumulative Update","kb_ids":["5068861","5068862"],"msrc_severity":"High","classifications":["Security Updates"],
	     "reboot_behavior":"1","update_id":"11111111-2222-3333-4444-555555555555","revision_number":2,
	     "hidden":false,"superseded":false,"installed":false,"release_date":"2026-12-10T00:00:00Z","applicable":true},
	    {"title":"Cumulative Update","kb_ids":["5068861"],"msrc_severity":"High","classifications":["Security Updates"],
	     "reboot_behavior":"1","update_id":"11111111-2222-3333-4444-555555555555","revision_number":1,
	     "hidden":false,"superseded":true,"installed":false,"release_date":"2026-11-10T00:00:00Z","applicable":true},
	    {"title":"Hidden Security Update","kb_ids":["5070000"],"msrc_severity":"","classifications":["Updates"],
	     "reboot_behavior":"2","update_id":"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE","revision_number":1,
	     "hidden":true,"superseded":false,"installed":false,"applicable":true},
	    {"title":"Feature Update","kb_ids":[],"msrc_severity":"","classifications":["Feature Packs"],
	     "reboot_behavior":"0","update_id":"99999999-2222-3333-4444-555555555555","revision_number":1,
	     "hidden":false,"superseded":false,"installed":false,"applicable":true}
	  ]
	}`)
	updates, hidden, source, collected, err := parseWindowsUpdateRaw(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(updates) != 4 || len(hidden) != 1 || source != "wsus:https://wsus.lab.local" || collected.Format(time.RFC3339) != "2026-12-25T12:00:00Z" {
		t.Fatalf("parsed = updates=%d hidden=%v source=%q collected=%v", len(updates), hidden, source, collected)
	}
	if len(updates[0].KBs) != 2 || updates[0].KBs[0] != "KB5068861" || updates[0].KBs[1] != "KB5068862" {
		t.Fatalf("multiple KBs lost: %+v", updates[0].KBs)
	}
	if updates[0].State != model.UpdateStateOffered || !updates[0].Applicable || updates[0].UpdateID != "11111111-2222-3333-4444-555555555555" || updates[0].RevisionNumber != 2 || updates[0].SourceKind != "live_wua" {
		t.Fatalf("offered update = %+v", updates[0])
	}
	if updates[1].State != model.UpdateStateSuperseded || updates[1].Applicable {
		t.Fatalf("superseded update = %+v", updates[1])
	}
	if updates[2].State != model.UpdateStateHidden || !updates[2].IsHidden || updates[2].Applicable {
		t.Fatalf("hidden update = %+v", updates[2])
	}
	// No severity evidence stays unknown in normalized candidate snapshots.
	ws := model.WindowsState{
		Product: "Windows 11 Pro", Build: "10.0.22631.5000", Architecture: "AMD64",
		UpdateSource: "wsus:https://wsus.lab.local", LiveWUAOK: true, WUAStatus: "ok",
		UpdateCollectedAt: &collected, ObservedUpdates: updates,
	}
	// Old legacy shape is preserved: only offered updates become MissingUpdates.
	for _, u := range updates {
		u.Product, u.Build, u.Architecture = ws.Product, ws.Build, ws.Architecture
		if u.State == model.UpdateStateOffered {
			ws.MissingUpdates = append(ws.MissingUpdates, u)
		}
	}
	if len(ws.MissingUpdates) != 2 { // offered cumulative + feature update
		t.Fatalf("missing updates = %d, want offered-only", len(ws.MissingUpdates))
	}
	snaps := UpdateSnapshotsFromWindowsState(ws, collected)
	if len(snaps) != 1 || snaps[0].Status != model.UpdateSourceFreshComplete || snaps[0].SourceKind != "live_wua" || snaps[0].Source != "wsus:https://wsus.lab.local" {
		t.Fatalf("live snapshot = %+v", snaps)
	}
	if snaps[0].Product != "Windows 11 Pro" || snaps[0].Build != "10.0.22631.5000" || snaps[0].Architecture != "AMD64" {
		t.Fatalf("snapshot applicability context = %+v", snaps[0])
	}
	var sawHidden, sawSuperseded, sawNoKBFeature bool
	for _, c := range snaps[0].Candidates {
		if c.State == model.UpdateStateHidden {
			sawHidden = true
			if c.Severity != "unknown" || c.ExpectedRestart != true {
				t.Fatalf("hidden candidate severity/restart = %+v", c)
			}
		}
		if c.State == model.UpdateStateSuperseded {
			sawSuperseded = true
		}
		if c.Title == "Feature Update" && len(c.KBs) == 0 && c.Severity == "unknown" && len(c.CVEs) == 0 {
			sawNoKBFeature = true
		}
		if c.UpdateID == "11111111-2222-3333-4444-555555555555" && c.RevisionNumber == 2 && len(c.KBs) != 2 {
			t.Fatalf("candidate KBs = %+v", c.KBs)
		}
		// Live WUA updates have no target build metadata. The installed build
		// must never be copied into TargetBuild or the planner rejects a real
		// offered cumulative update as already installed.
		if c.TargetBuild != "" {
			t.Fatalf("live WUA candidate invented target build %q: %+v", c.TargetBuild, c)
		}
		if c.KB == "KB5068861" && c.Build != ws.Build {
			t.Fatalf("candidate installed-build context = %q, want %q", c.Build, ws.Build)
		}
	}
	if !sawHidden || !sawSuperseded || !sawNoKBFeature {
		t.Fatalf("states missing: hidden=%v superseded=%v noKBFeature=%v", sawHidden, sawSuperseded, sawNoKBFeature)
	}
}

func TestWindowsUpdateSnapshotsDistinguishLiveZeroUnavailableAndOfflineCatalog(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	zero := model.WindowsState{Product: "Windows 11 Pro", Build: "10.0.22631.5000", Architecture: "AMD64", LiveWUAOK: true, WUAStatus: "ok", UpdateSource: "windows_update", ObservedUpdates: []model.WindowsUpdate{}}
	snaps := UpdateSnapshotsFromWindowsState(zero, now)
	if len(snaps) != 1 || snaps[0].Status != model.UpdateSourceFreshComplete || len(snaps[0].Candidates) != 0 {
		t.Fatalf("complete zero snapshot = %+v", snaps)
	}
	unavailable := model.WindowsState{Product: "Windows 11 Pro", Build: "10.0.22631.5000", WUAStatus: "unavailable: service stopped", UpdateSourceKind: "unavailable"}
	snaps = UpdateSnapshotsFromWindowsState(unavailable, now)
	if len(snaps) != 1 || snaps[0].Status != model.UpdateSourceUnreachable || snaps[0].Freshness != "unavailable" || !strings.Contains(snaps[0].Reason, "service stopped") {
		t.Fatalf("unavailable snapshot = %+v", snaps)
	}
	// Offline catalog with live unavailable: separate offline snapshot marked
	// stale (never deployable as an online target) plus unavailable live source.
	dir := t.TempDir()
	catalog := filepath.Join(dir, "wsusscn2.xml")
	xml := `<catalog><update><title>Offline KB5068865</title><kb>5068865</kb><msrcseverity>High</msrcseverity><classification>Security Updates</classification><rebootbehavior>1</rebootbehavior><isApplicable>true</isApplicable><isInstalled>false</isInstalled></update></catalog>`
	if err := os.WriteFile(catalog, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	offlineState := unavailable
	if _, err := ApplyOfflineCatalog(&offlineState, catalog); err != nil {
		t.Fatal(err)
	}
	snaps = UpdateSnapshotsFromWindowsState(offlineState, now)
	var sawUnavailable, sawOffline bool
	for _, s := range snaps {
		if s.Status == model.UpdateSourceUnreachable && s.SourceKind == "unavailable" {
			sawUnavailable = true
		}
		if s.Source == "offline_catalog" {
			sawOffline = true
			if s.Status != model.UpdateSourceStale || s.SourceKind != "offline_catalog" || s.Freshness != "stale" {
				t.Fatalf("offline snapshot = %+v", s)
			}
			if len(s.Candidates) != 1 || s.Candidates[0].Source != "offline_catalog" || s.Candidates[0].KB != "KB5068865" {
				t.Fatalf("offline candidates = %+v", s.Candidates)
			}
		}
	}
	if !sawUnavailable || !sawOffline {
		t.Fatalf("snapshots missing live unavailable/offline distinction: %+v", snaps)
	}
}

func TestCollectUpdateSnapshotsUsesReadOnlyCollectorSeam(t *testing.T) {
	if strings.Contains(windowsUpdateScript, "Download()") || strings.Contains(windowsUpdateScript, ".Install()") {
		t.Fatal("windowsUpdateScript became mutating")
	}
	stateJSON := `{"product":"Windows 11 Pro","display":"23H2","build":"22631","major":10,"minor":0,"ubr":5000,"update_source":"wsus:https://wsus.lab.local","architecture":"AMD64","installed_kbs":[],"pending_reboot":[]}`
	wuaJSON := `{"status":"ok","source":"wsus:https://wsus.lab.local","collected_at":"2026-12-25T12:00:00Z","hidden_updates":[],"updates":[{"title":"Cumulative Update","kb_ids":["5068865"],"msrc_severity":"High","classifications":["Security Updates"],"reboot_behavior":"1","update_id":"11111111-2222-3333-4444-555555555555","revision_number":2,"release_date":"2026-12-10T00:00:00Z","applicable":true}]}`
	var scripts []string
	collector := &WindowsStateCollector{Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
		script := strings.Join(args, " ")
		scripts = append(scripts, script)
		switch {
		case strings.Contains(script, "CreateUpdateSearcher"):
			return []byte(wuaJSON), nil
		case strings.Contains(script, "CurrentBuildNumber"):
			return []byte(stateJSON), nil
		default:
			return nil, errors.New("unexpected script")
		}
	}}
	snaps, err := collector.CollectUpdateSnapshots(context.Background(), Options{})
	if err != nil {
		t.Fatalf("CollectUpdateSnapshots: %v", err)
	}
	if len(snaps) != 1 || snaps[0].Status != model.UpdateSourceFreshComplete || snaps[0].SourceKind != "live_wua" {
		t.Fatalf("snapshots = %+v", snaps)
	}
	if snaps[0].Product != "Windows 11 Pro" {
		t.Fatalf("product = %q", snaps[0].Product)
	}
	if len(snaps[0].Candidates) != 1 || snaps[0].Candidates[0].UpdateID != "11111111-2222-3333-4444-555555555555" || snaps[0].Candidates[0].RevisionNumber != 2 || snaps[0].Candidates[0].Product != "Windows 11 Pro" {
		t.Fatalf("candidate = %+v", snaps[0].Candidates)
	}
	if len(scripts) != 2 {
		t.Fatalf("collector scripts = %d, want state+WUA only", len(scripts))
	}
	for _, s := range scripts {
		for _, forbidden := range []string{"Download()", ".Install()", "Hide()", "wuauclt"} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("read-only collector used forbidden call %q", forbidden)
			}
		}
	}

	// Unavailable WUA fixture yields unreachable snapshot, never clean zero.
	collector.Exec = func(_ context.Context, name string, args ...string) ([]byte, error) {
		script := strings.Join(args, " ")
		if strings.Contains(script, "CreateUpdateSearcher") {
			return []byte(`{"status":"unavailable","error":"0x8024401c","source":"windows_update","collected_at":"2026-12-25T12:00:00Z"}`), nil
		}
		return []byte(stateJSON), nil
	}
	snaps, err = collector.CollectUpdateSnapshots(context.Background(), Options{})
	if err == nil || len(snaps) != 1 || snaps[0].Status != model.UpdateSourceUnreachable || strings.Contains(snaps[0].Reason, "ok") {
		t.Fatalf("unavailable result snaps=%+v err=%v", snaps, err)
	}
	// Context timeout is surfaced as typed error rather than zero updates.
	collector.Exec = func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		return nil, context.DeadlineExceeded
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if _, err := collector.CollectUpdateSnapshots(ctx, Options{}); err == nil {
		t.Fatal("expected timeout/unavailable error")
	}
}
