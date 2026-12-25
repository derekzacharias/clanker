package patchops

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestCampaignListPageOverOneHundredWithCursorAndCounts(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "patchops.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	const total = 125
	for i := 0; i < total; i++ {
		// Five campaigns share each timestamp to exercise deterministic id ties.
		created := base.Add(time.Duration(i/5) * time.Minute).Format(time.RFC3339)
		state := CampaignApproved
		if i%10 == 0 {
			state = CampaignCompleted
		}
		if _, err := db.Exec(`INSERT INTO patch_campaigns
			(id, name, state, created_by, created_at, updated_at, window_start, window_end,
			 max_concurrency, canary_count, reboot_policy, stop_on_failure, note)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			fmt.Sprintf("CAMP-%03d", i), fmt.Sprintf("campaign-%03d", i), state, "tester",
			created, created, created, base.Add(time.Hour).Format(time.RFC3339),
			1, 1, "manual", 1, "bulk seed"); err != nil {
			t.Fatal(err)
		}
	}

	seen := map[string]bool{}
	cursor := ""
	pages := 0
	var order []string
	var firstPage CampaignListPage
	for {
		page, err := store.ListCampaignsPage(context.Background(), CampaignListFilter{Limit: 50, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if pages == 1 {
			firstPage = page
		}
		if page.Total != total || page.StateCounts[CampaignApproved] != 112 || page.StateCounts[CampaignCompleted] != 13 {
			t.Fatalf("page %d total=%d counts=%v", pages, page.Total, page.StateCounts)
		}
		for _, c := range page.Items {
			if seen[c.ID] {
				t.Fatalf("duplicate campaign %s", c.ID)
			}
			seen[c.ID] = true
			order = append(order, c.ID)
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
		if pages > 5 {
			t.Fatal("campaign pagination did not converge")
		}
	}
	if pages != 3 || len(seen) != total {
		t.Fatalf("pages=%d unique=%d, want 3/%d", pages, len(seen), total)
	}
	if firstPage.Items[0].Name != "campaign-124" {
		t.Fatalf("first campaign = %s, want newest campaign-124", firstPage.Items[0].Name)
	}
	if order[len(order)-1] != "CAMP-000" {
		t.Fatalf("last campaign = %s, want oldest CAMP-000", order[len(order)-1])
	}
	for _, want := range []string{"CAMP-000", "CAMP-124"} {
		if !seen[want] {
			t.Fatalf("missing campaign %s", want)
		}
	}

	completed, err := store.ListCampaignsPage(context.Background(), CampaignListFilter{Limit: 200, State: CampaignCompleted})
	if err != nil {
		t.Fatal(err)
	}
	if completed.Total != 13 || len(completed.Items) != 13 {
		t.Fatalf("completed filter total=%d rows=%d", completed.Total, len(completed.Items))
	}
	queryPage, err := store.ListCampaignsPage(context.Background(), CampaignListFilter{Limit: 200, Query: "campaign-00"})
	if err != nil {
		t.Fatal(err)
	}
	if queryPage.Total != 10 || len(queryPage.Items) != 10 {
		t.Fatalf("campaign query total=%d rows=%d, want 10", queryPage.Total, len(queryPage.Items))
	}
	if _, err := store.ListCampaignsPage(context.Background(), CampaignListFilter{Cursor: "broken"}); err == nil {
		t.Fatal("invalid campaign cursor should fail")
	}
}
