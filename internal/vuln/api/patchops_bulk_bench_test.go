package api

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// BenchmarkReviewFleetLookup300 ports the December 24 lookup-only comparison:
// 300 actions on 300 enrolled agents, using the same isolated SQLite fleet.
// It benchmarks only lookup, excluding HTTP, campaign execution and installs.
func BenchmarkReviewFleetLookup300(b *testing.B) {
	srv := newBulkCampaignServer(b)
	fx := seedBulkFleetAgents(b, srv, 300)
	ctx := context.Background()

	b.Run("per_action_full_read", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		sink := 0
		for i := 0; i < b.N; i++ {
			for _, host := range fx.Hosts {
				ag, ok := srv.agentForAsset(ctx, host)
				if !ok {
					b.Fatalf("missing seeded host %s", host)
				}
				sink += len(ag.ID)
			}
		}
		if sink == 0 {
			b.Fatal("no agents resolved")
		}
	})

	b.Run("request_local_index", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		sink := 0
		for i := 0; i < b.N; i++ {
			idx := srv.newFleetAgentIndex(ctx)
			for _, host := range fx.Hosts {
				ag, ok := idx.agentForAsset(host)
				if !ok {
					b.Fatalf("missing seeded host %s", host)
				}
				sink += len(ag.ID)
			}
		}
		if sink == 0 {
			b.Fatal("no agents resolved")
		}
	})
}

func logCampaignScaleLine(t *testing.T, endpoints, actionsPer int) {
	t.Helper()
	srv := newBulkCampaignServer(t)
	fx := seedBulkCampaignFixture(t, srv, endpoints, actionsPer)
	body, _ := json.Marshal(map[string]any{
		"action_ids": fx.ActionIDs, "name": fmt.Sprintf("scale %d", endpoints),
		"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 4, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
	})
	runtime.GC()
	var beforeMem, afterMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)
	listBefore := srv.fleet.ListCalls()
	start := time.Now()
	rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns/from-actions", string(body), dash())
	elapsed := time.Since(start)
	runtime.ReadMemStats(&afterMem)
	if rec.Code != 201 {
		t.Fatalf("scale %d campaign = %d: %s", endpoints, rec.Code, rec.Body.String())
	}
	var out struct {
		Created  int `json:"created"`
		Campaign struct {
			Items []struct {
				OperationID string `json:"operation_id"`
			} `json:"items"`
		} `json:"campaign"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Created != len(fx.ActionIDs) || len(out.Campaign.Items) != len(fx.ActionIDs) {
		t.Fatalf("scale %d created=%d items=%d want %d", endpoints, out.Created, len(out.Campaign.Items), len(fx.ActionIDs))
	}
	alloc := afterMem.TotalAlloc - beforeMem.TotalAlloc
	line := fmt.Sprintf("CAMPAIGN_SCALE endpoints=%d actions=%d per_endpoint=%d elapsed_ms=%d alloc_bytes=%d alloc_mb=%.2f fleet_list_calls=%d created=%d",
		endpoints, len(fx.ActionIDs), actionsPer, elapsed.Milliseconds(), alloc,
		float64(alloc)/(1024*1024), srv.fleet.ListCalls()-listBefore, out.Created)
	t.Log(line)
	if path := strings.TrimSpace(os.Getenv("CLANKER_GUARD_CAMPAIGN_REPORT")); path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintln(f, line)
			_ = f.Close()
		}
	}
}

// TestPatchCampaignScale is the opt-in full campaign creation harness for
// 300 / 1,000 / 5,000 simulated endpoints. It uses one isolated temporary
// SQLite fixture per size and records latency, allocation delta and the number
// of full fleet List reads. Run with CLANKER_GUARD_CAMPAIGN_LOAD_TEST=1 and
// optionally CLANKER_GUARD_CAMPAIGN_SIZES / CLANKER_GUARD_CAMPAIGN_ACTIONS_PER.
func TestPatchCampaignScale(t *testing.T) {
	if os.Getenv("CLANKER_GUARD_CAMPAIGN_LOAD_TEST") != "1" {
		t.Skip("set CLANKER_GUARD_CAMPAIGN_LOAD_TEST=1 to run the campaign scale harness")
	}
	sizesRaw := strings.TrimSpace(os.Getenv("CLANKER_GUARD_CAMPAIGN_SIZES"))
	if sizesRaw == "" {
		sizesRaw = "300,1000,5000"
	}
	actionsPer := 1
	if v := strings.TrimSpace(os.Getenv("CLANKER_GUARD_CAMPAIGN_ACTIONS_PER")); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &actionsPer); err != nil || n != 1 || actionsPer < 1 {
			t.Fatalf("invalid CLANKER_GUARD_CAMPAIGN_ACTIONS_PER %q", v)
		}
	}
	for _, field := range strings.Split(sizesRaw, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		var endpoints int
		if n, err := fmt.Sscanf(field, "%d", &endpoints); err != nil || n != 1 || endpoints < 1 {
			t.Fatalf("invalid size %q", field)
		}
		t.Run(fmt.Sprintf("endpoints_%d", endpoints), func(t *testing.T) {
			logCampaignScaleLine(t, endpoints, actionsPer)
		})
	}
}
