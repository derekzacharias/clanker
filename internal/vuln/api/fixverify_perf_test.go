package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchplan"
)

func seedFixPlanScale(t *testing.T, srv *loadServer, endpoints, findingsPer int) (groups int, elapsed time.Duration) {
	t.Helper()
	start := time.Now()
	tx, err := srv.store.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO remediation_items
		(id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem, severity,
		 category, evidence_scope, applicability, confidence, required_build, package_ref, source,
		 kev, supersedes_json, evidence_json, team, owner, state, priority, due_at, fixed_version,
		 remediation, evidence, report_id, verified_report_id, accept_reason, accepted_by,
		 accept_expires_at, notes, first_seen, last_seen, updated_at, action_key, action_id,
		 applied_at, applied_by, applied_note, verification_action_id)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		t.Fatal(err)
	}
	defer stmt.Close()
	now := srv.opts.Now().UTC().Format(time.RFC3339)
	for i := 0; i < endpoints; i++ {
		host := fmt.Sprintf("host-%05d", i)
		for j := 0; j < findingsPer; j++ {
			vuln := fmt.Sprintf("CVE-2026-%05d-%05d", i, j)
			product := fmt.Sprintf("package%02d", j%5)
			sev := []string{"critical", "high", "medium", "low"}[j%4]
			fid := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s", host, product, vuln)))
			key := hex.EncodeToString(fid[:8])
			actionKey := patchplan.ActionKey(host, "os_package", product, "Ubuntu:24.04", true, "confirmed_applicability")
			actionID := patchplan.ActionID(actionKey)
			if _, err := stmt.Exec("REM-"+key+"-"+strconv.Itoa(j), host, key, vuln, product,
				"1.0.0", "Ubuntu:24.04", sev, "os_package", "packages", "confirmed_applicability",
				"high", "", product, "Ubuntu", 0, "[]", "[]", "Infrastructure", "", "assigned",
				"P2", "", "2.0.0", "Upgrade "+product+" to 2.0.0", sev+" · fixed in 2.0.0",
				fmt.Sprintf("SCAN-%05d", i), "", "", "", nil, "", now, now, now, actionKey, actionID,
				nil, "", "", ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return endpoints, time.Since(start)
}

// TestFixVerifyPlanScale is the opt-in Fix Plan read-path harness at
// 300 / 1,000 / 10,000 endpoints (10 findings per endpoint = 100,000 findings
// at the largest size). Run with CLANKER_GUARD_LOAD_TEST=1 or
// CLANKER_GUARD_FIXVERIFY_LOAD_TEST=1.
func TestFixVerifyPlanScale(t *testing.T) {
	if os.Getenv("CLANKER_GUARD_LOAD_TEST") != "1" && os.Getenv("CLANKER_GUARD_FIXVERIFY_LOAD_TEST") != "1" {
		t.Skip("set CLANKER_GUARD_FIXVERIFY_LOAD_TEST=1 to run the Fix Plan scale harness")
	}
	raw := strings.TrimSpace(os.Getenv("CLANKER_GUARD_FIXVERIFY_SIZES"))
	if raw == "" {
		raw = "300,1000,10000"
	}
	findingsPer := 10
	if v, err := strconv.Atoi(os.Getenv("CLANKER_GUARD_FIXVERIFY_FINDINGS")); err == nil && v > 0 {
		findingsPer = v
	}
	samples := 3
	if v, err := strconv.Atoi(os.Getenv("CLANKER_GUARD_LOAD_SAMPLES")); err == nil && v > 0 {
		samples = v
	}
	for _, field := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || n <= 0 {
			t.Fatalf("invalid size %q", field)
		}
		t.Run(fmt.Sprintf("endpoints_%d", n), func(t *testing.T) {
			srv := newLoadServer(t)
			groups, seed := seedFixPlanScale(t, srv, n, findingsPer)
			// Warm the one-time read model/analyst overlay check.
			if rec := testGetStatus(t, srv.baseURL, "/api/fix-verify/summary"); rec != 200 {
				t.Fatalf("summary warmup status = %d", rec)
			}
			line := fmt.Sprintf("FIXVERIFY endpoints=%d findings=%d groups=%d seed_ms=%d", n, n*findingsPer, groups, seed.Milliseconds())
			paths := []struct {
				name string
				path string
			}{
				{"plan_page", "/api/fix-verify/plan?page=1&page_size=20"},
				{"plan_filtered", fmt.Sprintf("/api/fix-verify/plan?q=host-%05d", n/2)},
				{"summary", "/api/fix-verify/summary"},
			}
			for _, p := range paths {
				p50, p95, err := measureHTTP(t, srv.baseURL, p.path, samples)
				if err != nil {
					t.Fatalf("%s: %v", p.name, err)
				}
				limit := 2500 * time.Millisecond
				if n <= 1000 {
					limit = 1000 * time.Millisecond
				}
				if p95 > limit {
					t.Fatalf("%s p95=%s exceeds SLO %s at %d endpoints", p.name, p95, limit, n)
				}
				line += fmt.Sprintf(" %s_p50=%sms %s_p95=%sms", p.name, percentileMs(p50), p.name, percentileMs(p95))
			}
			fmt.Fprintln(t.Output(), line)
			appendLoadReport(line)
		})
	}
}

func testGetStatus(t *testing.T, baseURL, path string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}
