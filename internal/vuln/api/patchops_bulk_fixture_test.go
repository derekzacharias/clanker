package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchplan"
)

type bulkCampaignFixture struct {
	Hosts     []string
	AgentIDs  []string
	ActionIDs []string
}

func seedBulkFleetAgents(tb testing.TB, srv *Server, endpoints int) bulkCampaignFixture {
	tb.Helper()
	tx, err := srv.store.DB().Begin()
	if err != nil {
		tb.Fatal(err)
	}
	defer tx.Rollback()
	agentStmt, err := tx.Prepare(`INSERT INTO agents
		(id, host, os, version, token_hash, state, phase, percent, message, findings,
		 last_report_id, enrolled_at, last_seen, revoked, managed_patching, hostname_mismatch, patch_capability_json)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		tb.Fatal(err)
	}
	defer agentStmt.Close()
	nowS := srv.opts.Now().UTC().Format(time.RFC3339)
	capabilityJSON, _ := json.Marshal(managedTestCapability("debian", "apt"))
	fx := bulkCampaignFixture{
		Hosts: make([]string, 0, endpoints), AgentIDs: make([]string, 0, endpoints),
	}
	for i := 0; i < endpoints; i++ {
		host := fmt.Sprintf("bulk-%05d", i)
		agentID := fmt.Sprintf("AGT-BULK-%05d", i)
		if _, err := agentStmt.Exec(agentID, host, "Ubuntu 24.04", "0.5.1", "bulk-token-"+host,
			"idle", "watching", 100, "", 0, "", nowS, nowS, 0, 1, "", string(capabilityJSON)); err != nil {
			tb.Fatalf("seed agent %s: %v", host, err)
		}
		fx.Hosts = append(fx.Hosts, host)
		fx.AgentIDs = append(fx.AgentIDs, agentID)
	}
	if err := tx.Commit(); err != nil {
		tb.Fatal(err)
	}
	return fx
}

// seedBulkCampaignFixture seeds endpoints and actionsPer ready Debian actions
// per endpoint in one bounded transaction. Checkouts are ignored by callers
// looking for multi-action hosts; each action has a distinct action_id.
func seedBulkCampaignFixture(tb testing.TB, srv *Server, endpoints, actionsPer int) bulkCampaignFixture {
	tb.Helper()
	if actionsPer < 1 {
		actionsPer = 1
	}
	tx, err := srv.store.DB().Begin()
	if err != nil {
		tb.Fatal(err)
	}
	defer tx.Rollback()
	nowS := srv.opts.Now().UTC().Format(time.RFC3339)
	capabilityJSON, _ := json.Marshal(managedTestCapability("debian", "apt"))
	agentStmt, err := tx.Prepare(`INSERT INTO agents
		(id, host, os, version, token_hash, state, phase, percent, message, findings,
		 last_report_id, enrolled_at, last_seen, revoked, managed_patching, hostname_mismatch, patch_capability_json)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		tb.Fatal(err)
	}
	defer agentStmt.Close()
	itemStmt, err := tx.Prepare(`INSERT INTO remediation_items
		(id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem, severity,
		 category, evidence_scope, applicability, confidence, required_build, package_ref, source,
		 kev, supersedes_json, evidence_json, team, owner, state, priority, due_at, fixed_version,
		 remediation, evidence, report_id, verified_report_id, accept_reason, accepted_by,
		 accept_expires_at, notes, first_seen, last_seen, updated_at, action_key, action_id,
		 applied_at, applied_by, applied_note, verification_action_id)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		tb.Fatal(err)
	}
	defer itemStmt.Close()
	fx := bulkCampaignFixture{
		Hosts: make([]string, 0, endpoints), AgentIDs: make([]string, 0, endpoints),
		ActionIDs: make([]string, 0, endpoints*actionsPer),
	}
	seq := 0
	for i := 0; i < endpoints; i++ {
		host := fmt.Sprintf("bulk-%05d", i)
		agentID := fmt.Sprintf("AGT-BULK-%05d", i)
		if _, err := agentStmt.Exec(agentID, host, "Ubuntu 24.04", "0.5.1", "bulk-token-"+host,
			"idle", "watching", 100, "", 0, "", nowS, nowS, 0, 1, "", string(capabilityJSON)); err != nil {
			tb.Fatalf("seed agent %s: %v", host, err)
		}
		fx.Hosts = append(fx.Hosts, host)
		fx.AgentIDs = append(fx.AgentIDs, agentID)
		for j := 0; j < actionsPer; j++ {
			product := fmt.Sprintf("package%02d", j)
			vuln := fmt.Sprintf("CVE-2026-%06d", seq)
			key := patchplan.ActionKey(host, "os_package", product, "Ubuntu:24.04", true, "confirmed_applicability")
			actionID := patchplan.ActionID(key)
			findingKey := bulkFindingKey(host, product, vuln)
			if _, err := itemStmt.Exec("REM-"+findingKey+"-"+strconv.Itoa(seq), host, findingKey, vuln,
				product, "1.0.0", "Ubuntu:24.04", "high", "os_package", "packages",
				"confirmed_applicability", "high", "", product, "Ubuntu", 0, "[]", "[]",
				"Infrastructure", "", "assigned", "P2", "", "2.0.0",
				"Upgrade "+product+" to 2.0.0", "high · fixed in 2.0.0", "SCAN-BULK-"+strconv.Itoa(seq),
				"", "", "", nil, "", nowS, nowS, nowS, key, actionID, nil, "", "", ""); err != nil {
				tb.Fatalf("seed action %s/%s: %v", host, product, err)
			}
			fx.ActionIDs = append(fx.ActionIDs, actionID)
			seq++
		}
	}
	if err := tx.Commit(); err != nil {
		tb.Fatal(err)
	}
	return fx
}

func campaignTaskStats(t *testing.T, srv *Server) (operationsWithTask, distinctTasks, patchTasks int) {
	t.Helper()
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*), COUNT(DISTINCT task_id) FROM patch_operations WHERE task_id <> ''`).Scan(&operationsWithTask, &distinctTasks); err != nil {
		t.Fatal(err)
	}
	var scalar *sql.Row = srv.store.DB().QueryRow(`SELECT COUNT(*) FROM agent_tasks WHERE kind = 'patch'`)
	if err := scalar.Scan(&patchTasks); err != nil {
		t.Fatal(err)
	}
	return
}
