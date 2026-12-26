package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

const patchReportTimezone = "UTC"

var patchReportKinds = map[string]bool{
	"coverage": true, "compliance": true, "urgent": true, "attention": true,
	"deployments": true, "installed": true, "receipts": true,
}

type patchReportFilters struct {
	Group    string `json:"group,omitempty"`
	Policy   string `json:"policy,omitempty"`
	OS       string `json:"os,omitempty"`
	Status   string `json:"status,omitempty"`
	Severity string `json:"severity,omitempty"`
	From     string `json:"from,omitempty"`
	To       string `json:"to,omitempty"`
	Q        string `json:"q,omitempty"`
}

func (f patchReportFilters) key() string {
	b, _ := json.Marshal(f)
	return string(b)
}

func (f patchReportFilters) hasTimeFilter() bool { return f.From != "" || f.To != "" }

type patchReportColumn struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

type patchReportPayload struct {
	Kind        string              `json:"kind"`
	GeneratedAt time.Time           `json:"generated_at"`
	SnapshotID  string              `json:"snapshot_id,omitempty"`
	Digest      string              `json:"digest,omitempty"`
	Timezone    string              `json:"timezone"`
	Scope       patchmetrics.Scope  `json:"scope"`
	Policy      patchmetrics.Policy `json:"policy"`
	Filters     patchReportFilters  `json:"filters"`
	Columns     []patchReportColumn `json:"columns"`
	Rows        []map[string]string `json:"rows"`
	Total       int                 `json:"total"`
	Page        int                 `json:"page,omitempty"`
	PageSize    int                 `json:"page_size,omitempty"`
	Summary     map[string]any      `json:"summary,omitempty"`
	Items       any                 `json:"items,omitempty"`
	Trend       *patchmetrics.Trend `json:"trend,omitempty"`
}

type patchReportTable struct {
	Columns []patchReportColumn
	Rows    []map[string]string
	Items   any
	Summary map[string]any
}

func patchReportColumnList(pairs ...string) []patchReportColumn {
	out := make([]patchReportColumn, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, patchReportColumn{Key: pairs[i], Label: pairs[i+1]})
	}
	return out
}

func validatePatchReportExport(w http.ResponseWriter, kind, format string) bool {
	if !patchReportKinds[kind] {
		writeError(w, http.StatusBadRequest, "invalid_report_kind", "kind must be one of coverage, compliance, urgent, attention, deployments, installed or receipts")
		return false
	}
	switch format {
	case "csv", "json":
	default:
		writeError(w, http.StatusBadRequest, "invalid_format", "format must be csv or json")
		return false
	}
	return true
}

func parsePatchReportTime(raw string, endOfDay bool) (time.Time, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC(), true, nil
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		t = t.UTC()
		if endOfDay {
			t = t.Add(24*time.Hour - time.Nanosecond)
		}
		return t, true, nil
	}
	return time.Time{}, false, fmt.Errorf("time must be RFC3339 or YYYY-MM-DD: %q", raw)
}

func newPatchReportSnapshotID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "PRS-" + hex.EncodeToString(b[:]), nil
}

func timeInRange(t time.Time, from, to time.Time, hasFrom, hasTo bool) bool {
	if t.IsZero() {
		return !hasFrom && !hasTo
	}
	t = t.UTC()
	if hasFrom && t.Before(from) {
		return false
	}
	if hasTo && t.After(to) {
		return false
	}
	return true
}

func parseRowTime(raw string) time.Time {
	t, _ := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	return t.UTC()
}

func rowHasFold(row map[string]string, key, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return true
	}
	val := strings.ToLower(row[key])
	if val == want {
		return true
	}
	for _, part := range strings.FieldsFunc(val, func(r rune) bool { return r == ';' || r == ',' || r == '|' || r == ' ' }) {
		if part == want {
			return true
		}
	}
	return false
}

func rowContainsFold(row map[string]string, keys []string, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return true
	}
	for _, k := range keys {
		if strings.Contains(strings.ToLower(row[k]), want) {
			return true
		}
	}
	return false
}

func filterPatchReportRows(rows []map[string]string, f patchReportFilters, osKeys, statusKeys, severityKeys []string, timeKey string, from, to time.Time, hasFrom, hasTo bool) []map[string]string {
	out := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		if f.OS != "" && !rowContainsFold(row, osKeys, f.OS) {
			continue
		}
		if f.Status != "" && !rowContainsFold(row, statusKeys, f.Status) {
			continue
		}
		if f.Severity != "" && !rowContainsFold(row, severityKeys, f.Severity) {
			continue
		}
		if (hasFrom || hasTo) && timeKey != "" {
			if !timeInRange(parseRowTime(row[timeKey]), from, to, hasFrom, hasTo) {
				continue
			}
		}
		if f.Q != "" {
			matched := false
			for _, v := range row {
				if strings.Contains(strings.ToLower(v), strings.ToLower(f.Q)) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		out = append(out, row)
	}
	return out
}

func formatTimePtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func formatTimeValue(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

type scopedReportMeta struct {
	scoped       bool
	agentIDs     map[string]bool
	hosts        map[string]bool
	recByAgent   map[string]EndpointRecord
	recByHost    map[string]EndpointRecord
	severityMap  map[string]string
	severityByAV map[string]string
}

func (s *Server) patchScopedReportMeta(ctx context.Context, data *patchSnapshotData) scopedReportMeta {
	meta := scopedReportMeta{
		scoped: data.Scoped, agentIDs: map[string]bool{}, hosts: map[string]bool{},
		recByAgent: map[string]EndpointRecord{}, recByHost: map[string]EndpointRecord{},
		severityMap: map[string]string{}, severityByAV: map[string]string{},
	}
	for i := range data.Records {
		rec := &data.Records[i]
		if rec.AgentID != "" {
			meta.agentIDs[strings.ToLower(rec.AgentID)] = true
			meta.recByAgent[strings.ToLower(rec.AgentID)] = *rec
		}
		if rec.Host != "" {
			meta.hosts[strings.ToLower(rec.Host)] = true
			if _, ok := meta.recByHost[strings.ToLower(rec.Host)]; !ok {
				meta.recByHost[strings.ToLower(rec.Host)] = *rec
			}
		}
	}
	if db := s.store.ReadDB(); db != nil {
		if rows, err := db.QueryContext(ctx, `SELECT id, COALESCE(vulnerability_id,''), COALESCE(asset,''), severity FROM remediation_items`); err == nil {
			defer rows.Close()
			for rows.Next() {
				var id, vuln, asset, sev string
				if rows.Scan(&id, &vuln, &asset, &sev) == nil {
					meta.severityMap[id] = sev
					if strings.TrimSpace(vuln) != "" && strings.TrimSpace(asset) != "" {
						meta.severityByAV[strings.ToLower(strings.TrimSpace(asset))+"|"+strings.ToUpper(strings.TrimSpace(vuln))] = sev
					}
				}
			}
		}
	}
	return meta
}

func (m scopedReportMeta) includes(agentID, host string) bool {
	if !m.scoped {
		return true
	}
	if agentID != "" && m.agentIDs[strings.ToLower(agentID)] {
		return true
	}
	if host != "" && m.hosts[strings.ToLower(strings.TrimSpace(host))] {
		return true
	}
	return false
}

func (m scopedReportMeta) recordFor(agentID, host string) EndpointRecord {
	if agentID != "" {
		if rec, ok := m.recByAgent[strings.ToLower(agentID)]; ok {
			return rec
		}
	}
	if rec, ok := m.recByHost[strings.ToLower(strings.TrimSpace(host))]; ok {
		return rec
	}
	return EndpointRecord{}
}

func (s *Server) buildPatchReport(ctx context.Context, kind string, f patchReportFilters) (*patchReportPayload, error) {
	data, err := s.loadPatchSnapshotData(ctx, f.Group, f.Policy)
	if err != nil {
		return nil, err
	}
	from, hasFrom, ferr := parsePatchReportTime(f.From, false)
	if ferr != nil {
		return nil, patchBadRequest("invalid_time_filter", ferr.Error())
	}
	to, hasTo, terr := parsePatchReportTime(f.To, true)
	if terr != nil {
		return nil, patchBadRequest("invalid_time_filter", terr.Error())
	}
	if hasFrom && hasTo && to.Before(from) {
		return nil, patchBadRequest("invalid_time_filter", "from must not be after to")
	}
	meta := s.patchScopedReportMeta(ctx, data)
	var table patchReportTable
	trendDays := 30
	if hasFrom {
		days := int(data.Now.Sub(from).Hours()/24) + 2
		if days > 30 {
			trendDays = days
		}
		if days > 365 {
			trendDays = 365
		}
	}
	switch kind {
	case "coverage":
		table, err = buildCoverageReport(data)
	case "compliance":
		table = buildComplianceReport(data, f, from, to, hasFrom, hasTo)
	case "urgent":
		table = buildUrgentReport(data, f, from, to, hasFrom, hasTo)
	case "attention":
		table = buildAttentionReport(data, f, from, to, hasFrom, hasTo)
	case "deployments":
		table, err = s.buildDeploymentsReport(ctx, data, meta, f, from, to, hasFrom, hasTo)
	case "installed":
		table, err = s.buildInstalledReport(ctx, data, meta, f, from, to, hasFrom, hasTo)
	case "receipts":
		table, err = s.buildReceiptsReport(ctx, data, meta, f, from, to, hasFrom, hasTo)
	default:
		return nil, patchBadRequest("invalid_report_kind", "unsupported patch report kind: "+kind)
	}
	if err != nil {
		return nil, err
	}
	// Coverage summary rows are aggregate metrics, so OS/status/severity/time
	// filters are recorded in metadata but do not rewrite the population total.
	// Other kinds apply the shared filters row-by-row above.
	payload := &patchReportPayload{
		Kind: kind, GeneratedAt: data.Now, Timezone: patchReportTimezone,
		Scope: data.Scope, Policy: data.Policy, Filters: f,
		Columns: table.Columns, Rows: table.Rows, Total: len(table.Rows),
		Summary: table.Summary, Items: table.Items,
	}
	if kind == "coverage" {
		if err := patchmetrics.RecordSnapshot(ctx, s.store.DB(), data.ScopeKey, data.Policy.Key, data.Now, data.Snapshot); err != nil {
			s.log.Warn("record patch report metric snapshot failed", "err", err)
		}
		if trend, terr := patchmetrics.QueryTrend(ctx, s.store.ReadDB(), data.ScopeKey, data.Policy.Key, data.Now, trendDays); terr == nil {
			if hasFrom || hasTo {
				filtered := make([]patchmetrics.TrendPoint, 0, len(trend.Points))
				for _, p := range trend.Points {
					t := p.CapturedAt
					if !timeInRange(t, from, to, hasFrom, hasTo) {
						continue
					}
					filtered = append(filtered, p)
				}
				trend.Points = filtered
				trend.HistoryAvailable = len(trend.Points) >= 2
			}
			trend.Days = trendDays
			payload.Trend = &trend
		}
	}
	return payload, nil
}

func buildCoverageReport(data *patchSnapshotData) (patchReportTable, error) {
	s := data.Snapshot
	c := s.Compliance
	pct := "unknown"
	if c.Percent != nil {
		pct = strconv.FormatFloat(*c.Percent, 'f', 2, 64)
	}
	rows := []map[string]string{
		{"metric": "compliance_percent", "value": pct},
		{"metric": "eligible_denominator", "value": strconv.Itoa(c.Denominator)},
		{"metric": "compliant_endpoints", "value": strconv.Itoa(c.CompliantEndpoints)},
		{"metric": "non_compliant_endpoints", "value": strconv.Itoa(c.NonCompliantEndpoints)},
		{"metric": "total_endpoints", "value": strconv.Itoa(c.TotalEndpoints)},
		{"metric": "required_update_pairs", "value": strconv.Itoa(c.RequiredUpdatePairs)},
		{"metric": "required_updates_count", "value": strconv.Itoa(c.RequiredUpdatesCount)},
		{"metric": "pending_approval_required", "value": strconv.Itoa(c.PendingApprovalRequired)},
		{"metric": "pending_approval_endpoints", "value": strconv.Itoa(c.PendingApprovalEndpoints)},
		{"metric": "risk_accepted_pairs", "value": strconv.Itoa(c.RiskAcceptedPairs)},
		{"metric": "risk_accepted_endpoints", "value": strconv.Itoa(c.RiskAcceptedEndpoints)},
		{"metric": "not_assessed", "value": strconv.Itoa(c.Coverage.NotAssessed)},
		{"metric": "stale_or_partial", "value": strconv.Itoa(c.Coverage.StaleOrPartial)},
		{"metric": "unreachable_or_unsupported", "value": strconv.Itoa(c.Coverage.UnreachableOrUnsupported)},
		{"metric": "unknown_evidence", "value": strconv.Itoa(c.Coverage.UnknownEvidence)},
		{"metric": "excluded_endpoints", "value": strconv.Itoa(c.Coverage.ExcludedEndpoints)},
	}
	// Keep the legacy column order (metric/value) so existing exports remain
	// readable; the structured compliance object stays in items.
	summary := map[string]any{
		"compliance": c, "policy": s.Policy, "scope": s.Scope,
		"urgent_updates": s.UrgentUpdates, "needs_attention": s.NeedsAttention.UniqueEndpoints,
		"observed_at": formatTimeValue(s.GeneratedAt),
	}
	return patchReportTable{
		Columns: patchReportColumnList("metric", "Metric", "value", "Value"),
		Rows:    rows, Items: c, Summary: summary,
	}, nil
}

func buildComplianceReport(data *patchSnapshotData, f patchReportFilters, from, to time.Time, hasFrom, hasTo bool) patchReportTable {
	epByID := map[string]patchmetrics.EndpointInput{}
	for _, ep := range data.EpInputs {
		epByID[ep.ID] = ep
	}
	required := map[string]map[string]patchmetrics.ObservationInput{}
	observed := map[string]time.Time{}
	for _, obs := range data.ObsInputs {
		if obs.EndpointID == "" {
			continue
		}
		ep, ok := epByID[obs.EndpointID]
		if !ok || patchmetrics.EndpointCoverageStatus(ep) != "eligible" {
			continue
		}
		if obs.State != "offered" || obs.SourceStatus != "fresh_complete" || !patchmetrics.RequiredCandidateForPolicy(data.Policy, obs) {
			continue
		}
		if required[obs.EndpointID] == nil {
			required[obs.EndpointID] = map[string]patchmetrics.ObservationInput{}
		}
		required[obs.EndpointID][obs.CatalogID] = obs
		if t := obs.ObservedAt.UTC(); !t.IsZero() && (observed[obs.EndpointID].IsZero() || t.After(observed[obs.EndpointID])) {
			observed[obs.EndpointID] = t
		}
	}
	rows := make([]map[string]string, 0, len(data.Records))
	statusCounts := map[string]int{}
	for i := range data.Records {
		rec := &data.Records[i]
		ep := epByID[rec.ID]
		coverage := patchmetrics.EndpointCoverageStatus(ep)
		req := required[rec.ID]
		reportStatus := coverage
		updateEvidence := rec.Updates.Status
		if !rec.Updates.Reported {
			updateEvidence = "not_reported"
		}
		if updateEvidence == "" {
			updateEvidence = "unknown"
		}
		if coverage == "eligible" {
			if len(req) > 0 {
				reportStatus = "non_compliant"
				updateEvidence = "required_updates_missing"
			} else {
				switch ep.OSSupport {
				case "end_of_servicing":
					reportStatus = "end_of_servicing"
					updateEvidence = "no_applicable_updates_os_eol"
				case "unsupported":
					reportStatus = "unsupported_os"
					updateEvidence = "os_unsupported"
				default:
					reportStatus = "compliant"
					updateEvidence = "no_applicable_updates"
				}
			}
		} else if coverage == "unreachable_or_unsupported" {
			if ep.OSSupport == "unsupported" || strings.EqualFold(rec.Updates.Status, "unsupported") {
				reportStatus = "unsupported_os"
			} else {
				reportStatus = "unreachable"
			}
		}
		statusCounts[reportStatus]++
		var missingIDs, missingCVEs, missingSeverities []string
		riskCount := 0
		var earliestDeadline *time.Time
		for _, obs := range req {
			id := obs.UpdateID
			if id == "" {
				id = obs.PackageName
			}
			if id == "" {
				id = obs.CatalogID
			}
			missingIDs = append(missingIDs, id)
			missingCVEs = append(missingCVEs, obs.CVEs...)
			if obs.Severity != "" {
				missingSeverities = append(missingSeverities, obs.Severity)
			}
			if obs.RiskAccepted {
				riskCount++
			}
			if obs.Deadline != nil {
				dl := obs.Deadline.UTC()
				if earliestDeadline == nil || dl.Before(*earliestDeadline) {
					earliestDeadline = &dl
				}
			}
		}
		deadlineStatus := "unknown"
		if earliestDeadline != nil {
			if data.Now.After(*earliestDeadline) {
				deadlineStatus = "overdue"
			} else {
				deadlineStatus = "on_track"
			}
		}
		sort.Strings(missingIDs)
		sort.Strings(missingCVEs)
		sort.Strings(missingSeverities)
		groupNames := []string{}
		for _, g := range rec.Groups {
			if g.Name != "" {
				groupNames = append(groupNames, g.Name)
			}
		}
		if len(groupNames) == 0 && rec.Group != "" {
			groupNames = append(groupNames, rec.Group)
		}
		sort.Strings(groupNames)
		obsAt := observed[rec.ID]
		obsAtStr := ""
		if !obsAt.IsZero() {
			obsAtStr = formatTimeValue(obsAt)
		} else if rec.LastSeen != nil {
			obsAtStr = formatTimePtr(rec.LastSeen)
		}
		reasons := patchmetrics.EndpointAttentionReasons(ep)
		row := map[string]string{
			"endpoint_id": rec.ID, "host": rec.Host, "os": rec.OS, "os_version": rec.OSVersion,
			"os_family": rec.OSFamily, "os_support": ep.OSSupport, "lifecycle": rec.Lifecycle,
			"type": rec.Type, "groups": strings.Join(groupNames, ";"), "updates_status": rec.Updates.Status,
			"freshness": rec.Freshness, "assessment_status": rec.AssessmentStatus,
			"compliance_status": coverage, "report_status": reportStatus,
			"eligible":               strconv.FormatBool(coverage == "eligible"),
			"required_missing_count": strconv.Itoa(len(req)),
			"required_update_ids":    strings.Join(missingIDs, ";"),
			"required_cves":          strings.Join(missingCVEs, ";"),
			"missing_severities":     strings.Join(missingSeverities, ";"),
			"risk_accepted_count":    strconv.Itoa(riskCount),
			"earliest_deadline":      formatTimePtr(earliestDeadline),
			"deadline_status":        deadlineStatus,
			"update_evidence":        updateEvidence,
			"reboot_pending":         strconv.FormatBool(rec.RebootPendingKnown && rec.RebootPending),
			"patch_failed":           strconv.FormatBool(data.FailedOps[patchMetricIdentity(rec.AgentID, rec.Host)]),
			"missed_window":          strconv.FormatBool(data.MissedOps[patchMetricIdentity(rec.AgentID, rec.Host)]),
			"attention_reasons":      strings.Join(reasons, ";"),
			"observed_at":            obsAtStr,
			"last_seen":              formatTimePtr(rec.LastSeen),
			"report_id":              rec.LastReportID,
		}
		rows = append(rows, row)
	}
	// Apply shared filters row-by-row.
	filtered := filterPatchReportRows(rows, f,
		[]string{"os", "os_version", "os_family", "os_support"},
		[]string{"report_status", "compliance_status", "updates_status", "assessment_status", "update_evidence", "attention_reasons", "deadline_status"},
		[]string{"missing_severities"}, "observed_at", from, to, hasFrom, hasTo)
	priority := map[string]int{
		"non_compliant": 0, "end_of_servicing": 1, "unsupported_os": 1, "unsupported": 2,
		"unreachable": 3, "stale_or_partial": 4, "unknown_evidence": 5, "not_assessed": 6,
		"compliant": 7, "excluded": 8,
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		a, b := priority[filtered[i]["report_status"]], priority[filtered[j]["report_status"]]
		if a != b {
			return a < b
		}
		return strings.ToLower(filtered[i]["host"]) < strings.ToLower(filtered[j]["host"])
	})
	cols := patchReportColumnList(
		"endpoint_id", "Endpoint ID", "host", "Host", "os", "OS", "os_version", "OS version",
		"os_support", "OS support", "lifecycle", "Lifecycle", "type", "Type", "groups", "Groups",
		"updates_status", "Updates status", "freshness", "Freshness", "assessment_status", "Assessment status",
		"compliance_status", "Coverage class", "report_status", "Report status", "eligible", "Eligible",
		"required_missing_count", "Missing required", "required_update_ids", "Missing update IDs",
		"required_cves", "Missing CVEs", "missing_severities", "Missing severities",
		"risk_accepted_count", "Risk-accepted pairs", "earliest_deadline", "Earliest deadline",
		"deadline_status", "Deadline status", "update_evidence", "Evidence state",
		"reboot_pending", "Reboot pending", "patch_failed", "Patch failed", "missed_window", "Missed window",
		"attention_reasons", "Attention reasons", "observed_at", "Observed at", "last_seen", "Last seen",
		"report_id", "Report ID",
	)
	summary := map[string]any{"by_report_status": statusCounts, "total": len(filtered), "policy": data.Policy.Key, "scope": data.Scope}
	return patchReportTable{Columns: cols, Rows: filtered, Summary: summary}
}

func buildUrgentReport(data *patchSnapshotData, f patchReportFilters, from, to time.Time, hasFrom, hasTo bool) patchReportTable {
	rows := make([]map[string]string, 0, len(data.Snapshot.UrgentDetails))
	for _, u := range data.Snapshot.UrgentDetails {
		deadline := ""
		if u.EarliestDeadline != nil {
			deadline = u.EarliestDeadline.UTC().Format(time.RFC3339)
		}
		observed := ""
		if u.ObservedAt != nil {
			observed = u.ObservedAt.UTC().Format(time.RFC3339)
		}
		rows = append(rows, map[string]string{
			"catalog_id": u.CatalogID, "update_id": u.UpdateID, "title": u.Title,
			"target_version": u.TargetVersion, "severity": u.Severity,
			"affected_endpoints": strconv.Itoa(u.AffectedEndpoints),
			"reasons":            strings.Join(u.Reasons, ";"), "deadline_status": u.DeadlineStatus,
			"earliest_deadline": deadline, "cves": strings.Join(u.CVEs, ";"),
			"revision": u.Revision, "package_name": u.PackageName, "kb": u.KB,
			"vendor": u.Vendor, "provider": u.Provider, "platform": u.Platform,
			"operating_systems": strings.Join(u.OperatingSystems, ";"),
			"observed_at":       observed, "freshness": u.Freshness,
			"risk_accepted_endpoints": strconv.Itoa(u.RiskAcceptedEndpoints),
			"source_statuses":         strings.Join(u.SourceStatuses, ";"),
			"affected_endpoint_ids":   strings.Join(u.AffectedEndpointIDs, ";"),
		})
	}
	filtered := filterPatchReportRows(rows, f,
		[]string{"operating_systems", "platform"},
		[]string{"reasons", "deadline_status"},
		[]string{"severity"}, "observed_at", from, to, hasFrom, hasTo)
	cols := patchReportColumnList(
		"catalog_id", "Catalog ID", "update_id", "Update ID", "title", "Title",
		"target_version", "Target version", "severity", "Severity",
		"affected_endpoints", "Affected endpoints", "reasons", "Reasons",
		"deadline_status", "Deadline status", "earliest_deadline", "Earliest deadline", "cves", "CVEs",
		"revision", "Revision", "package_name", "Package", "kb", "KB", "vendor", "Vendor",
		"provider", "Provider", "platform", "Platform", "operating_systems", "Operating systems",
		"observed_at", "Observed at", "freshness", "Freshness",
		"risk_accepted_endpoints", "Risk-accepted endpoints", "source_statuses", "Source statuses",
		"affected_endpoint_ids", "Affected endpoint IDs",
	)
	summary := map[string]any{"urgent_updates": len(filtered), "unknown_deadline": data.Snapshot.UrgentUnknownDeadlineUpdates, "affected_endpoints": data.Snapshot.UrgentAffectedEndpoints}
	return patchReportTable{Columns: cols, Rows: filtered, Items: data.Snapshot.UrgentDetails, Summary: summary}
}

func buildAttentionReport(data *patchSnapshotData, f patchReportFilters, from, to time.Time, hasFrom, hasTo bool) patchReportTable {
	rows := make([]map[string]string, 0, len(data.Snapshot.NeedsAttention.Items))
	for _, v := range data.Snapshot.NeedsAttention.Items {
		rows = append(rows, map[string]string{
			"endpoint_id": v.EndpointID, "host": v.Host,
			"reasons": strings.Join(v.Reasons, ";"), "os": v.OS, "os_version": v.OSVersion,
			"os_support": v.OSSupport, "lifecycle": v.Lifecycle, "updates_status": v.UpdatesStatus,
			"assessment_status": v.AssessmentStatus, "observed_at": formatTimePtr(v.ObservedAt),
			"last_seen": formatTimePtr(v.LastSeen),
		})
	}
	filtered := filterPatchReportRows(rows, f,
		[]string{"os", "os_version", "os_support"},
		[]string{"reasons", "updates_status", "assessment_status", "os_support"},
		nil, "observed_at", from, to, hasFrom, hasTo)
	cols := patchReportColumnList(
		"endpoint_id", "Endpoint ID", "host", "Host", "reasons", "Reasons",
		"os", "OS", "os_version", "OS version", "os_support", "OS support",
		"lifecycle", "Lifecycle", "updates_status", "Updates status", "assessment_status", "Assessment status",
		"observed_at", "Observed at", "last_seen", "Last seen",
	)
	summary := map[string]any{"unique_endpoints": len(filtered), "by_reason": data.Snapshot.NeedsAttention.ByReason}
	return patchReportTable{Columns: cols, Rows: filtered, Items: data.Snapshot.NeedsAttention.Items, Summary: summary}
}

func (s *Server) buildDeploymentsReport(ctx context.Context, data *patchSnapshotData, meta scopedReportMeta, f patchReportFilters, from, to time.Time, hasFrom, hasTo bool) (patchReportTable, error) {
	attempts := []patchops.ReportAttempt{}
	if s.patchops != nil {
		var err error
		attempts, err = s.patchops.ReportAttempts(ctx, 100000)
		if err != nil {
			return patchReportTable{}, fmt.Errorf("load patch attempts: %w", err)
		}
	}
	receiptMap := map[string][]string{}
	if s.remediate != nil {
		if receipts, err := s.remediate.AllReceipts(ctx, 100000); err == nil {
			for _, r := range receipts {
				if r.AttemptID != "" {
					receiptMap[r.AttemptID] = append(receiptMap[r.AttemptID], r.ID)
				}
			}
		}
	}
	for k := range receiptMap {
		sort.Strings(receiptMap[k])
	}
	rows := make([]map[string]string, 0, len(attempts))
	for _, ra := range attempts {
		a := ra.Attempt
		if !meta.includes(a.AgentID, a.Asset) {
			continue
		}
		healthy := ""
		resultStatus := ""
		if a.Result != nil {
			healthy = strconv.FormatBool(a.Result.Healthy)
			resultStatus = a.Result.Status
		}
		rec := meta.recordFor(a.AgentID, a.Asset)
		rows = append(rows, map[string]string{
			"attempt_id": a.ID, "operation_id": a.OperationID, "attempt_no": strconv.Itoa(a.AttemptNo),
			"operation_state": ra.OperationState, "campaign_id": ra.CampaignID, "campaign_name": ra.CampaignName,
			"endpoint_id": rec.ID, "asset": a.Asset, "agent_id": a.AgentID, "os": rec.OS, "platform": a.Platform,
			"kind": a.Kind, "manager": a.Manager, "package_name": a.PackageName,
			"installed_version": a.InstalledVersion, "target_version": a.TargetVersion, "kb": a.KB,
			"state": a.State, "result_status": resultStatus, "healthy": healthy,
			"change_outcome": a.ChangeOutcome, "result_phase": a.ResultPhase,
			"before_version": a.BeforeVersion, "after_version": a.AfterVersion,
			"before_build": a.BeforeBuild, "after_build": a.AfterBuild,
			"restart_required": strconv.FormatBool(a.RestartRequired),
			"restart_pending":  strconv.FormatBool(a.RestartPending),
			"boot_required":    strconv.FormatBool(a.BootRequired),
			"reboot_policy":    a.RebootPolicy, "window_overrun": strconv.FormatBool(a.WindowOverrun),
			"requested_at": formatTimeValue(a.CreatedAt), "approved_at": formatTimePtr(a.ApprovedAt),
			"window_start": formatTimePtr(a.WindowStart), "window_end": formatTimePtr(a.WindowEnd),
			"scheduled_for": formatTimePtr(a.ScheduledFor),
			"task_id":       a.TaskID, "task_attempt": strconv.Itoa(a.TaskAttempt), "scan_task_id": a.ScanTaskID,
			"result_note": a.Note, "original_attempt_id": a.OriginalAttemptID,
			"legacy": strconv.FormatBool(a.Legacy), "legacy_ambiguous": strconv.FormatBool(a.LegacyAmbiguous),
			"receipt_ids": strings.Join(receiptMap[a.ID], ";"),
			"created_at":  formatTimeValue(a.CreatedAt), "updated_at": formatTimeValue(a.UpdatedAt),
		})
	}
	filtered := filterPatchReportRows(rows, f,
		[]string{"os", "platform"}, []string{"state", "operation_state", "change_outcome", "result_status"},
		nil, "created_at", from, to, hasFrom, hasTo)
	rank := map[string]int{
		patchops.StateFailed: 0, patchops.StateNeedsReconciliation: 1, patchops.StateInconclusive: 2,
		patchops.StateStillPresent: 3, patchops.StatePartiallyVerified: 4, patchops.StateMissedWindow: 5,
		patchops.StateRolledBack: 6, patchops.StateCanceled: 7, patchops.StateVerificationPending: 8,
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		ri, iok := rank[filtered[i]["state"]]
		rj, jok := rank[filtered[j]["state"]]
		if !iok {
			ri = 50
		}
		if !jok {
			rj = 50
		}
		if ri != rj {
			return ri < rj
		}
		return filtered[i]["updated_at"] > filtered[j]["updated_at"]
	})
	cols := patchReportColumnList(
		"attempt_id", "Attempt ID", "operation_id", "Operation ID", "attempt_no", "Attempt",
		"operation_state", "Operation state", "campaign_id", "Campaign ID", "campaign_name", "Campaign",
		"endpoint_id", "Endpoint ID", "asset", "Asset", "agent_id", "Agent ID", "os", "OS", "platform", "Platform",
		"kind", "Kind", "manager", "Manager", "package_name", "Package",
		"installed_version", "Installed version", "target_version", "Target version", "kb", "KB",
		"state", "Attempt state", "result_status", "Result status", "healthy", "Healthy",
		"change_outcome", "Change outcome", "result_phase", "Result phase",
		"before_version", "Before version", "after_version", "After version",
		"before_build", "Before build", "after_build", "After build",
		"restart_required", "Restart required", "restart_pending", "Restart pending",
		"boot_required", "Boot required", "reboot_policy", "Reboot policy", "window_overrun", "Window overrun",
		"requested_at", "Requested at", "approved_at", "Approved at", "window_start", "Window start",
		"window_end", "Window end", "scheduled_for", "Scheduled for",
		"task_id", "Task ID", "task_attempt", "Task attempt", "scan_task_id", "Scan task ID",
		"result_note", "Result note", "original_attempt_id", "Original attempt ID",
		"legacy", "Legacy", "legacy_ambiguous", "Legacy ambiguous",
		"receipt_ids", "Receipt IDs", "created_at", "Created at", "updated_at", "Updated at",
	)
	summary := map[string]any{"attempts": len(filtered), "total_attempts": len(attempts)}
	return patchReportTable{Columns: cols, Rows: filtered, Summary: summary}, nil
}

func (s *Server) buildInstalledReport(ctx context.Context, data *patchSnapshotData, meta scopedReportMeta, f patchReportFilters, from, to time.Time, hasFrom, hasTo bool) (patchReportTable, error) {
	rows := []map[string]string{}
	// 1. Native update observations that explicitly report an installed update.
	for _, obs := range data.ObsInputs {
		if obs.State != model.UpdateStateInstalled {
			continue
		}
		rec := data.RecByID[obs.EndpointID]
		rows = append(rows, map[string]string{
			"source": "update_observation", "endpoint_id": rec.ID, "host": rec.Host,
			"os": rec.OS, "os_version": rec.OSVersion, "update_id": obs.UpdateID,
			"revision": obs.Revision, "kb": obs.KB, "package_name": obs.PackageName,
			"title": obs.Title, "vendor": obs.Vendor, "installed_version": obs.InstalledVersion,
			"offered_version": obs.TargetVersion, "severity": obs.Severity,
			"status": "installed", "observed_at": formatTimeValue(obs.ObservedAt),
			"attempt_id": "", "operation_id": "", "campaign_id": "", "receipt_ids": "", "report_id": "",
			"freshness": obs.Freshness, "source_status": obs.SourceStatus,
		})
	}
	// 2. Latest stored assessment's Windows installed-KB evidence.
	if data.Scoped || len(meta.hosts) > 0 || len(data.Records) > 0 {
		latest, err := s.store.LatestRunsPerHost(ctx)
		if err != nil {
			return patchReportTable{}, fmt.Errorf("load latest reports for installed updates: %w", err)
		}
		for _, run := range latest {
			hostLower := strings.ToLower(strings.TrimSpace(run.Host))
			rec := meta.recByHost[hostLower]
			if data.Scoped && !meta.hosts[hostLower] {
				continue
			}
			if data.Scoped && rec.LastReportID != "" && rec.LastReportID != run.ID {
				continue
			}
			payload, err := s.store.ReportByID(ctx, run.ID)
			if err != nil {
				continue
			}
			var rep model.Report
			if json.Unmarshal(payload, &rep) != nil || rep.Inventory.Windows == nil {
				continue
			}
			observed := formatTimeValue(run.FinishedAt)
			seenKB := map[string]bool{}
			for _, d := range rep.Inventory.Windows.InstalledUpdateDetails {
				kb := strings.TrimSpace(d.KB)
				if kb == "" {
					continue
				}
				seenKB[strings.ToUpper(kb)] = true
				rows = append(rows, map[string]string{
					"source": "windows_installed_update", "endpoint_id": rec.ID, "host": run.Host,
					"os": rec.OS, "os_version": rec.OSVersion, "update_id": kb, "revision": "",
					"kb": kb, "package_name": "", "title": d.Title, "vendor": "Microsoft",
					"installed_version": "", "offered_version": "", "severity": "",
					"status": firstNonEmpty(d.State, "installed"), "observed_at": observed,
					"attempt_id": "", "operation_id": "", "campaign_id": "", "receipt_ids": "", "report_id": run.ID,
					"freshness": "reported", "source_status": d.Source,
				})
			}
			for _, kb := range rep.Inventory.Windows.InstalledUpdates {
				kb = strings.TrimSpace(kb)
				if kb == "" || seenKB[strings.ToUpper(kb)] {
					continue
				}
				rows = append(rows, map[string]string{
					"source": "windows_installed_update", "endpoint_id": rec.ID, "host": run.Host,
					"os": rec.OS, "os_version": rec.OSVersion, "update_id": kb, "revision": "",
					"kb": kb, "package_name": "", "title": "", "vendor": "Microsoft",
					"installed_version": "", "offered_version": "", "severity": "",
					"status": "installed", "observed_at": observed, "attempt_id": "",
					"operation_id": "", "campaign_id": "", "receipt_ids": "", "report_id": run.ID,
					"freshness": "reported", "source_status": "installed_updates",
				})
			}
		}
	}
	// 3. Verified/changed patch attempts are independent installed-change history.
	if s.patchops != nil {
		attempts, err := s.patchops.ReportAttempts(ctx, 100000)
		if err != nil {
			return patchReportTable{}, fmt.Errorf("load patch attempts for installed updates: %w", err)
		}
		receiptMap := map[string][]string{}
		if s.remediate != nil {
			if receipts, err := s.remediate.AllReceipts(ctx, 100000); err == nil {
				for _, r := range receipts {
					if r.AttemptID != "" {
						receiptMap[r.AttemptID] = append(receiptMap[r.AttemptID], r.ID)
					}
				}
			}
		}
		for k := range receiptMap {
			sort.Strings(receiptMap[k])
		}
		for _, ra := range attempts {
			a := ra.Attempt
			if !meta.includes(a.AgentID, a.Asset) {
				continue
			}
			if a.State != patchops.StateVerified && a.ChangeOutcome != "changed" && a.AfterVersion == "" {
				continue
			}
			rec := meta.recordFor(a.AgentID, a.Asset)
			observed := formatTimePtr(a.OutcomeAt)
			if observed == "" {
				observed = formatTimeValue(a.UpdatedAt)
			}
			rows = append(rows, map[string]string{
				"source": "patch_attempt", "endpoint_id": rec.ID, "host": firstNonEmpty(rec.Host, a.Asset),
				"os": rec.OS, "os_version": rec.OSVersion,
				"update_id": firstNonEmpty(a.KB, a.TargetVersion, a.PackageName, a.ActionLabel),
				"revision":  "", "kb": a.KB, "package_name": a.PackageName,
				"title": a.ActionLabel, "vendor": "", "installed_version": firstNonEmpty(a.AfterVersion, a.TargetVersion),
				"offered_version": a.TargetVersion, "severity": "",
				"status": firstNonEmpty(a.ChangeOutcome, a.State), "observed_at": observed,
				"attempt_id": a.ID, "operation_id": a.OperationID, "campaign_id": ra.CampaignID,
				"receipt_ids": strings.Join(receiptMap[a.ID], ";"), "report_id": "",
				"freshness": "verified_attempt", "source_status": a.State,
			})
		}
	}
	filtered := filterPatchReportRows(rows, f,
		[]string{"os", "os_version", "platform"},
		[]string{"status", "state", "source", "source_status"},
		[]string{"severity"}, "observed_at", from, to, hasFrom, hasTo)
	sort.SliceStable(filtered, func(i, j int) bool {
		if filtered[i]["observed_at"] != filtered[j]["observed_at"] {
			return filtered[i]["observed_at"] > filtered[j]["observed_at"]
		}
		return filtered[i]["host"] < filtered[j]["host"]
	})
	cols := patchReportColumnList(
		"source", "Source", "endpoint_id", "Endpoint ID", "host", "Host", "os", "OS", "os_version", "OS version",
		"update_id", "Update ID", "revision", "Revision", "kb", "KB", "package_name", "Package",
		"title", "Title", "vendor", "Vendor", "installed_version", "Installed version",
		"offered_version", "Offered version", "severity", "Severity", "status", "Status",
		"observed_at", "Observed at", "attempt_id", "Attempt ID", "operation_id", "Operation ID",
		"campaign_id", "Campaign ID", "receipt_ids", "Receipt IDs", "report_id", "Report ID", "freshness", "Freshness",
		"source_status", "Source status",
	)
	summary := map[string]any{"installed_rows": len(filtered)}
	return patchReportTable{Columns: cols, Rows: filtered, Summary: summary}, nil
}

func (s *Server) buildReceiptsReport(ctx context.Context, data *patchSnapshotData, meta scopedReportMeta, f patchReportFilters, from, to time.Time, hasFrom, hasTo bool) (patchReportTable, error) {
	receipts := []remediate.VerificationReceipt{}
	if s.remediate != nil {
		items, err := s.remediate.AllReceipts(ctx, 100000)
		if err != nil {
			return patchReportTable{}, fmt.Errorf("load verification receipts: %w", err)
		}
		receipts = items
	}
	attemptScope := map[string]patchops.ReportAttempt{}
	if s.patchops != nil {
		if atts, err := s.patchops.ReportAttempts(ctx, 100000); err == nil {
			for _, ra := range atts {
				attemptScope[ra.ID] = ra
			}
		}
	}
	rows := make([]map[string]string, 0, len(receipts))
	outcomes := map[string]int{}
	for _, r := range receipts {
		if ra, ok := attemptScope[r.AttemptID]; ok && r.AttemptID != "" {
			if !meta.includes(ra.AgentID, ra.Asset) {
				continue
			}
		} else if !meta.includes("", r.Asset) {
			continue
		}
		rec := meta.recByHost[strings.ToLower(strings.TrimSpace(r.Asset))]
		severity := meta.severityMap[r.ItemID]
		if severity == "" && r.VulnerabilityID != "" {
			severity = meta.severityByAV[strings.ToLower(strings.TrimSpace(r.Asset))+"|"+strings.ToUpper(strings.TrimSpace(r.VulnerabilityID))]
		}
		outcomes[r.Outcome]++
		rows = append(rows, map[string]string{
			"receipt_id": r.ID, "attempt_id": r.AttemptID, "action_id": r.ActionID,
			"verification_task_id":      r.VerificationTaskID,
			"verification_task_attempt": strconv.Itoa(r.VerificationTaskAttempt),
			"verification_sequence":     strconv.FormatInt(r.VerificationSequence, 10),
			"boot_id":                   r.BootID, "item_id": r.ItemID, "asset": r.Asset, "host": r.Asset,
			"os": rec.OS, "os_version": rec.OSVersion, "vulnerability_id": r.VulnerabilityID,
			"product": r.Product, "action_label": r.ActionLabel, "outcome": r.Outcome,
			"status": r.Outcome, "severity": severity,
			"reason": r.Reason, "evidence_scope": r.EvidenceScope,
			"reporting_report_id": r.ReportingReportID, "baseline_report_id": r.BaselineReportID,
			"verification_report_id":       r.VerificationReportID,
			"verification_report_finished": r.VerificationReportEnded,
			"finding_first_seen":           formatTimeValue(r.FindingFirstSeen),
			"finding_last_seen":            formatTimeValue(r.FindingLastSeen),
			"verified_at":                  formatTimeValue(r.VerifiedAt), "source": r.Source,
			"actor": r.Actor, "created_at": formatTimeValue(r.CreatedAt),
		})
	}
	filtered := filterPatchReportRows(rows, f,
		[]string{"os", "os_version"}, []string{"outcome", "status", "severity", "source", "evidence_scope"},
		[]string{"severity"}, "verified_at", from, to, hasFrom, hasTo)
	rank := map[string]int{
		remediate.OutcomeStillPresent: 0, remediate.OutcomeInconclusive: 1,
		remediate.OutcomeRolledBack: 2, "pending": 3, remediate.OutcomeVerified: 4,
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		ri, iok := rank[filtered[i]["outcome"]]
		rj, jok := rank[filtered[j]["outcome"]]
		if !iok {
			ri = 40
		}
		if !jok {
			rj = 40
		}
		if ri != rj {
			return ri < rj
		}
		return filtered[i]["verified_at"] > filtered[j]["verified_at"]
	})
	cols := patchReportColumnList(
		"receipt_id", "Receipt ID", "attempt_id", "Attempt ID", "action_id", "Action ID",
		"verification_task_id", "Verification task ID", "verification_task_attempt", "Verification task attempt",
		"verification_sequence", "Verification sequence", "boot_id", "Boot ID", "item_id", "Item ID",
		"asset", "Asset", "host", "Host", "os", "OS", "os_version", "OS version",
		"vulnerability_id", "Vulnerability ID", "product", "Product", "action_label", "Action",
		"outcome", "Outcome", "status", "Status", "severity", "Severity", "reason", "Reason",
		"evidence_scope", "Evidence scope", "reporting_report_id", "Reporting report ID",
		"baseline_report_id", "Baseline report ID", "verification_report_id", "Verification report ID",
		"verification_report_finished", "Verification report finished",
		"finding_first_seen", "Finding first seen", "finding_last_seen", "Finding last seen",
		"verified_at", "Verified at", "source", "Source", "actor", "Actor", "created_at", "Created at",
	)
	summary := map[string]any{"receipts": len(filtered), "by_outcome": outcomes}
	return patchReportTable{Columns: cols, Rows: filtered, Summary: summary}, nil
}

func patchReportSnapshotScopeKey(p *patchReportPayload) string {
	switch p.Scope.Type {
	case "group":
		return "group:" + strings.ToLower(strings.TrimSpace(p.Scope.GroupID))
	case "policy":
		if strings.HasPrefix(p.Policy.Source, "patch_policy:") {
			ref := strings.TrimPrefix(p.Policy.Source, "patch_policy:")
			if i := strings.Index(ref, "@"); i >= 0 {
				ref = ref[:i]
			}
			return "policy:" + strings.ToLower(strings.TrimSpace(ref))
		}
	}
	return p.Scope.Type
}

func patchReportDigest(payload *patchReportPayload) (string, error) {
	canonical, err := json.Marshal(struct {
		SnapshotID  string              `json:"snapshot_id"`
		Kind        string              `json:"kind"`
		GeneratedAt time.Time           `json:"generated_at"`
		Timezone    string              `json:"timezone"`
		Scope       patchmetrics.Scope  `json:"scope"`
		Policy      patchmetrics.Policy `json:"policy"`
		Filters     patchReportFilters  `json:"filters"`
		Columns     []patchReportColumn `json:"columns"`
		Rows        []map[string]string `json:"rows"`
	}{
		SnapshotID: payload.SnapshotID, Kind: payload.Kind, GeneratedAt: payload.GeneratedAt,
		Timezone: payload.Timezone, Scope: payload.Scope, Policy: payload.Policy,
		Filters: payload.Filters, Columns: payload.Columns, Rows: payload.Rows,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (s *Server) persistPatchReportSnapshot(ctx context.Context, actor string, payload *patchReportPayload) error {
	id, err := newPatchReportSnapshotID()
	if err != nil {
		return err
	}
	payload.SnapshotID = id
	payload.Digest = ""
	digest, err := patchReportDigest(payload)
	if err != nil {
		return err
	}
	payload.Digest = digest
	blob, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	snap := patchmetrics.ReportSnapshot{
		ID: id, Kind: payload.Kind, ScopeKey: patchReportSnapshotScopeKey(payload),
		PolicyKey: payload.Policy.Key, FilterKey: payload.Filters.key(),
		GeneratedAt: payload.GeneratedAt, CreatedBy: actor, RowCount: len(payload.Rows),
		Digest: payload.Digest, Payload: blob,
	}
	if err := patchmetrics.SaveReportSnapshot(ctx, s.store.DB(), snap); err != nil {
		return err
	}
	if removed, err := patchmetrics.PruneReportSnapshots(ctx, s.store.DB(), payload.GeneratedAt.AddDate(0, 0, -90), 500); err == nil && removed > 0 {
		s.log.Info("pruned old patch report snapshots", "removed", removed)
	}
	return nil
}

func (s *Server) loadPatchReportSnapshot(ctx context.Context, id string) (*patchReportPayload, error) {
	snap, err := patchmetrics.GetReportSnapshot(ctx, s.store.ReadDB(), id)
	if err != nil {
		return nil, err
	}
	var payload patchReportPayload
	if err := json.Unmarshal(snap.Payload, &payload); err != nil {
		return nil, fmt.Errorf("stored report snapshot is unreadable: %w", err)
	}
	if payload.SnapshotID == "" {
		payload.SnapshotID = snap.ID
	}
	if payload.Digest == "" {
		payload.Digest = snap.Digest
	}
	// Verify the persisted payload digest before trusting it for an export or
	// historical view; a corrupted snapshot fails closed. The digest covers the
	// stable primitive report fields; summary/items are reconstructed views.
	storedDigest := payload.Digest
	computed, err := patchReportDigest(&payload)
	if err != nil {
		return nil, err
	}
	if storedDigest != computed {
		return nil, fmt.Errorf("stored report snapshot digest mismatch")
	}
	return &payload, nil
}

func paginatePatchReportPayload(p *patchReportPayload, page, pageSize int) *patchReportPayload {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 50
	}
	if pageSize > 200 {
		pageSize = 200
	}
	total := len(p.Rows)
	pages := (total + pageSize - 1) / pageSize
	if pages < 1 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	start := (page - 1) * pageSize
	end := start + pageSize
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	copyPayload := *p
	copyPayload.Rows = make([]map[string]string, end-start)
	copy(copyPayload.Rows, p.Rows[start:end])
	copyPayload.Total = total
	copyPayload.Page = page
	copyPayload.PageSize = pageSize
	return &copyPayload
}

func parsePatchReportFilters(q map[string][]string) patchReportFilters {
	first := func(key string) string {
		if vals := q[key]; len(vals) > 0 {
			return strings.TrimSpace(vals[0])
		}
		return ""
	}
	return patchReportFilters{
		Group: first("group"), Policy: first("policy"), OS: first("os"),
		Status: first("status"), Severity: first("severity"),
		From: first("from"), To: first("to"), Q: first("q"),
	}
}

func (s *Server) handlePatchReports(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := strings.TrimSpace(q.Get("kind"))
	if kind == "" {
		kind = "coverage"
	}
	if !patchReportKinds[kind] {
		writeError(w, http.StatusBadRequest, "invalid_report_kind", "kind must be one of coverage, compliance, urgent, attention, deployments, installed or receipts")
		return
	}
	page, pageSize := 1, 50
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "invalid_pagination", "page must be a positive integer")
			return
		}
		page = n
	}
	if raw := strings.TrimSpace(q.Get("page_size")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "invalid_pagination", "page_size must be between 1 and 200")
			return
		}
		pageSize = n
	}
	ctx := r.Context()
	if sid := strings.TrimSpace(q.Get("snapshot_id")); sid != "" {
		payload, err := s.loadPatchReportSnapshot(ctx, sid)
		if err != nil {
			writeError(w, http.StatusNotFound, "report_snapshot_not_found", "no stored patch report snapshot with that id")
			return
		}
		if payload.Kind != kind {
			writeError(w, http.StatusBadRequest, "snapshot_kind_mismatch", "snapshot kind is "+payload.Kind+", not "+kind)
			return
		}
		writeJSON(w, http.StatusOK, paginatePatchReportPayload(payload, page, pageSize))
		return
	}
	filters := parsePatchReportFilters(q)
	payload, err := s.buildPatchReport(ctx, kind, filters)
	if err != nil {
		if writePatchRequestError(w, err) {
			return
		}
		s.log.Warn("build patch report failed", "kind", kind, "err", err)
		writeError(w, http.StatusInternalServerError, "patch_report_error", err.Error())
		return
	}
	if err := s.persistPatchReportSnapshot(ctx, s.actorName(r), payload); err != nil {
		s.log.Warn("persist patch report snapshot failed", "kind", kind, "err", err)
		writeError(w, http.StatusInternalServerError, "patch_report_snapshot_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, paginatePatchReportPayload(payload, page, pageSize))
}

func (s *Server) handlePatchReportExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := strings.TrimSpace(q.Get("kind"))
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if !validatePatchReportExport(w, kind, format) {
		return
	}
	ctx := r.Context()
	var payload *patchReportPayload
	if sid := strings.TrimSpace(q.Get("snapshot_id")); sid != "" {
		loaded, err := s.loadPatchReportSnapshot(ctx, sid)
		if err != nil {
			writeError(w, http.StatusNotFound, "report_snapshot_not_found", "no stored patch report snapshot with that id")
			return
		}
		if loaded.Kind != kind {
			writeError(w, http.StatusBadRequest, "snapshot_kind_mismatch", "snapshot kind is "+loaded.Kind+", not "+kind)
			return
		}
		payload = loaded
	} else {
		filters := parsePatchReportFilters(q)
		built, err := s.buildPatchReport(ctx, kind, filters)
		if err != nil {
			if writePatchRequestError(w, err) {
				return
			}
			s.log.Warn("build patch report export failed", "kind", kind, "err", err)
			writeError(w, http.StatusInternalServerError, "patch_report_error", err.Error())
			return
		}
		if err := s.persistPatchReportSnapshot(ctx, s.actorName(r), built); err != nil {
			s.log.Warn("persist patch report snapshot failed", "kind", kind, "err", err)
			writeError(w, http.StatusInternalServerError, "patch_report_snapshot_error", err.Error())
			return
		}
		payload = built
	}
	if len(payload.Rows) > 100000 {
		writeError(w, http.StatusBadRequest, "export_too_large", "report exceeds 100000 rows; narrow the endpoint group or filters")
		return
	}
	s.audit(r, "patch.report_export", payload.SnapshotID,
		fmt.Sprintf("kind=%s format=%s rows=%d policy=%s", payload.Kind, format, len(payload.Rows), payload.Policy.Key))
	writePatchReportPayloadExport(w, payload, format)
}

func writePatchReportPayloadExport(w http.ResponseWriter, payload *patchReportPayload, format string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="clanker-guard-patch-`+payload.Kind+`.`+format+`"`)
	if format == "json" {
		writeJSON(w, http.StatusOK, payload)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	writer := csv.NewWriter(w)
	metaHead := []string{"generated_at", "scope_type", "group_id", "scope_label", "policy_key"}
	colHead := make([]string, 0, len(payload.Columns))
	for _, c := range payload.Columns {
		colHead = append(colHead, c.Key)
	}
	tail := []string{"snapshot_id", "digest", "timezone", "filter_key"}
	_ = writer.Write(append(append(metaHead, colHead...), tail...))
	for _, row := range payload.Rows {
		vals := make([]string, 0, len(colHead))
		for _, c := range payload.Columns {
			vals = append(vals, row[c.Key])
		}
		record := append([]string{
			payload.GeneratedAt.UTC().Format(time.RFC3339), payload.Scope.Type, payload.Scope.GroupID,
			payload.Scope.Label, payload.Policy.Key,
		}, vals...)
		record = append(record, payload.SnapshotID, payload.Digest, payload.Timezone, payload.Filters.key())
		_ = writer.Write(report.NeutraliseCSVCells(record))
	}
	writer.Flush()
}

func (s *Server) handlePatchReportSnapshots(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind := strings.TrimSpace(q.Get("kind"))
	if kind != "" && !patchReportKinds[kind] {
		writeError(w, http.StatusBadRequest, "invalid_report_kind", "unsupported patch report kind")
		return
	}
	limit := 50
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "invalid_pagination", "limit must be between 1 and 200")
			return
		}
		limit = n
	}
	from, hasFrom, ferr := parsePatchReportTime(q.Get("from"), false)
	if ferr != nil {
		writeError(w, http.StatusBadRequest, "invalid_time_filter", ferr.Error())
		return
	}
	to, hasTo, terr := parsePatchReportTime(q.Get("to"), true)
	if terr != nil {
		writeError(w, http.StatusBadRequest, "invalid_time_filter", terr.Error())
		return
	}
	if hasFrom && hasTo && to.Before(from) {
		writeError(w, http.StatusBadRequest, "invalid_time_filter", "from must not be after to")
		return
	}
	items, err := patchmetrics.ListReportSnapshots(r.Context(), s.store.ReadDB(), kind, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "patch_report_snapshots_error", err.Error())
		return
	}
	out := make([]patchmetrics.ReportSnapshot, 0, len(items))
	for _, item := range items {
		if (hasFrom || hasTo) && !timeInRange(item.GeneratedAt, from, to, hasFrom, hasTo) {
			continue
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": out, "total": len(out), "limit": limit, "timezone": patchReportTimezone,
		"range": map[string]any{"from": q.Get("from"), "to": q.Get("to")},
	})
}
