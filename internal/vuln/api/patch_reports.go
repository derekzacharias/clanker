package api

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

// Exports are constructed from one computed dashboard snapshot, so coverage
// and urgency have the same scope, policy and evidence definitions as the UI.
// Each download is a new current observation, not a historical reconstruction.
func validatePatchReportExport(w http.ResponseWriter, kind, format string) bool {
	switch kind {
	case "coverage", "urgent", "attention":
	default:
		writeError(w, http.StatusBadRequest, "invalid_report_kind", "kind must be coverage, urgent or attention")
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

type patchReportTable struct {
	Columns []string
	Rows    [][]string
	Items   any
}

func patchReportRows(s patchmetrics.Snapshot, kind string) patchReportTable {
	out := patchReportTable{Rows: [][]string{}}
	switch kind {
	case "coverage":
		c := s.Compliance
		pct := "unknown"
		if c.Percent != nil {
			pct = strconv.FormatFloat(*c.Percent, 'f', 2, 64)
		}
		out.Columns = []string{"metric", "value"}
		out.Rows = [][]string{
			{"compliance_percent", pct}, {"eligible_denominator", strconv.Itoa(c.Denominator)},
			{"compliant_endpoints", strconv.Itoa(c.CompliantEndpoints)}, {"non_compliant_endpoints", strconv.Itoa(c.NonCompliantEndpoints)},
			{"total_endpoints", strconv.Itoa(c.TotalEndpoints)}, {"required_update_pairs", strconv.Itoa(c.RequiredUpdatePairs)},
			{"not_assessed", strconv.Itoa(c.Coverage.NotAssessed)}, {"stale_or_partial", strconv.Itoa(c.Coverage.StaleOrPartial)},
			{"unreachable_or_unsupported", strconv.Itoa(c.Coverage.UnreachableOrUnsupported)}, {"unknown_evidence", strconv.Itoa(c.Coverage.UnknownEvidence)},
			{"excluded_endpoints", strconv.Itoa(c.Coverage.ExcludedEndpoints)},
		}
		out.Items = c
	case "urgent":
		out.Columns = []string{"catalog_id", "update_id", "title", "target_version", "severity", "affected_endpoints", "reasons", "deadline_status", "earliest_deadline", "cves"}
		for _, u := range s.UrgentDetails {
			deadline := ""
			if u.EarliestDeadline != nil {
				deadline = u.EarliestDeadline.UTC().Format(time.RFC3339)
			}
			out.Rows = append(out.Rows, []string{u.CatalogID, u.UpdateID, u.Title, u.TargetVersion, u.Severity, strconv.Itoa(u.AffectedEndpoints), strings.Join(u.Reasons, ";"), u.DeadlineStatus, deadline, strings.Join(u.CVEs, ";")})
		}
		out.Items = s.UrgentDetails
	case "attention":
		out.Columns = []string{"endpoint_id", "host", "reasons"}
		for _, v := range s.NeedsAttention.Items {
			out.Rows = append(out.Rows, []string{v.EndpointID, v.Host, strings.Join(v.Reasons, ";")})
		}
		out.Items = s.NeedsAttention.Items
	}
	return out
}

func writePatchReportExport(w http.ResponseWriter, s patchmetrics.Snapshot, kind, format string) {
	table := patchReportRows(s, kind)
	if len(table.Rows) > 100000 {
		writeError(w, http.StatusBadRequest, "export_too_large", "report exceeds 100000 rows; narrow the endpoint group")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="clanker-guard-patch-`+kind+`.`+format+`"`)
	if format == "json" {
		writeJSON(w, http.StatusOK, map[string]any{"kind": kind, "generated_at": s.GeneratedAt, "scope": s.Scope, "policy": s.Policy, "total": len(table.Rows), "items": table.Items})
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	writer := csv.NewWriter(w)
	_ = writer.Write(append([]string{"generated_at", "scope_type", "group_id", "scope_label", "policy_key"}, table.Columns...))
	for _, row := range table.Rows {
		_ = writer.Write(report.NeutraliseCSVCells(append([]string{s.GeneratedAt.UTC().Format(time.RFC3339), s.Scope.Type, s.Scope.GroupID, s.Scope.Label, s.Policy.Key}, row...)))
	}
	writer.Flush()
}
