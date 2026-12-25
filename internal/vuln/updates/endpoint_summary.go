package updates

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// EndpointUpdateCounts is the per-endpoint observation summary used by the
// canonical endpoint read API. Eligible counts only offered observations whose
// source snapshot is fresh_complete; offered counts all offered observations
// including stale/partial/unreachable sources (which remain non-deployable).
type EndpointUpdateCounts struct {
	Total      int `json:"total"`
	Offered    int `json:"offered"`
	Eligible   int `json:"eligible"`
	Excluded   int `json:"excluded"`
	Hidden     int `json:"hidden"`
	Installed  int `json:"installed"`
	Superseded int `json:"superseded"`
	Unknown    int `json:"unknown"`
	// RequiredMissing counts distinct offered update identities on this
	// endpoint that satisfy the shared default required-security policy and
	// have fresh_complete evidence. Other states remain visible in counts.
	RequiredMissing int            `json:"required_missing"`
	States          map[string]int `json:"states,omitempty"`
	SourceStatuses  map[string]int `json:"source_statuses,omitempty"`
}

// EndpointUpdateSummary is the read-only update picture for one endpoint
// identity (agent:<id> or host:<host>). Reported is false when no observation
// or source snapshot exists; its status is unknown and never compliant.
type EndpointUpdateSummary struct {
	EndpointID   string                    `json:"endpoint_id"`
	Host         string                    `json:"host,omitempty"`
	AgentID      string                    `json:"agent_id,omitempty"`
	EndpointOS   string                    `json:"endpoint_os,omitempty"`
	Provider     string                    `json:"provider,omitempty"`
	Platform     string                    `json:"platform,omitempty"`
	Providers    []string                  `json:"providers,omitempty"`
	Status       string                    `json:"status"`
	Freshness    string                    `json:"freshness"`
	Reported     bool                      `json:"reported"`
	Stale        bool                      `json:"stale"`
	Reason       string                    `json:"reason,omitempty"`
	ObservedAt   *time.Time                `json:"observed_at,omitempty"`
	MetadataTime *time.Time                `json:"metadata_time,omitempty"`
	Sources      []model.UpdateSourceState `json:"sources,omitempty"`
	Counts       EndpointUpdateCounts      `json:"counts"`
}

func updateFreshnessLabel(status string) string {
	switch status {
	case model.UpdateSourceFreshComplete:
		return "fresh"
	case model.UpdateSourceStale:
		return "stale"
	case model.UpdateSourcePartial:
		return "partial"
	case model.UpdateSourceUnsupported:
		return "unsupported"
	case model.UpdateSourceUnreachable:
		return "unavailable"
	default:
		return "unknown"
	}
}

// EndpointSummaries returns per-endpoint update source status and candidate
// counts in bounded queries, avoiding per-endpoint N+1 reads for endpoint lists.
func (s *Store) EndpointSummaries(ctx context.Context) (map[string]EndpointUpdateSummary, error) {
	out := map[string]EndpointUpdateSummary{}
	if s == nil || s.db == nil {
		return out, nil
	}
	srcRows, err := s.db.QueryContext(ctx, `SELECT endpoint_id, host, agent_id, endpoint_os, provider, platform,
		source, status, reason, freshness, fresh_complete, observed_at, metadata_time, report_id,
		task_id, task_attempt, sequence, boot_id, candidate_count
		FROM update_endpoint_sources ORDER BY endpoint_id, provider, source`)
	if err != nil {
		return nil, err
	}
	var reasonsByEndpoint = map[string][]string{}
	for srcRows.Next() {
		var src model.UpdateSourceState
		var fresh int
		var observed, metaS string
		if err := srcRows.Scan(&src.EndpointID, &src.Host, &src.AgentID, &src.EndpointOS, &src.Provider,
			&src.Platform, &src.Source, &src.Status, &src.Reason, &src.Freshness, &fresh, &observed,
			&metaS, &src.ReportID, &src.TaskID, &src.TaskAttempt, &src.Sequence, &src.BootID, &src.CandidateCount); err != nil {
			srcRows.Close()
			return nil, err
		}
		src.FreshComplete = fresh != 0
		src.Fresh = src.FreshComplete
		src.ObservedAt = cleanTime(observed)
		if metaS != "" {
			if t, perr := time.Parse(time.RFC3339, metaS); perr == nil {
				src.MetadataTime = &t
			}
		}
		sum := out[src.EndpointID]
		if sum.EndpointID == "" {
			sum = EndpointUpdateSummary{
				EndpointID: src.EndpointID,
				Counts:     EndpointUpdateCounts{States: map[string]int{}, SourceStatuses: map[string]int{}},
			}
		}
		sum.Reported = true
		if sum.Host == "" {
			sum.Host, sum.AgentID, sum.EndpointOS = src.Host, src.AgentID, src.EndpointOS
		}
		if sum.Platform == "" {
			sum.Platform = src.Platform
		}
		if sum.Provider == "" {
			sum.Provider = src.Provider
		}
		providers := append(sum.Providers, src.Provider)
		sort.Strings(providers)
		sum.Providers = uniqueSorted(providers)
		if len(sum.Providers) == 1 {
			sum.Provider = sum.Providers[0]
		} else if len(sum.Providers) > 1 {
			sum.Provider = "mixed"
		}
		sum.Sources = append(sum.Sources, src)
		if src.Reason != "" {
			reasonsByEndpoint[src.EndpointID] = append(reasonsByEndpoint[src.EndpointID], src.Reason)
		}
		if sum.ObservedAt == nil || src.ObservedAt.After(*sum.ObservedAt) {
			t := src.ObservedAt
			sum.ObservedAt = &t
		}
		if src.MetadataTime != nil && (sum.MetadataTime == nil || src.MetadataTime.After(*sum.MetadataTime)) {
			t := *src.MetadataTime
			sum.MetadataTime = &t
		}
		out[src.EndpointID] = sum
	}
	if err := srcRows.Err(); err != nil {
		srcRows.Close()
		return nil, err
	}
	srcRows.Close()
	for id, sum := range out {
		sum.Status = aggregateSourceStatus(sum.Sources)
		if sum.Status == "" {
			sum.Status = model.UpdateSourceUnknown
		}
		sum.Freshness = updateFreshnessLabel(sum.Status)
		sum.Stale = sum.Status != model.UpdateSourceFreshComplete
		reasons := uniqueSorted(reasonsByEndpoint[id])
		sum.Reason = strings.Join(reasons, "; ")
		out[id] = sum
	}
	// Cross-tab observations by endpoint/state/source-status so eligible means
	// offered AND fresh_complete without ever marking stale/unknown eligible.
	obsRows, err := s.db.QueryContext(ctx, `SELECT endpoint_id, lower(state), lower(source_status), COUNT(*)
		FROM update_endpoint_observations GROUP BY endpoint_id, lower(state), lower(source_status)`)
	if err != nil {
		return nil, err
	}
	for obsRows.Next() {
		var endpointID, state, sourceStatus string
		var n int
		if err := obsRows.Scan(&endpointID, &state, &sourceStatus, &n); err != nil {
			obsRows.Close()
			return nil, err
		}
		sum, ok := out[endpointID]
		if !ok {
			sum = EndpointUpdateSummary{
				EndpointID: endpointID, Status: model.UpdateSourceUnknown,
				Freshness: "unknown", Stale: true,
				Counts: EndpointUpdateCounts{States: map[string]int{}, SourceStatuses: map[string]int{}},
			}
		}
		if sum.Counts.States == nil {
			sum.Counts.States = map[string]int{}
		}
		if sum.Counts.SourceStatuses == nil {
			sum.Counts.SourceStatuses = map[string]int{}
		}
		sum.Counts.Total += n
		sum.Counts.States[state] += n
		sum.Counts.SourceStatuses[sourceStatus] += n
		switch state {
		case model.UpdateStateOffered:
			sum.Counts.Offered += n
			if sourceStatus == model.UpdateSourceFreshComplete {
				sum.Counts.Eligible += n
			}
		case model.UpdateStateExcluded:
			sum.Counts.Excluded += n
		case model.UpdateStateHidden:
			sum.Counts.Hidden += n
		case model.UpdateStateInstalled:
			sum.Counts.Installed += n
		case model.UpdateStateSuperseded:
			sum.Counts.Superseded += n
		default:
			sum.Counts.Unknown += n
		}
		out[endpointID] = sum
	}
	if err := obsRows.Err(); err != nil {
		obsRows.Close()
		return nil, err
	}
	obsRows.Close()
	// Requirement counts for the shared default required-security policy:
	// offered + fresh_complete + critical/high + (Security classification or
	// at least one CVE). Keep this predicate identical to
	// patchmetrics.RequiredCandidate.
	if reqRows, rerr := s.db.QueryContext(ctx, `SELECT o.endpoint_id, COUNT(DISTINCT o.catalog_id)
		FROM update_endpoint_observations o
		JOIN update_catalog uc ON uc.id = o.catalog_id
		WHERE o.state = 'offered' AND o.source_status = 'fresh_complete'
		  AND lower(uc.severity) IN ('critical', 'high')
		  AND (EXISTS (SELECT 1 FROM json_each(uc.classifications_json) WHERE lower(value) LIKE '%security%')
		       OR (uc.cves_json IS NOT NULL AND trim(uc.cves_json) NOT IN ('', '[]')))
		GROUP BY o.endpoint_id`); rerr == nil {
		for reqRows.Next() {
			var endpointID string
			var n int
			if scanErr := reqRows.Scan(&endpointID, &n); scanErr != nil {
				break
			}
			if sum, ok := out[endpointID]; ok {
				sum.Counts.RequiredMissing = n
				out[endpointID] = sum
			}
		}
		reqRows.Close()
	}
	// Ensure deterministic source ordering.
	for id, sum := range out {
		sort.Slice(sum.Sources, func(i, j int) bool {
			if sum.Sources[i].Provider != sum.Sources[j].Provider {
				return sum.Sources[i].Provider < sum.Sources[j].Provider
			}
			return sum.Sources[i].Source < sum.Sources[j].Source
		})
		out[id] = sum
	}
	return out, nil
}
