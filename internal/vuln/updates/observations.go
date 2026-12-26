package updates

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// DetailedObservation is one endpoint update observation joined with the
// deduplicated catalog metadata needed by shared patch metrics and endpoint
// missing-update tables.
type DetailedObservation struct {
	CatalogID            string     `json:"catalog_id"`
	IdentityKey          string     `json:"identity_key"`
	EndpointID           string     `json:"endpoint_id"`
	Host                 string     `json:"host"`
	AgentID              string     `json:"agent_id,omitempty"`
	Provider             string     `json:"provider"`
	Platform             string     `json:"platform"`
	Source               string     `json:"source"`
	State                string     `json:"state"`
	SourceStatus         string     `json:"source_status"`
	Freshness            string     `json:"freshness,omitempty"`
	ObservedAt           time.Time  `json:"observed_at"`
	MetadataTime         *time.Time `json:"metadata_time,omitempty"`
	InstalledVersion     string     `json:"installed_version,omitempty"`
	OfferedVersion       string     `json:"offered_version,omitempty"`
	ExpectedRestart      bool       `json:"expected_restart,omitempty"`
	UpdateID             string     `json:"update_id"`
	Revision             string     `json:"revision,omitempty"`
	PackageName          string     `json:"package_name,omitempty"`
	Architecture         string     `json:"architecture,omitempty"`
	KB                   string     `json:"kb,omitempty"`
	TargetVersion        string     `json:"target_version,omitempty"`
	TargetBuild          string     `json:"target_build,omitempty"`
	Title                string     `json:"title,omitempty"`
	Vendor               string     `json:"vendor,omitempty"`
	Severity             string     `json:"severity"`
	Classifications      []string   `json:"classifications,omitempty"`
	CVEs                 []string   `json:"cves,omitempty"`
	EffectiveDisposition string     `json:"effective_disposition,omitempty"`
	DispositionExpired   bool       `json:"disposition_expired,omitempty"`
}

func decodeStringList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func mergeUniqueStrings(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range lists {
		for _, raw := range list {
			v := strings.TrimSpace(raw)
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// AllObservations returns all endpoint observation rows joined with catalog
// metadata in one bounded query. It is additive and does not change the
// existing catalog/endpoint read methods.
func (s *Store) AllObservations(ctx context.Context) ([]DetailedObservation, error) {
	if s == nil || s.db == nil {
		return []DetailedObservation{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT o.catalog_id, uc.identity_key, o.endpoint_id, o.host, o.agent_id,
		o.provider, uc.platform, o.source, o.state, o.source_status, o.freshness, o.observed_at,
		o.metadata_time, o.installed_version, o.offered_version, o.expected_restart, o.cves_json,
		uc.update_id, uc.revision, uc.package_name, uc.architecture, uc.kb, uc.target_version,
		uc.target_build, uc.title, uc.vendor, uc.severity, uc.classifications_json, uc.cves_json
		FROM update_endpoint_observations o
		JOIN update_catalog uc ON uc.id = o.catalog_id
		ORDER BY o.endpoint_id, o.catalog_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DetailedObservation{}
	for rows.Next() {
		var d DetailedObservation
		var observed, metaS, obsCVEs, classJSON, catCVEs string
		var expected int
		if err := rows.Scan(&d.CatalogID, &d.IdentityKey, &d.EndpointID, &d.Host, &d.AgentID, &d.Provider, &d.Platform,
			&d.Source, &d.State, &d.SourceStatus, &d.Freshness, &observed, &metaS,
			&d.InstalledVersion, &d.OfferedVersion, &expected, &obsCVEs,
			&d.UpdateID, &d.Revision, &d.PackageName, &d.Architecture, &d.KB, &d.TargetVersion,
			&d.TargetBuild, &d.Title, &d.Vendor, &d.Severity, &classJSON, &catCVEs); err != nil {
			return nil, err
		}
		d.ExpectedRestart = expected != 0
		d.ObservedAt = cleanTime(observed)
		if strings.TrimSpace(metaS) != "" {
			if t, perr := time.Parse(time.RFC3339, metaS); perr == nil {
				u := t.UTC()
				d.MetadataTime = &u
			}
		}
		d.Classifications = decodeStringList(classJSON)
		d.CVEs = mergeUniqueStrings(decodeStringList(obsCVEs), decodeStringList(catCVEs))
		out = append(out, d)
	}
	return out, rows.Err()
}

// Ensure model is referenced so the shared observation types stay aligned with
// the update model constants.
var _ = model.UpdateStateOffered
