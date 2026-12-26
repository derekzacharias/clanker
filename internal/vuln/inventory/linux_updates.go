package inventory

import (
	"context"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

// CollectLinuxUpdateSnapshots dispatches read-only native update discovery by
// the host's /etc/os-release. Unsupported distributions return an explicit
// unsupported snapshot without running package-manager commands.
func CollectLinuxUpdateSnapshots(ctx context.Context) ([]model.UpdateSnapshot, error) {
	raw, err := os.ReadFile("/etc/os-release") // #nosec G304 -- fixed host OS release path
	if err != nil {
		return []model.UpdateSnapshot{{
			Provider: "agent", Platform: runtime.GOOS, Source: "native", SourceKind: "unavailable",
			Status: model.UpdateSourceUnsupported, Reason: "cannot read /etc/os-release: " + err.Error(),
			CollectedAt: time.Now().UTC(),
		}}, err
	}
	fields, perr := ParseOSReleaseFields(strings.NewReader(string(raw)))
	if perr != nil {
		return []model.UpdateSnapshot{{
			Provider: "agent", Platform: runtime.GOOS, Source: "native", SourceKind: "unavailable",
			Status: model.UpdateSourceUnsupported, Reason: "cannot parse /etc/os-release: " + perr.Error(),
			CollectedAt: time.Now().UTC(),
		}}, perr
	}
	id := strings.ToLower(strings.TrimSpace(fields["ID"]))
	switch id {
	case "ubuntu", "debian":
		collector := &APTUpdateCollector{OSRelease: string(raw)}
		return collector.CollectUpdateSnapshots(ctx)
	case "rocky", "rhel", "almalinux", "centos", "ol", "fedora":
		collector := &DNFUpdateCollector{OSRelease: string(raw)}
		return collector.CollectUpdateSnapshots(ctx)
	default:
		return []model.UpdateSnapshot{{
			Provider: "agent", Platform: runtime.GOOS, Source: "native", SourceKind: "unavailable",
			Status:  model.UpdateSourceUnsupported,
			Reason:  "native available-update discovery is not supported for distribution " + firstNonEmpty(fields["PRETTY_NAME"], fields["ID"], "unknown"),
			Product: firstNonEmpty(fields["PRETTY_NAME"], fields["ID"]), CollectedAt: time.Now().UTC(),
		}}, nil
	}
}
