package inventory

import (
	"context"
	"os/exec"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

// EdgeExec runs one fixed read-only PowerShell probe. Tests substitute a fake.
type EdgeExec func(ctx context.Context, script string) ([]byte, error)

// DetectEdge probes installed Microsoft Edge (Stable/Beta/Dev/Canary paths),
// running msedge processes, publisher, and binary Authenticode validity. It is
// strictly read-only and never downloads, installs, changes policy or stops a
// process.
func DetectEdge(ctx context.Context, execFn EdgeExec) (winapps.InstalledEdge, string, error) {
	if execFn == nil {
		execFn = func(ctx context.Context, script string) ([]byte, error) {
			cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			return exec.CommandContext(cctx, "powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script).Output() // #nosec G204 -- fixed read-only Edge probe script, no scanned/user data interpolated
		}
	}
	raw, err := execFn(ctx, winapps.EdgeDetectionScript)
	if err != nil {
		return winapps.InstalledEdge{}, "", err
	}
	return winapps.ParseEdgeDetection(raw)
}
