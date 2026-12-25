//go:build windows

package agent

import "golang.org/x/sys/windows"

// defaultElevated reports whether the current Windows token is elevated. The
// logon task and Startup fallback run with a standard user token and therefore
// report non-elevated capability; only a protected machine-level SYSTEM task
// reports elevated managed readiness.
func defaultElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
