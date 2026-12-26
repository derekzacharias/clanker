//go:build !windows

package agent

import "os"

// defaultElevated reports the effective privilege of the current process on
// Unix-like systems. Managed package adapters require root; a user watcher or
// user service reports non-elevated and is blocked from advertising managed
// execution.
func defaultElevated() bool {
	return os.Geteuid() == 0
}
