//go:build !windows

package service

import "os"

// defaultServiceElevated reports the real process privilege on Unix systems.
func defaultServiceElevated() bool {
	return os.Geteuid() == 0
}
