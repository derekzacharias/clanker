//go:build !windows

package agent

import (
	"fmt"
	"os"
	"syscall"
)

func defaultPendingRestart() (bool, string) {
	for _, path := range []string{
		"/var/run/reboot-required",
		"/run/reboot-required",
		"/var/run/reboot-required.pkgs",
	} {
		if _, err := os.Stat(path); err == nil {
			return true, path
		}
	}
	return false, ""
}

func defaultDiskFree(path string) (uint64, error) {
	if path == "" {
		path = "/"
	}
	if _, err := os.Stat(path); err != nil {
		path = "/"
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil // #nosec G115 -- filesystem block counts and sizes are non-negative kernel values
}

func defaultCheckPackageLocks(manager string) error {
	var paths []string
	switch manager {
	case "apt":
		paths = []string{
			"/var/lib/dpkg/lock-frontend",
			"/var/lib/dpkg/lock",
			"/var/cache/apt/archives/lock",
			"/var/lib/apt/lists/lock",
		}
	case "dnf":
		paths = []string{"/var/run/dnf.pid", "/var/lib/rpm/.rpm.lock"}
	default:
		return nil
	}
	checked := 0
	for _, path := range paths {
		f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- fixed allowlisted package-manager lock paths; no scanned or user-controlled input
		if err != nil {
			// Missing lock files or permission-denied probes are left to the
			// native package manager; never create/delete/kill lock state.
			continue
		}
		checked++
		locked := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if locked != nil {
			_ = f.Close()
			if checked > 0 {
				return fmt.Errorf("package-manager lock is held at %s: %w", path, locked)
			}
			continue
		}
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
	return nil
}
