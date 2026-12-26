//go:build windows

package agent

// Linux package adapters do not run on Windows; these stubs keep the shared
// adapter source cross-buildable. Any call fails closed through the adapter's
// platform/manager validation before reaching these helpers.
func defaultPendingRestart() (bool, string) { return false, "" }

func defaultDiskFree(string) (uint64, error) { return 1 << 40, nil }

func defaultCheckPackageLocks(string) error { return nil }
