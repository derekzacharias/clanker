//go:build !windows

package agent

import (
	"os"
	"strings"
)

func platformBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
