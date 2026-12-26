//go:build windows

package agent

import (
	"strings"
	"testing"
)

func TestPlatformBootIDReturnsStableWindowsMarker(t *testing.T) {
	first := platformBootID()
	if !strings.HasPrefix(first, "WINBOOT-") || len(first) < 12 {
		t.Fatalf("platformBootID() = %q, want WINBOOT-<filetime>", first)
	}
	if second := platformBootID(); second != first {
		t.Fatalf("platformBootID() changed within one boot: %q -> %q", first, second)
	}
}
