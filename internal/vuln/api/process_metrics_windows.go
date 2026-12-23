//go:build windows

package api

// processCPUSeconds is omitted on Windows rather than fabricated.
func processCPUSeconds() float64 { return -1 }
