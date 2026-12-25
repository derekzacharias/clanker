//go:build windows

package service

import "golang.org/x/sys/windows"

// defaultServiceElevated reports whether the current Windows token is elevated.
func defaultServiceElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}
