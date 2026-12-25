//go:build windows

package agent

import (
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// platformBootID reads the Windows boot time from
// NtQuerySystemInformation(SystemTimeOfDayInformation); its first LARGE_INTEGER
// is the stable FILETIME of the last boot, so the marker changes exactly once
// per boot and does not vary with wall-clock adjustments during the session.
func platformBootID() string {
	var info [64]byte
	var returned uint32
	if err := windows.NtQuerySystemInformation(windows.SystemTimeOfDayInformation, unsafe.Pointer(&info[0]), uint32(len(info)), &returned); err != nil {
		return ""
	}
	boot := int64(binary.LittleEndian.Uint64(info[:8]))
	if boot == 0 {
		return ""
	}
	return fmt.Sprintf("WINBOOT-%x", uint64(boot))
}
