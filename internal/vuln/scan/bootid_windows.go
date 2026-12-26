//go:build windows

package scan

import (
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// hostBootID returns the stable FILETIME boot marker for this Windows boot.
// NtQuerySystemInformation(SystemTimeOfDayInformation) requires the exact
// 48-byte SYSTEM_TIMEOFDAY_INFORMATION buffer (larger buffers fail with
// STATUS_INFO_LENGTH_MISMATCH).
func hostBootID() string {
	var info [48]byte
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
