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
	// NtQuerySystemInformation(SystemTimeOfDayInformation) returns
	// STATUS_INFO_LENGTH_MISMATCH unless the output buffer is exactly the
	// 48-byte SYSTEM_TIMEOFDAY_INFORMATION structure; a larger buffer is not
	// accepted. Verified live on Windows Server 2022/2019 and Windows 11.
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
