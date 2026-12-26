//go:build windows

package agent

import (
	"os/exec"
	"syscall"
)

// configureCommand detaches fixed adapter children (PowerShell/WUA) from a
// headless service pseudo-console. Launching PowerShell inside the managed
// ONSTART SYSTEM task's headless conhost otherwise fails during DLL init with
// STATUS_DLL_INIT_FAILED (0xc0000142).
func configureCommand(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
