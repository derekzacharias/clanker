//go:build !windows

package agent

import "os/exec"

func configureCommand(*exec.Cmd) {}
