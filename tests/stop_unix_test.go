//go:build e2e && !windows

package tests

import (
	"os"
	"os/exec"
)

func prepareStop(*exec.Cmd) {}

func requestStop(cmd *exec.Cmd) error { return cmd.Process.Signal(os.Interrupt) }
