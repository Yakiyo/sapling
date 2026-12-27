//go:build e2e

package tests

import (
	"os/exec"
	"syscall"
)

// A Windows process cannot be sent Ctrl+C alone, but a process that leads its
// own group can be sent Ctrl+Break, which Go programs receive as an interrupt.

func prepareStop(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
}

func requestStop(cmd *exec.Cmd) error {
	ok, _, err := syscall.NewLazyDLL("kernel32.dll").NewProc("GenerateConsoleCtrlEvent").
		Call(syscall.CTRL_BREAK_EVENT, uintptr(cmd.Process.Pid))
	if ok == 0 {
		return err
	}
	return nil
}
