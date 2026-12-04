// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package main

import (
	"os"
	"syscall"
)

// signalReload asks a child process to read its world again.
func signalReload(p *os.Process) {
	if p != nil {
		p.Signal(syscall.SIGHUP)
	}
}
