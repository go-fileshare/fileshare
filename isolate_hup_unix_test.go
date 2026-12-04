// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package main

import (
	"os"
	"syscall"
)

func hangUpSelf() error { return syscall.Kill(os.Getpid(), syscall.SIGHUP) }
