// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix

package main

import "os"

// signalReload does nothing where there is no SIGHUP: hangups never receives.
func signalReload(*os.Process) {}
