// SPDX-License-Identifier: BSD-3-Clause

//go:build unix && !darwin

package launch

import (
	"syscall"
	"testing"
)

// Off macOS no error is taken for a refused receive: retrying it is safe
// only where the kernel is known to leave the bytes behind.
func TestRightsRefusedOnlyOnMacOS(t *testing.T) {
	for _, err := range []error{syscall.EMSGSIZE, syscall.EMFILE} {
		if rightsRefused(err) {
			t.Errorf("%v taken for a refusal off macOS", err)
		}
	}
}
