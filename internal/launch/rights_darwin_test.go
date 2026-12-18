// SPDX-License-Identifier: BSD-3-Clause

package launch

import (
	"fmt"
	"io"
	"syscall"
	"testing"
)

// Each macOS refuses a receive whose descriptors it could not install with
// its own error; the descriptor-limit test meets only the one of the machine
// it runs on.
func TestRightsRefusedOnEveryMacOS(t *testing.T) {
	for _, err := range []error{syscall.EMSGSIZE, syscall.EMFILE, fmt.Errorf("recvmsg: %w", syscall.EMFILE)} {
		if !rightsRefused(err) {
			t.Errorf("%v not taken for a refusal", err)
		}
	}
	for _, err := range []error{nil, syscall.EBADF, io.EOF} {
		if rightsRefused(err) {
			t.Errorf("%v taken for a refusal", err)
		}
	}
}
