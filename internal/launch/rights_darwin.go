// SPDX-License-Identifier: BSD-3-Clause

package launch

import (
	"errors"
	"syscall"
)

// rightsRefused reports the errors with which XNU refuses a receive whose
// descriptors it could not install: EMSGSIZE on Darwin 27 (measured locally),
// EMFILE on the macOS of GitHub's macos-latest runner (measured in CI). Both
// leave the bytes to read again: soreceive_ctl unlinks and frees the control
// part only, and a stream socket's data is not dropped on that error
// (xnu bsd/kern/uipc_socket.c, uipc_usrreq.c unp_externalize).
func rightsRefused(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.EMFILE)
}
