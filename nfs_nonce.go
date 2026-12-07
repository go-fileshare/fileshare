// SPDX-License-Identifier: BSD-3-Clause

package main

import "crypto/rand"

// nfsNonceLen is the size of a share's NFS export identity.
const nfsNonceLen = 16

// newNFSNonce draws the identity a share's NFS export carries (nfs.ExportIdentity).
// 16 random bytes: two shares, or two lives of one name, never share one.
func newNFSNonce() []byte {
	b := make([]byte, nfsNonceLen)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand does not fail on supported platforms; a nonce that
		// were predictable would only weaken a STALE guarantee, not a
		// permission, but refuse to run on without entropy all the same.
		panic("fileshare: no entropy for an NFS export identity: " + err.Error())
	}
	return b
}
