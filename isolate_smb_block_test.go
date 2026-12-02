// SPDX-License-Identifier: BSD-3-Clause

//go:build !nosmb

package main

import (
	"fmt"
	"testing"
)

// The SMB child keeps signing, encryption and ntlm = false from the parent's
// serve block: a dropped ntlm = false would leave NTLM answering in a process
// the configuration said refuses it.
func TestServeOneServesTheSMBBlock(t *testing.T) {
	dir := t.TempDir()
	kt, _ := ktFile(t, dir, "cifs/fs.example.org")
	top := fmt.Sprintf("kerberos {\n  realm  = %q\n  keytab = %q\n}\n", smbRealm, hclPath(kt))
	b := serveOneBlock(t, dir, "smb", top, "require_signing = true\n  require_encryption = true\n  ntlm = false")
	if b.RequireSigning == nil || !*b.RequireSigning || b.RequireEncryption == nil || !*b.RequireEncryption {
		t.Errorf("smb signing/encryption dropped: %+v", b)
	}
	if b.NTLM == nil || *b.NTLM {
		t.Errorf("smb ntlm = false dropped: the child would accept NTLM: %+v", b)
	}
}
