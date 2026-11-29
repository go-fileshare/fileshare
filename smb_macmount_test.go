// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && macmount && !nosmb

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The macOS kernel client against the server: `go test -tags macmount -run
// TestMacMount .` Each case mounts with mount_smbfs and asks smbutil what the
// session ended up with. The control (nothing required) is what makes the
// required case mean something: macOS offers encryption either way, and says
// SMB_CURR_ENCRYPT_ALGORITHM only for a session that uses it.
//
// The password is made up for this run and dies with it; it is in the mount URL
// because mount_smbfs takes it nowhere else.
func TestMacMountSigningAndEncryption(t *testing.T) {
	for _, tc := range []struct {
		name, extra       string
		signing, encrypts bool
	}{
		{"required", "require_signing = true\n  require_encryption = true\n", true, true},
		{"signing only", "require_signing = true\n  require_encryption = false\n", true, false},
		{"loopback default", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := make([]byte, 12)
			rand.Read(buf)
			pw := hex.EncodeToString(buf)
			dir := t.TempDir()
			img := image(t, dir, "d.img", map[string]string{"/hello.txt": "signed and sealed\n"})
			pwf := write(t, dir, "alice.pw", pw+"\n")
			body := fmt.Sprintf("user \"alice\" { password_file = %q }\nshare \"d\" { image = %q }\nserve \"smb\" {\n  addr = \"127.0.0.1:0\"\n  %s}\n",
				hclPath(pwf), hclPath(img), tc.extra)
			r := start(t, body)
			_, port, _ := net.SplitHostPort(r.addrs["smb"])

			mnt := filepath.Join(dir, "mnt")
			if err := os.Mkdir(mnt, 0o755); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("mount_smbfs", fmt.Sprintf("//alice:%s@127.0.0.1:%s/d", pw, port), mnt).CombinedOutput(); err != nil {
				t.Fatalf("mount_smbfs: %v\n%s\n%s", err, out, r.out.String())
			}
			t.Cleanup(func() { exec.Command("umount", mnt).Run() })
			got, err := os.ReadFile(filepath.Join(mnt, "hello.txt"))
			if err != nil || string(got) != "signed and sealed\n" {
				t.Fatalf("read through the mount: %q, %v", got, err)
			}
			raw, err := exec.Command("smbutil", "statshares", "-m", mnt).CombinedOutput()
			if err != nil {
				t.Fatalf("smbutil statshares: %v\n%s", err, raw)
			}
			out := string(raw)
			signing := strings.Contains(out, "SIGNING_REQUIRED              TRUE")
			// "OFF" is what a session that does not encrypt shows; AES-128-GCM what
			// one that does.
			encrypts := strings.Contains(out, "SMB_CURR_ENCRYPT_ALGORITHM") &&
				!strings.Contains(out, "SMB_CURR_ENCRYPT_ALGORITHM    OFF")
			t.Logf("SIGNING_REQUIRED=%v SIGNING_ON=%v SMB_CURR_ENCRYPT_ALGORITHM=%v", signing,
				strings.Contains(out, "SIGNING_ON                    TRUE"), encrypts)
			if signing != tc.signing || encrypts != tc.encrypts {
				t.Errorf("signing required %v, encrypting %v; want %v and %v\n%s", signing, encrypts, tc.signing, tc.encrypts, out)
			}
		})
	}
}
