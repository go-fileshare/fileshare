// SPDX-License-Identifier: BSD-3-Clause

//go:build !nosmb

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cloudsoda/go-smb2"
)

// smbPolicyConfig is one image, one user, and an smb serve block with extra in
// it.
func smbPolicyConfig(t *testing.T, addr, extra string) string {
	t.Helper()
	dir := t.TempDir()
	img := image(t, dir, "d.img", map[string]string{"/hello.txt": "signed and sealed\n"})
	pw := write(t, dir, "alice.pw", "hunter2\n")
	return fmt.Sprintf("user \"alice\" { password_file = %q }\nshare \"d\" { image = %q }\nserve \"smb\" {\n  addr = %q\n%s}\n",
		hclPath(pw), hclPath(img), addr, extra)
}

func TestSMBPolicyConfig(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name, addr, extra string
		signing, encrypt  bool
	}{
		{"loopback default", "127.0.0.1:445", "", false, false},
		{"ipv6 loopback default", "[::1]:445", "", false, false},
		{"wildcard default", ":445", "", true, true},
		{"lan default", "192.168.1.5:445", "", true, true},
		{"lan opt out", "192.168.1.5:445", "require_signing = false\nrequire_encryption = false\n", false, false},
		{"lan signing only", "192.168.1.5:445", "require_encryption = false\n", true, false},
		{"loopback opt in", "127.0.0.1:445", "require_signing = true\nrequire_encryption = true\n", true, true},
		{"loopback encryption only", "127.0.0.1:445", "require_encryption = true\n", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg, err := loadConfig([]string{write(t, dir, "c.hcl", smbPolicyConfig(t, tc.addr, tc.extra))})
			if err != nil {
				t.Fatal(err)
			}
			b := cfg.serveBlockFor("smb")
			if b.requireSigning() != tc.signing || b.requireEncryption() != tc.encrypt {
				t.Errorf("signing=%v encryption=%v, want %v and %v", b.requireSigning(), b.requireEncryption(), tc.signing, tc.encrypt)
			}
		})
	}
	// The explicit values are read as pointers: false must not look like "left out".
	b := serveBlock{Addr: ":445", RequireSigning: &no, RequireEncryption: &yes}
	if b.requireSigning() || !b.requireEncryption() {
		t.Error("an explicit false on a public address was overridden by the default")
	}
	if got := (&serveBlock{Addr: ":445"}).smbPolicy(); got != "signing required, encryption required" {
		t.Errorf("policy line %q", got)
	}
	if got := (&serveBlock{Addr: "127.0.0.1:445"}).smbPolicy(); got != "signing not required, encryption not required" {
		t.Errorf("policy line %q", got)
	}
}

func TestSMBPolicyIsForSMB(t *testing.T) {
	for _, key := range []string{"require_signing", "require_encryption"} {
		for _, p := range protocols {
			if p.name == "smb" {
				continue
			}
			dir := t.TempDir()
			body := fmt.Sprintf("user \"alice\" { password_file = %q }\nshare \"d\" { image = %q }\nserve %q {\n  addr = \"127.0.0.1:1\"\n  %s = true\n}\n",
				hclPath(write(t, dir, "a.pw", "hunter2\n")), hclPath(image(t, dir, "d.img", nil)), p.name, key)
			_, err := loadConfig([]string{write(t, dir, "c.hcl", body)})
			if err == nil || !strings.Contains(err.Error(), "for SMB") {
				t.Errorf("serve %q with %s: %v", p.name, key, err)
			}
		}
	}
}

// negotiateSecurityMode sends a bare SMB 2.1 NEGOTIATE ([MS-SMB2] 2.2.3) and
// returns the SecurityMode of the answer (2.2.4): bit 0x0002 is
// SMB2_NEGOTIATE_SIGNING_REQUIRED, the server saying it insists.
func negotiateSecurityMode(t *testing.T, addr string) uint16 {
	t.Helper()
	hdr := make([]byte, 64)
	copy(hdr, "\xfeSMB")
	binary.LittleEndian.PutUint16(hdr[4:], 64) // StructureSize
	binary.LittleEndian.PutUint16(hdr[12:], 0) // Command: NEGOTIATE
	binary.LittleEndian.PutUint16(hdr[14:], 1) // CreditRequest
	body := make([]byte, 36+2)
	binary.LittleEndian.PutUint16(body[0:], 36) // StructureSize
	binary.LittleEndian.PutUint16(body[2:], 1)  // DialectCount
	binary.LittleEndian.PutUint16(body[4:], 1)  // SecurityMode: signing enabled, not required
	binary.LittleEndian.PutUint16(body[36:], 0x0210)
	msg := append(hdr, body...)
	frame := append([]byte{0, 0, 0, byte(len(msg))}, msg...)

	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(frame); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 4+64+4)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	if st := binary.LittleEndian.Uint32(resp[4+8:]); st != 0 {
		t.Fatalf("NEGOTIATE answered status %#x", st)
	}
	return binary.LittleEndian.Uint16(resp[4+64+2:])
}

// dialSMB dials with the client's own choices; it returns the mounted share or
// the refusal.
func dialSMB(addr string, n smb2.Negotiator) (*smb2.Share, func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	d := &smb2.Dialer{Initiator: &smb2.NTLMInitiator{User: "alice", Password: "hunter2"}, Negotiator: n}
	s, err := d.Dial(ctx, addr)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	fs, err := s.Mount("d")
	if err != nil {
		s.Logoff()
		cancel()
		return nil, nil, err
	}
	return fs, func() { fs.Umount(); s.Logoff(); cancel() }, nil
}

func TestSMBRequiresSigningAndEncryption(t *testing.T) {
	needUsers(t)
	const smb210 = 0x0210
	r := start(t, smbPolicyConfig(t, "127.0.0.1:0", "require_signing = true\nrequire_encryption = true\n"))
	addr := r.addrs["smb"]
	said(t, r, "smb: signing required, encryption required")

	// [MS-SMB2] 3.3.5.4: the NEGOTIATE response says signing is required, whatever
	// the client asked for.
	if got := negotiateSecurityMode(t, addr); got&0x0002 == 0 {
		t.Errorf("SecurityMode %#x: signing is not required", got)
	}

	// A client that can sign and encrypt works, whether or not it asked for signing.
	for _, n := range []smb2.Negotiator{{RequireMessageSigning: true}, {}} {
		fs, done, err := dialSMB(addr, n)
		if err != nil {
			t.Fatalf("compliant client %+v: %v", n, err)
		}
		b, err := fs.ReadFile("hello.txt")
		done()
		if err != nil || string(b) != "signed and sealed\n" {
			t.Errorf("compliant client read %q, %v", b, err)
		}
	}

	// 3.3.5.5 steps 1-2: a client that cannot encrypt (SMB 2.1) is refused at
	// SESSION_SETUP.
	if fs, done, err := dialSMB(addr, smb2.Negotiator{SpecifiedDialect: smb210}); err == nil {
		done()
		_ = fs
		t.Error("an SMB 2.1 client, which cannot encrypt, was let in")
	}
}

// The control: with nothing required, the same SMB 2.1 client is served and the
// NEGOTIATE does not insist, so the tests above measure the options.
func TestSMBNothingRequiredOnLoopback(t *testing.T) {
	needUsers(t)
	r := start(t, smbPolicyConfig(t, "127.0.0.1:0", ""))
	addr := r.addrs["smb"]
	said(t, r, "smb: signing not required, encryption not required")
	if got := negotiateSecurityMode(t, addr); got&0x0002 != 0 {
		t.Errorf("SecurityMode %#x: signing is required on loopback by default", got)
	}
	_, done, err := dialSMB(addr, smb2.Negotiator{SpecifiedDialect: 0x0210})
	if err != nil {
		t.Fatalf("SMB 2.1 on loopback with nothing required: %v", err)
	}
	done()
}

// Signing alone leaves a client that cannot encrypt in.
func TestSMBSigningWithoutEncryption(t *testing.T) {
	needUsers(t)
	r := start(t, smbPolicyConfig(t, "127.0.0.1:0", "require_signing = true\n"))
	addr := r.addrs["smb"]
	if got := negotiateSecurityMode(t, addr); got&0x0002 == 0 {
		t.Errorf("SecurityMode %#x: signing is not required", got)
	}
	_, done, err := dialSMB(addr, smb2.Negotiator{SpecifiedDialect: 0x0210})
	if err != nil {
		t.Fatalf("a signing client on SMB 2.1 with encryption not required: %v", err)
	}
	done()
}

func TestSMBPolicyInCheck(t *testing.T) {
	needUsers(t)
	dir := t.TempDir()
	out, err := execute(t, "check", write(t, dir, "c.hcl", smbPolicyConfig(t, "192.168.1.5:445", "require_encryption = false\n")))
	if err != nil {
		t.Fatal(err)
	}
	if want := "SMB asks of every client: signing required, encryption not required"; !strings.Contains(out, want) {
		t.Errorf("check does not say %q:\n%s", want, out)
	}
}
