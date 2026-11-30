// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
)

func boolp(b bool) *bool { return &b }

// A child serves the PARENT's validated serve block, whole: only the address
// is the listener the parent bound. One case per protocol, each naming the
// security fields that block carries.
func TestIsolatedChildKeepsEverySecurityField(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block serveBlock
		check func(t *testing.T, got serveBlock)
	}{
		{"webdav", serveBlock{Protocol: "webdav", Addr: ":8080", TLS: true, Plaintext: false,
			TrustedProxies: []string{"10.0.0.0/8"}, proxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
			func(t *testing.T, got serveBlock) {
				if !got.TLS {
					t.Error("webdav tls = true was dropped: the child would take passwords in the clear")
				}
			}},
		{"nfs", serveBlock{Protocol: "nfs", Addr: ":2049", TLS: true, ClientCAFile: "/ca.pem", Identity: "certificate",
			CRLURL: "https://crl.example/x.crl", CRLFile: "/x.crl", CRLCAFile: "/crlca.pem", CRLRefresh: "1h", CRLMaxAge: "24h", CRLStateFile: "/state"},
			func(t *testing.T, got serveBlock) {
				if got.ClientCAFile != "/ca.pem" || got.Identity != "certificate" || !got.TLS || got.CRLURL == "" || got.CRLStateFile == "" {
					t.Errorf("an NFS client-certificate setting was dropped: %+v", got)
				}
			}},
		{"smb", serveBlock{Protocol: "smb", Addr: ":445", NTLM: boolp(false), RequireSigning: boolp(true), RequireEncryption: boolp(true),
			TLS: true, Transport: "tcp", ClientCert: "required"},
			func(t *testing.T, got serveBlock) {
				if got.NTLM == nil || *got.NTLM {
					t.Error("smb ntlm = false was dropped: NTLM would be offered again")
				}
				if got.RequireSigning == nil || !*got.RequireSigning || got.RequireEncryption == nil || !*got.RequireEncryption {
					t.Error("smb signing or encryption requirement was dropped")
				}
			}},
		{"s3", serveBlock{Protocol: "s3", Addr: ":9000", STS: true, STSDuration: "1h", STSMaxDuration: "2h", StaticKeys: boolp(false), TLS: true},
			func(t *testing.T, got serveBlock) {
				if got.StaticKeys == nil || *got.StaticKeys || !got.STS {
					t.Error("s3 static_keys = false or sts was dropped: static keys would be accepted again")
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Another block of the same protocol and an unrelated one around it:
			// the index picks the right one.
			serves := []serveBlock{{Protocol: tc.name, Addr: ":1"}, tc.block, {Protocol: "other"}}
			got, err := childServeBlocks(serves, tc.name, "127.0.0.1:5555", 1)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].Addr != "127.0.0.1:5555" {
				t.Fatalf("got %+v", got)
			}
			want := tc.block
			want.Addr = "127.0.0.1:5555"
			if !reflect.DeepEqual(got[0], want) {
				t.Errorf("the child's block differs from the parent's beyond its address:\n got %+v\nwant %+v", got[0], want)
			}
			tc.check(t, got[0])
		})
	}
}

func TestIsolatedChildRefusesAWrongServeBlock(t *testing.T) {
	serves := []serveBlock{{Protocol: "smb"}}
	if _, err := childServeBlocks(serves, "webdav", ":1", -1); err == nil {
		t.Error("a protocol the configuration does not serve was accepted")
	}
	if _, err := childServeBlocks(serves, "smb", ":1", 3); err == nil {
		t.Error("an index out of range was accepted")
	}
	if _, err := childServeBlocks(serves, "webdav", ":1", 0); err == nil {
		t.Error("an index naming another protocol was accepted")
	}
}

// A protocol that serves no share gets no child: without --share-only a child
// keeps EVERY share.
func TestIsolatedParentRefusesAProtocolWithNoShares(t *testing.T) {
	cfg := &config{
		Shares: []shareBlock{{Name: "only-nfs", Protocols: []string{"nfs"}}},
		Serves: []serveBlock{{Protocol: "webdav", Addr: "127.0.0.1:0"}},
	}
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	childExe = func() (string, error) { return "/nonexistent/never-run", nil }
	t.Cleanup(func() { childExe = os.Executable })
	err = runIsolated(context.Background(), cfg, out, nil)
	if err == nil || !strings.Contains(err.Error(), "no share") {
		t.Fatalf("want a refusal naming the missing shares, got %v", err)
	}
}

func TestUnlessClosed(t *testing.T) {
	boom := errors.New("boom")
	if unlessClosed(nil) != nil || unlessClosed(net.ErrClosed) != nil || unlessClosed(fmt.Errorf("serve: %w", net.ErrClosed)) != nil {
		t.Error("a listener closed on purpose is a clean exit")
	}
	if got := unlessClosed(boom); got != boom {
		t.Errorf("a real failure was swallowed: %v", got)
	}
}

// A child told to serve a block the configuration does not have refuses.
func TestServeOneRefusesAMissingServeBlock(t *testing.T) {
	dir := t.TempDir()
	cfgPath := write(t, dir, "c.hcl", "share \"t\" {\n  directory = \""+hclPath(dir)+"\"\n}\nserve \"webdav\" {\n  addr = \"127.0.0.1:0\"\n  plaintext = true\n}\n")
	root := newRootCmd()
	root.SetArgs([]string{"--config", cfgPath, "serve-one", "--protocol", "webdav", "--addr", "127.0.0.1:0", "--serve-index", "7", "--share-only", "t"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "serve block") {
		t.Fatalf("want a refusal naming the serve block, got %v", err)
	}
}

// And a child started without --share-only refuses, whoever started it.
func TestServeOneRequiresShareOnly(t *testing.T) {
	dir := t.TempDir()
	cfgPath := write(t, dir, "c.hcl", "share \"t\" {\n  directory = \""+hclPath(dir)+"\"\n}\nserve \"webdav\" {\n  addr = \"127.0.0.1:0\"\n  plaintext = true\n}\n")
	root := newRootCmd()
	root.SetArgs([]string{"--config", cfgPath, "serve-one", "--protocol", "webdav", "--addr", "127.0.0.1:0"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	err := root.Execute()
	if err == nil || !strings.Contains(err.Error(), "--share-only") {
		t.Fatalf("want a refusal naming --share-only, got %v", err)
	}
}
