// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func boolp(b bool) *bool { return &b }

// needProtocols skips a test whose protocols this build leaves out (the no*
// build tags): a serve block for one the binary does not have is refused
// before a child could be asked about it.
func needProtocols(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		if protocolByName(n) == nil {
			t.Skipf("this build has no %s", n)
		}
	}
}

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
	// The refusal is an error, never a crash: a bad index must not be indexed.
	refused := func(protocol string, index int) (refused bool) {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("%s at index %d crashed instead of being refused: %v", protocol, index, r)
			}
		}()
		_, err := childServeBlocks(serves, protocol, ":1", index)
		return err != nil
	}
	if !refused("webdav", -1) {
		t.Error("a protocol the configuration does not serve was accepted")
	}
	if !refused("smb", 3) {
		t.Error("an index out of range was accepted")
	}
	if !refused("webdav", 0) {
		t.Error("an index naming another protocol was accepted")
	}
}

// With no protocol serving a share there is nothing to run.
func TestIsolatedParentRefusesWhenNothingServesAShare(t *testing.T) {
	needProtocols(t, "webdav", "nfs")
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
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = runIsolated(ctx, cfg, out, nil)
	if err == nil || !strings.Contains(err.Error(), "nothing to run") {
		t.Fatalf("want a refusal, got %v", err)
	}
}

// A protocol with no share gets no process and is said to; the others run.
func TestIsolatedParentSkipsAProtocolWithNoShares(t *testing.T) {
	needProtocols(t, "webdav", "nfs")
	cfg := &config{
		Shares: []shareBlock{{Name: "only-nfs", Protocols: []string{"nfs"}}},
		Serves: []serveBlock{{Protocol: "webdav", Addr: "127.0.0.1:0"}, {Protocol: "nfs", Addr: "127.0.0.1:0"}},
	}
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	childExe = func() (string, error) { return "/nonexistent/never-run", nil }
	t.Cleanup(func() { childExe = os.Executable })
	err = runIsolated(context.Background(), cfg, out, nil)
	if err == nil || !strings.HasPrefix(err.Error(), "nfs:") {
		t.Fatalf("the nfs child (which has shares) should have been tried and failed to start, got %v", err)
	}
	said, _ := os.ReadFile(out.Name())
	if !strings.Contains(string(said), "webdav") || !strings.Contains(string(said), "NOTHING") {
		t.Errorf("the skipped protocol was not announced: %q", said)
	}
}

// An ssf block is refused with --isolate, in the parent and in a child: one
// stream has one consumer.
func TestIsolateRefusesSSF(t *testing.T) {
	needProtocols(t, "webdav")
	cfg := &config{SSF: &ssfBlock{}, Shares: []shareBlock{{Name: "t"}}, Serves: []serveBlock{{Protocol: "webdav", Addr: "127.0.0.1:0"}}}
	childExe = func() (string, error) { return "/nonexistent/never-run", nil }
	t.Cleanup(func() { childExe = os.Executable })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runIsolated(ctx, cfg, os.Stdout, nil); err == nil || !strings.Contains(err.Error(), "ssf") {
		t.Errorf("the parent: %v", err)
	}
}

// A child refuses an ssf block and a share list that names nothing the
// configuration has, before it opens anything.
func TestServeOneRefusesSSFAndAnEmptyShareList(t *testing.T) {
	needProtocols(t, "webdav")
	dir := t.TempDir()
	serve := "serve \"webdav\" {\n  addr = \"127.0.0.1:0\"\n  plaintext = true\n}\n"
	share := "share \"t\" {\n  directory = \"" + hclPath(dir) + "\"\n}\n"
	for _, tc := range []struct {
		name, cfg, only, want string
	}{
		{"an ssf block", share + serve + "oidc {\n  issuer = \"https://idp.example\"\n  audience = \"fileshare\"\n  client_id = \"app\"\n}\nssf {\n  audience = \"a\"\n  state_file = \"" + hclPath(dir) + "/ssf.json\"\n  transmitter = \"https://x\"\n  token_file = \"" + hclPath(dir) + "/tok\"\n}\n", "t", "not run with --isolate"},
		{"no share of that name", share + serve, "nope", "no shares"},
	} {
		cfgPath := write(t, dir, "c.hcl", tc.cfg)
		root := newRootCmd()
		root.SetArgs([]string{"--config", cfgPath, "serve-one", "--protocol", "webdav", "--addr", "127.0.0.1:1", "--serve-index", "0", "--share-only", tc.only})
		root.SetOut(io.Discard)
		root.SetErr(io.Discard)
		err := root.Execute()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want a refusal naming %q, got %v", tc.name, tc.want, err)
		}
	}
}

// The exec'd child keeps what the PARENT's serve block says, on the path the
// command really takes: the configuration it is about to serve is asserted
// through the seam, one case per protocol.
func TestServeOneServesTheParentsBlock(t *testing.T) {
	dir := t.TempDir()
	p := newPKI(t, dir)
	for _, tc := range []struct {
		name, block string
		check       func(t *testing.T, b serveBlock)
	}{
		{"webdav", `tls = true`, func(t *testing.T, b serveBlock) {
			if !b.TLS {
				t.Error("tls = true was dropped")
			}
		}},
		{"nfs", fmt.Sprintf("tls = true\n  client_ca_file = %q", hclPath(p.caFile)), func(t *testing.T, b serveBlock) {
			if !b.TLS || b.ClientCAFile == "" {
				t.Errorf("nfs tls or client CA dropped: %+v", b)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			needProtocols(t, tc.name)
			tlsBlock := ""
			if strings.Contains(tc.block, "tls = true") {
				tlsBlock = fmt.Sprintf("tls {\n  cert_file = %q\n  key_file = %q\n}\n", hclPath(p.certFile), hclPath(p.keyFile))
			}
			tc.check(t, serveOneBlock(t, dir, tc.name, tlsBlock, tc.block))
		})
	}
}

// serveOneBlock runs `serve-one` for one protocol over a configuration made of
// a share, the given top-level blocks and one serve block, and returns the serve
// block the child is about to serve (seen through the childConfigured seam, so
// nothing is opened).
func serveOneBlock(t *testing.T, dir, protocol, top, block string) serveBlock {
	t.Helper()
	cfgPath := write(t, dir, protocol+".hcl", fmt.Sprintf("share \"t\" {\n  directory = %q\n}\n%sserve %q {\n  addr = \"127.0.0.1:0\"\n  %s\n}\n",
		hclPath(dir), top, protocol, block))
	var got *config
	stop := errors.New("stop before serving")
	childConfigured = func(c *config) error { got = c; return stop }
	t.Cleanup(func() { childConfigured = func(*config) error { return nil } })
	root := newRootCmd()
	root.SetArgs([]string{"--config", cfgPath, "serve-one", "--protocol", protocol, "--addr", "127.0.0.1:1", "--serve-index", "0", "--share-only", "t"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	if err := root.Execute(); !errors.Is(err, stop) {
		t.Fatalf("serve-one: %v", err)
	}
	if got == nil || len(got.Serves) != 1 || got.Serves[0].Addr != "127.0.0.1:1" {
		t.Fatalf("the child's serve blocks: %+v", got)
	}
	return got.Serves[0]
}

// A child told to serve a block the configuration does not have refuses.
func TestServeOneRefusesAMissingServeBlock(t *testing.T) {
	needProtocols(t, "webdav")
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
	needProtocols(t, "webdav")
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
