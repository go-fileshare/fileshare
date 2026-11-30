// SPDX-License-Identifier: BSD-3-Clause

//go:build !nowebdav && !windows

package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// What the --isolate child (serve-one) does with a serve block that says
// tls = true: it keeps it.
func TestIsolatedChildKeepsTLS(t *testing.T) {
	needUsers(t)
	t.Setenv("FILESHARE_LISTENER", "")
	dir := t.TempDir()
	p := newPKI(t, dir)
	tree := filepath.Join(dir, "tree")
	os.MkdirAll(tree, 0o755)
	write(t, tree, "a.txt", "secret")
	alice := write(t, dir, "alice.pw", "hunter2\n")
	cfgPath := write(t, dir, "c.hcl", fmt.Sprintf(`user "alice" { password_file = %q }
share "t" {
  directory = %q
  allow     = ["alice"]
}
tls {
  cert_file = %q
  key_file  = %q
}
serve "webdav" {
  addr = "127.0.0.1:0"
  tls  = true
}
`, hclPath(alice), hclPath(tree), hclPath(p.certFile), hclPath(p.keyFile)))

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()

	root := newRootCmd()
	root.SetArgs([]string{"--config", cfgPath, "serve-one", "--protocol", "webdav", "--addr", addr, "--share-only", "t"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	done := make(chan error, 1)
	go func() { done <- root.Execute() }()

	deadline := time.Now().Add(15 * time.Second)
	var plain net.Conn
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("serve-one returned: %v", err)
		default:
		}
		if plain, err = net.Dial("tcp", addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if plain == nil {
		t.Fatal("the child never listened")
	}
	defer plain.Close()
	fmt.Fprintf(plain, "GET /t/a.txt HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWxpY2U6aHVudGVyMg==\r\n\r\n")
	plain.SetReadDeadline(time.Now().Add(5 * time.Second))
	res, err := http.ReadResponse(bufio.NewReader(plain), nil)
	if err == nil {
		b, _ := io.ReadAll(res.Body)
		t.Logf("plain HTTP on the tls = true port: %s, body %q", res.Status, b)
		if res.StatusCode == http.StatusOK {
			t.Error("the isolated child served the file, and took the password, in CLEARTEXT on a tls = true serve block")
		}
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr,
		&tls.Config{RootCAs: p.pool, ServerName: "localhost"})
	if err != nil {
		t.Errorf("a TLS client is refused by the isolated child: %v", err)
	} else {
		c.Close()
	}
}
