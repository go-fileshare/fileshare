// SPDX-License-Identifier: BSD-3-Clause

//go:build !nosql && !nowebdav && !windows

package main

import (
	"database/sql"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A running --isolate child is a server, not a bare protocol loop: it reads its
// directory again on the interval the configuration gives, so a password that
// changed (or a person who left) reaches it. Without that loop a child keeps
// answering for whoever was there when it started.
func TestIsolatedChildReloadsItsDirectory(t *testing.T) {
	needUsers(t)
	t.Setenv("FILESHARE_LISTENER", "")
	dir := t.TempDir()
	dsn := sqliteWith(t, dir, `
create table staff (login text primary key, secret text);
insert into staff values ('alice', 'hunter2');
`)
	tree := filepath.Join(dir, "tree")
	os.MkdirAll(tree, 0o755)
	write(t, tree, "a.txt", "secret")
	cfgPath := write(t, dir, "c.hcl", fmt.Sprintf(`reload = "1s"
users "sql" {
  driver   = "sqlite"
  dsn_file = %q
  users    = "select login, secret from staff"
}
share "t" {
  directory = %q
  allow     = ["alice"]
}
serve "webdav" {
  addr      = "127.0.0.1:0"
  plaintext = true
}
`, hclPath(dsn), hclPath(tree)))
	db, err := sql.Open("sqlite", strings.TrimSpace(readFile(t, dsn)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	root := newRootCmd()
	root.SetArgs([]string{"--config", cfgPath, "serve-one", "--protocol", "webdav", "--addr", addr, "--serve-index", "0", "--share-only", "t"})
	said := &safeBuffer{}
	root.SetOut(said)
	root.SetErr(io.Discard)
	done := make(chan error, 1)
	go func() { done <- root.Execute() }()
	get := func(password string) int {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/t/a.txt", nil)
		req.SetBasicAuth("alice", password)
		res, err := reloadClient.Do(req)
		if err != nil {
			return 0
		}
		res.Body.Close()
		return res.StatusCode
	}
	deadline := time.Now().Add(20 * time.Second)
	for get("hunter2") != http.StatusOK {
		select {
		case err := <-done:
			t.Fatalf("serve-one returned: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the child never served alice")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := db.Exec(`update staff set secret = 'changed-password' where login = 'alice'`); err != nil {
		t.Fatal(err)
	}
	// Wait for the child to say it read the directory: asking with the new
	// password before that would be failed guesses, which the throttle counts.
	for !strings.Contains(said.String(), "changed alice") {
		if time.Now().After(deadline) {
			t.Fatalf("the child never read the changed password: no directory reload in a child; it said %q", said.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	for get("changed-password") != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatalf("the child never read the changed password: no directory reload in a child; it said %q", said.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}
