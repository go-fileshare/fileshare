// SPDX-License-Identifier: BSD-3-Clause

//go:build !nonfs

package main

import (
	"strings"
	"testing"
	"time"
)

// Only an identity newNFSNonce drew is an export identity: a nil one would be
// the same for every share built without it, and the STALE guarantee would go.
func TestAnNFSExportIdentityIsOneThatWasDrawn(t *testing.T) {
	for _, tc := range []struct {
		name  string
		nonce []byte
		ok    bool
	}{
		{"nil", nil, false},
		{"empty", []byte{}, false},
		{"one byte short", make([]byte, nfsNonceLen-1), false},
		{"one byte long", make([]byte, nfsNonceLen+1), false},
		{"drawn", newNFSNonce(), true},
	} {
		opt, err := nfsExportIdentity(&share{name: "photos", nfsNonce: tc.nonce})
		if tc.ok {
			if err != nil || opt == nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if err == nil || opt != nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), "photos") || !strings.Contains(err.Error(), "export identity") {
			t.Errorf("%s: the refusal does not say which share or what: %v", tc.name, err)
		}
	}
}

// ⛔ And the NFS server stops on one, rather than exporting the share under
// an identity it shares with others.
func TestAShareWithNoDrawnIdentityStopsTheNFSServer(t *testing.T) {
	p := protocolByName("nfs")
	if p == nil {
		t.Skip("built without NFS")
	}
	s := &server{cfg: &config{}, shares: []*share{{name: "open"}}}
	ln := listenLoopback(t)
	done := make(chan error, 1)
	go func() { done <- serveNFS(s, p, ln) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "export identity") {
			t.Fatalf("serveNFS = %v, want the export identity refused", err)
		}
	case <-time.After(5 * time.Second):
		ln.Close()
		<-done
		t.Fatal("serveNFS served a share whose export identity was never drawn")
	}
}
