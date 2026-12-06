// SPDX-License-Identifier: BSD-3-Clause

//go:build !nonfs

package main

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/go-filesystems/nfs"
)

// withHandleState replaces how the process draws its HandleState for one test.
// Not parallel: the variable is the package's.
func withHandleState(t *testing.T, f func() (*nfs.HandleState, error)) {
	t.Helper()
	prev := newNFSHandleState
	newNFSHandleState = f
	t.Cleanup(func() { newNFSHandleState = prev })
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// ⛔ No handle state, no NFS. A server that served on without one would mint
// handles nothing can verify, and every client would go STALE on the next
// generation -- or, worse, resolve a handle no key vouches for.
func TestAHandleStateThatCannotBeDrawnStopsTheNFSServer(t *testing.T) {
	p := protocolByName("nfs")
	if p == nil {
		t.Skip("built without NFS")
	}
	boom := errors.New("no entropy")
	withHandleState(t, func() (*nfs.HandleState, error) { return nil, boom })

	s := &server{cfg: &config{}}
	if err := serveNFS(s, p, listenLoopback(t)); !errors.Is(err, boom) {
		t.Fatalf("serveNFS = %v, want %v", err, boom)
	}
	// Drawn once: the error is the process's answer, not retried per generation.
	if err := serveNFS(s, p, listenLoopback(t)); !errors.Is(err, boom) {
		t.Fatalf("second generation: serveNFS = %v, want %v", err, boom)
	}
}

// And a state the nfs package refuses stops it too, rather than serving with
// the bare per-Server key nfs would fall back to.
func TestAHandleStateTheServerRefusesStopsTheNFSServer(t *testing.T) {
	p := protocolByName("nfs")
	if p == nil {
		t.Skip("built without NFS")
	}
	withHandleState(t, func() (*nfs.HandleState, error) { return nil, nil })

	s := &server{cfg: &config{}}
	ln := listenLoopback(t)
	done := make(chan error, 1)
	go func() { done <- serveNFS(s, p, ln) }()
	select {
	case err := <-done:
		if !errors.Is(err, nfs.ErrHandleKey) {
			t.Fatalf("serveNFS = %v, want %v", err, nfs.ErrHandleKey)
		}
	case <-time.After(5 * time.Second):
		// It went on to serve: a refused state was ignored.
		ln.Close()
		<-done
		t.Fatal("serveNFS served on with a HandleState the server refused")
	}
}

// The key under the state comes from crypto/rand; if that fails, nothing is
// drawn and the error is what NFS stops with.
func TestAHandleKeyThatCannotBeDrawnIsTheError(t *testing.T) {
	boom := errors.New("no entropy")
	prev := newNFSHandleKey
	newNFSHandleKey = func() ([]byte, error) { return nil, boom }
	t.Cleanup(func() { newNFSHandleKey = prev })

	hs, err := drawNFSHandleState()
	if !errors.Is(err, boom) || hs != nil {
		t.Fatalf("drawNFSHandleState = %v, %v; want nil, %v", hs, err, boom)
	}
}

// One state per process: every generation gets the same one, so a handle
// minted by the first is verified by the next.
func TestEveryGenerationSharesOneHandleState(t *testing.T) {
	calls := 0
	withHandleState(t, func() (*nfs.HandleState, error) {
		calls++
		key, err := nfs.NewHandleKey()
		if err != nil {
			return nil, err
		}
		return nfs.NewHandleState(key)
	})
	s := &server{cfg: &config{}}
	a, err := s.nfsHandleState()
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.nfsHandleState()
	if err != nil {
		t.Fatal(err)
	}
	if a != b || a == nil {
		t.Fatalf("two generations got %p and %p, want one non-nil state", a, b)
	}
	if calls != 1 {
		t.Fatalf("drawn %d times, want 1", calls)
	}
}
