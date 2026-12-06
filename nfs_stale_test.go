// SPDX-License-Identifier: BSD-3-Clause

//go:build !nonfs

package main

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/go-filesystems/nfs"
)

// RFC 1813 §2.5: a handle that no longer names a valid object is answered
// NFS3ERR_STALE. A share that is removed, re-pointed at another image or
// created again under its old name is such an object: its old handles must be
// STALE, and must never resolve to whatever file now sits at the same path.
const nfs3ErrStale = 70

// nfsLookup is LOOKUP (RFC 1813 §3.3.3) of name in dir: the status, and the
// handle when it is 0.
func nfsLookup(t *testing.T, addr string, dir []byte, name string) (uint32, []byte) {
	t.Helper()
	res := nfsRPC(t, addr, 100003, 3, 3, append(xdrOpaque(dir), xdrOpaque([]byte(name))...))
	if len(res) < 4 {
		t.Fatalf("LOOKUP: % x", res)
	}
	if st := getBE32(res); st != 0 {
		return st, nil
	}
	n := int(getBE32(res[4:]))
	if n > len(res)-8 {
		t.Fatalf("LOOKUP: short handle: % x", res)
	}
	return 0, append([]byte(nil), res[8:8+n]...)
}

// nfsReadAll is READ (RFC 1813 §3.3.6) of the first 4 KiB of fh: the status
// and the bytes.
func nfsReadAll(t *testing.T, addr string, fh []byte) (uint32, string) {
	t.Helper()
	args := append(xdrOpaque(fh), xdrU32(0, 0, 4096)...)
	res := nfsRPC(t, addr, 100003, 3, 6, args)
	if len(res) < 4 {
		t.Fatalf("READ: % x", res)
	}
	if st := getBE32(res); st != 0 {
		return st, ""
	}
	off := 8 // status, post_op_attr's bool
	if getBE32(res[4:]) == 1 {
		off += 84 // fattr3
	}
	if len(res) < off+12 {
		t.Fatalf("READ: short: % x", res)
	}
	n := int(getBE32(res[off:])) // count; eof, then the opaque data
	data := res[off+8:]
	if len(data) < 4 || n > len(data)-4 {
		t.Fatalf("READ: short data: % x", res)
	}
	return 0, string(data[4 : 4+n])
}

// nfsFileHandle mounts export and returns the handle of its file name, having
// read it once to be sure it was the file it claims to be.
func nfsFileHandle(t *testing.T, addr, export, name, want string) (root, fh []byte) {
	t.Helper()
	root = nfsMount(t, addr, export)
	st, fh := nfsLookup(t, addr, root, name)
	if st != 0 {
		t.Fatalf("control: LOOKUP %s%s: status %d", export, name, st)
	}
	if st, got := nfsReadAll(t, addr, fh); st != 0 || got != want {
		t.Fatalf("control: READ %s%s: status %d, %q, want %q", export, name, st, got, want)
	}
	return root, fh
}

// shareNamed is the current share called name.
func shareNamed(t *testing.T, srv *server, name string) *share {
	t.Helper()
	for _, sh := range srv.currentShares() {
		if sh.name == name {
			return sh
		}
	}
	t.Fatalf("no share %q", name)
	return nil
}

// openAs opens the blocks the way a reload does, over the shares now served.
func openAs(t *testing.T, srv *server, blocks ...shareBlock) []*share {
	t.Helper()
	next, err := srv.openShares(blocks, srv.currentShares())
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func staleServer(t *testing.T) (srv *server, addr string, imgs map[string]string) {
	t.Helper()
	if protocolByName("nfs") == nil {
		t.Skip("built without nfs")
	}
	dir := t.TempDir()
	imgs = map[string]string{
		"a": image(t, dir, "a.img", map[string]string{"/x.txt": "AAAA"}),
		"b": image(t, dir, "b.img", map[string]string{"/x.txt": "BBBB"}),
		"c": image(t, dir, "c.img", map[string]string{"/x.txt": "CCCC"}),
	}
	srv, addrs := runServer(t, fmt.Sprintf(`share "d" { image = %q }
share "e" { image = %q }
serve "nfs" { addr = "127.0.0.1:0" }
`, hclPath(imgs["a"]), hclPath(imgs["c"])))
	return srv, addrs["nfs"], imgs
}

// Re-pointing a share, which swaps the backend under its name, turns its old
// handles STALE -- the root and the files -- and a READ on one never returns
// the new image's bytes.
func TestARepointedShareAnswersItsOldHandlesStale(t *testing.T) {
	srv, addr, imgs := staleServer(t)
	root, fh := nfsFileHandle(t, addr, "/d", "x.txt", "AAAA")
	eroot, efh := nfsFileHandle(t, addr, "/e", "x.txt", "CCCC")

	d := shareNamed(t, srv, "d").block
	d.Image = imgs["b"]
	if _, err := srv.swap(openAs(t, srv, d, shareNamed(t, srv, "e").block)); err != nil {
		t.Fatal(err)
	}

	for what, h := range map[string][]byte{"root": root, "file": fh} {
		if st := nfsGetattr(t, addr, h); st != nfs3ErrStale {
			t.Errorf("GETATTR on the old %s handle after re-pointing: status %d, want %d (STALE)", what, st, nfs3ErrStale)
		}
	}
	if st, got := nfsReadAll(t, addr, fh); st != nfs3ErrStale || got != "" {
		t.Errorf("READ on the old file handle after re-pointing: status %d, %q: want STALE and no bytes (BBBB would be the wrong file)", st, got)
	}
	if st, _ := nfsLookup(t, addr, root, "x.txt"); st != nfs3ErrStale {
		t.Errorf("LOOKUP in the old root handle after re-pointing: status %d, want STALE", st)
	}

	// The new image is served under a new handle.
	nfsFileHandle(t, addr, "/d", "x.txt", "BBBB")
	// An untouched share keeps its handles, root and file.
	if st := nfsGetattr(t, addr, eroot); st != 0 {
		t.Errorf("an untouched share's root handle after the swap: status %d", st)
	}
	if st, got := nfsReadAll(t, addr, efh); st != 0 || got != "CCCC" {
		t.Errorf("an untouched share's file handle after the swap: status %d, %q", st, got)
	}
}

// Removing a share, and creating one under its name again over the SAME image,
// still turns the old handles STALE: a deleted and re-created share is another
// object, and the old driver was closed with the old share.
func TestARemovedShareAnswersItsOldHandlesStale(t *testing.T) {
	srv, addr, imgs := staleServer(t)
	root, fh := nfsFileHandle(t, addr, "/d", "x.txt", "AAAA")
	d := shareNamed(t, srv, "d").block
	eShare := shareNamed(t, srv, "e")

	if _, err := srv.swap(openAs(t, srv, eShare.block)); err != nil {
		t.Fatal(err)
	}
	for what, h := range map[string][]byte{"root": root, "file": fh} {
		if st := nfsGetattr(t, addr, h); st != nfs3ErrStale {
			t.Errorf("GETATTR on the %s handle of a removed share: status %d, want %d (STALE)", what, st, nfs3ErrStale)
		}
	}
	if st, got := nfsReadAll(t, addr, fh); st != nfs3ErrStale || got != "" {
		t.Errorf("READ on the file handle of a removed share: status %d, %q", st, got)
	}

	// Created again under the same name, over the same bytes.
	d.Image = imgs["a"]
	if _, err := srv.swap(openAs(t, srv, d, shareNamed(t, srv, "e").block)); err != nil {
		t.Fatal(err)
	}
	if st := nfsGetattr(t, addr, root); st != nfs3ErrStale {
		t.Errorf("GETATTR on the old root handle after the share came back: status %d, want STALE", st)
	}
	if st, got := nfsReadAll(t, addr, fh); st != nfs3ErrStale || got != "" {
		t.Errorf("READ on the old file handle after the share came back: status %d, %q", st, got)
	}
	nfsFileHandle(t, addr, "/d", "x.txt", "AAAA")
}

// Two shares never alias: a handle minted by one is the file of that share
// and no other, even when the other holds a file at the same path.
func TestTwoSharesNeverAliasHandles(t *testing.T) {
	srv, addr, _ := staleServer(t)
	_, dfh := nfsFileHandle(t, addr, "/d", "x.txt", "AAAA")
	_, efh := nfsFileHandle(t, addr, "/e", "x.txt", "CCCC")
	if bytes.Equal(dfh, efh) {
		t.Fatal("two shares minted the same handle for x.txt")
	}
	dn, en := shareNamed(t, srv, "d").nfsNonce, shareNamed(t, srv, "e").nfsNonce
	if len(dn) != 16 || bytes.Equal(dn, en) {
		t.Fatalf("export identities: %x and %x", dn, en)
	}
	// Both survive a swap that changes nothing, and still name their own file.
	if _, err := srv.swap(srv.currentShares()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		fh   []byte
		want string
	}{{dfh, "AAAA"}, {efh, "CCCC"}} {
		if st, got := nfsReadAll(t, addr, c.fh); st != 0 || got != c.want {
			t.Errorf("after an unchanged swap: status %d, %q, want %q", st, got, c.want)
		}
	}
}

// A removed share is released from the process's HandleState: the next
// generation prunes it, so the state does not keep every filesystem it ever
// served (and a closed driver) for the life of the process.
func TestARemovedShareIsPrunedFromTheHandleState(t *testing.T) {
	dropped := make(chan int, 16)
	prev := pruneNFSHandles
	pruneNFSHandles = func(hs *nfs.HandleState, s *nfs.Server) int {
		n := prev(hs, s)
		dropped <- n
		return n
	}
	t.Cleanup(func() { pruneNFSHandles = prev })

	srv, addr, _ := staleServer(t)
	nfsFileHandle(t, addr, "/d", "x.txt", "AAAA")
	if _, err := srv.swap(openAs(t, srv, shareNamed(t, srv, "e").block)); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case n := <-dropped:
			if n == 1 {
				return
			}
			if n > 1 {
				t.Fatalf("one share removed, %d exports pruned", n)
			}
		case <-deadline:
			t.Fatal("no generation pruned the removed share")
		}
	}
}

// A share carried over by a reload keeps its identity: the nonce travels with
// the driver (adopt), and a re-created one draws another.
func TestAnAdoptedShareKeepsItsExportIdentity(t *testing.T) {
	srv, _, imgs := staleServer(t)
	cur := shareNamed(t, srv, "d")
	same := openAs(t, srv, cur.block)
	if !bytes.Equal(same[0].nfsNonce, cur.nfsNonce) {
		t.Errorf("an adopted share changed identity: %x -> %x", cur.nfsNonce, same[0].nfsNonce)
	}
	// Re-pointed at an image no share serves, so it is opened afresh rather
	// than adopted from another share -- and closing it closes nothing live.
	moved := cur.block
	moved.Image = imgs["b"]
	other := openAs(t, srv, moved)
	t.Cleanup(func() { other[0].close() })
	if other[0].fsys == cur.fsys || bytes.Equal(other[0].nfsNonce, cur.nfsNonce) {
		t.Errorf("a re-pointed share kept the old identity: %x", other[0].nfsNonce)
	}
}
