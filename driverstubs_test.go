package main

import (
	"errors"
	"os"
	"strings"
	"testing"

	filesystem "github.com/go-filesystems/interface"
)

// plainFS is the minimum driver: the Filesystem and no optional capability.
// The lock wrapper itself, and its capability and fsync tests, live in
// github.com/go-filesystems/lockedfs.
type plainFS struct{}

func (plainFS) Close() error                                  { return nil }
func (plainFS) ReadFile(string) ([]byte, error)               { return nil, nil }
func (plainFS) ListDir(string) ([]filesystem.DirEntry, error) { return nil, nil }
func (plainFS) Stat(string) (filesystem.Stat, error)          { return filesystem.NewStat(0o644, 0, 1), nil }
func (plainFS) WriteFile(string, []byte, os.FileMode) error   { return nil }
func (plainFS) ReadLink(string) (string, error)               { return "", nil }
func (plainFS) MkDir(string, os.FileMode) error               { return nil }
func (plainFS) DeleteFile(string) error                       { return nil }
func (plainFS) DeleteDir(string) error                        { return nil }
func (plainFS) Rename(string, string) error                   { return nil }

// ownSyncFS is a driver with a Sync of its own, as hfsplus's Volume is.
type ownSyncFS struct {
	plainFS
	n   int
	err error
}

func (o *ownSyncFS) Sync() error { o.n++; return o.err }

// The per-person tree SFTP is served from syncs every share the person may
// write, names the ones that fail, leaves a read-only share alone, and serves
// nothing to a session that has been revoked.
func TestUnionFSSyncReachesTheWritableShares(t *testing.T) {
	ok, bad, ro := &ownSyncFS{}, &ownSyncFS{err: errors.New("EIO")}, &ownSyncFS{}
	u := &unionFS{entries: []unionEntry{
		{name: "fine", fsys: ok},
		{name: "broken", fsys: bad},
		{name: "frozen", fsys: ro, readOnly: true},
		{name: "plain", fsys: plainFS{}},
	}}
	err := u.Sync()
	if err == nil || !errors.Is(err, bad.err) || !strings.Contains(err.Error(), "broken") || strings.Contains(err.Error(), "fine") {
		t.Errorf("Sync = %v, want only the broken share's EIO, named", err)
	}
	if ok.n != 1 || bad.n != 1 || ro.n != 0 {
		t.Errorf("synced fine %d, broken %d, read-only %d; want 1, 1, 0", ok.n, bad.n, ro.n)
	}
	u.revoked = func() error { return errors.New("revoked") }
	if err := u.Sync(); !errors.Is(err, os.ErrPermission) || ok.n != 1 {
		t.Errorf("a revoked session: Sync = %v, fine synced %d times", err, ok.n)
	}
}
