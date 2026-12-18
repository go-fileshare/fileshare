// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package launch

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/go-fileshare/fileshare/internal/account"
)

// frontChildEnv marks this test binary, started by
// TestAFrontOutOfDescriptorsKeepsItsLauncher, as the front.
const frontChildEnv = "FILESHARE_TEST_FRONT_OUT_OF_DESCRIPTORS"

// A front whose descriptor table is full cannot receive a worker, and it
// must still answer the "started" reply: a front that said nothing left the
// launcher reading its next request as the acknowledgement, and the
// launcher ended, so the front got no worker ever again. The front runs in a
// child process, because the descriptor limit is the whole process's.
func TestAFrontOutOfDescriptorsKeepsItsLauncher(t *testing.T) {
	if os.Getenv(frontChildEnv) != "" {
		t.Skip("the parent half: this process is the child")
	}
	w := newWorldConn(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestFrontOutOfDescriptorsChild$", "-test.v")
	cmd.Env = append(os.Environ(), frontChildEnv+"=1", FrontEnv+"=3")
	cmd.ExtraFiles = []*os.File{w.frontFile}
	out, err := cmd.CombinedOutput()
	w.frontFile.Close()
	if err != nil {
		t.Fatalf("the front: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestFrontOutOfDescriptorsChild") {
		t.Fatalf("the front did not run its half:\n%s", out)
	}
	if err := <-w.done; err != nil {
		t.Fatalf("the launcher ended with %v", err)
	}
	if got := w.spawned.Load(); got != 2 {
		t.Fatalf("%d workers started, not 2", got)
	}
	logs := w.log()
	if !slicesContain(logs, "could not take") {
		t.Fatalf("the launcher did not log the lost worker: %q", logs)
	}
}

// TestFrontOutOfDescriptorsChild is the front's half, run in a child.
func TestFrontOutOfDescriptorsChild(t *testing.T) {
	if os.Getenv(frontChildEnv) == "" {
		t.Skip("run as a child by TestAFrontOutOfDescriptorsKeepsItsLauncher only")
	}
	conn, err := FrontConn(3)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	front := NewClient(conn)

	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	low := old
	low.Cur = 128
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	var fillers []int
	for {
		fd, err := syscall.Dup(0)
		if err != nil {
			if !errors.Is(err, syscall.EMFILE) {
				t.Fatalf("filling the table: %v", err)
			}
			break
		}
		fillers = append(fillers, fd)
	}
	_, err = front.Worker("alice", "photos")
	closeAll(fillers)
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(err, errLost) {
		t.Fatalf("with a full table: %v, not %v", err, errLost)
	}

	fsys, err := front.Worker("alice", "photos")
	if err != nil {
		t.Fatalf("the next worker, with room again: %v", err)
	}
	defer fsys.Close()
	if b, err := fsys.ReadFile("hello.txt"); err != nil || string(b) != "hello" {
		t.Fatalf("%q %v", b, err)
	}
}

// Each macOS refuses a receive whose descriptors it could not install with
// its own error; the test above meets only the one of the machine it runs on.
func TestRightsRefusedOnEveryMacOS(t *testing.T) {
	for _, err := range []error{syscall.EMSGSIZE, syscall.EMFILE, fmt.Errorf("recvmsg: %w", syscall.EMFILE)} {
		if !rightsRefused(err) {
			t.Errorf("%v not taken for a refusal", err)
		}
	}
	for _, err := range []error{nil, syscall.EBADF, io.EOF} {
		if rightsRefused(err) {
			t.Errorf("%v taken for a refusal", err)
		}
	}
}

func slicesContain(lines []string, sub string) bool {
	for _, l := range lines {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

// worldConn is a world whose front end is a file, for a child's ExtraFiles.
type worldConn struct {
	*world
	frontFile *os.File
}

func newWorldConn(t *testing.T) *worldConn {
	t.Helper()
	w := &world{dir: t.TempDir(), done: make(chan error, 1)}
	if err := os.WriteFile(w.dir+"/hello.txt", []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := &Launcher{
		Resolve: func(person string) (account.Account, error) {
			return account.Account{Name: person, UID: 1001, GID: 1001, From: "test"}, nil
		},
		Share: func(name string) (Share, bool) { return Share{Name: name, Directory: w.dir}, true },
		Spawn: inProcess(t, &w.spawned),
		Log: func(f string, a ...any) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.logs = append(w.logs, fmt.Sprintf(f, a...))
		},
	}
	launcher, front, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	go func() { w.done <- l.Serve(launcher) }()
	return &worldConn{world: w, frontFile: front}
}
