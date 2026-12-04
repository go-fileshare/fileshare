// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A child's byte on the ready pipe reaches the parent as that child's index; a
// child that dies without sending it sends nothing.
func TestTheReadyByteReachesTheParent(t *testing.T) {
	cmd := exec.Command("true")
	p, err := passReady(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmd.ExtraFiles) != 1 || cmd.Env[len(cmd.Env)-1] != "FILESHARE_READY=3" {
		t.Fatalf("the child is told %v with %d files", cmd.Env[len(cmd.Env)-1], len(cmd.ExtraFiles))
	}
	// Play the child in this process, on a copy of the write end.
	fd, err := syscall.Dup(int(p.w.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan int, 2)
	watchReady(cmd, p, 7, ready) // drops the parent's write end
	select {
	case i := <-ready:
		t.Fatalf("ready before the child said so: %d", i)
	case <-time.After(100 * time.Millisecond):
	}
	t.Setenv("FILESHARE_READY", strconv.Itoa(fd))
	signalChildReady()
	select {
	case i := <-ready:
		if i != 7 {
			t.Errorf("ready index %d, want 7", i)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the byte never arrived")
	}

	// A child that exits without the byte: nothing arrives.
	cmd2 := exec.Command("true")
	p2, err := passReady(cmd2)
	if err != nil {
		t.Fatal(err)
	}
	watchReady(cmd2, p2, 8, ready)
	select {
	case i := <-ready:
		t.Errorf("a child that never said ready was reported ready: %d", i)
	case <-time.After(200 * time.Millisecond):
	}
}

// Discarding a pipe that was never made is a no-op, not a crash.
func TestDiscardOfNoPipeIsHarmless(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("discard of a nil pipe panicked: %v", r)
		}
	}()
	(*readyPipe)(nil).discard()
}

func failingPipe(t *testing.T) {
	t.Helper()
	newPipe = func() (*os.File, *os.File, error) { return nil, nil, errors.New("no pipe for you") }
	t.Cleanup(func() { newPipe = os.Pipe })
}

// A pipe that cannot be made is an error, not a child without one.
func TestPassReadyReportsAPipeThatCannotBeMade(t *testing.T) {
	failingPipe(t)
	cmd := exec.Command("true")
	if _, err := passReady(cmd); err == nil || !strings.Contains(err.Error(), "no pipe") {
		t.Fatalf("got %v", err)
	}
	if len(cmd.ExtraFiles) != 0 {
		t.Errorf("the child was given %d files anyway", len(cmd.ExtraFiles))
	}
}

// The parent stops, with the reason, when it cannot make a child's ready pipe.
func TestIsolatedParentStopsWhenThePipeCannotBeMade(t *testing.T) {
	needProtocols(t, "webdav")
	failingPipe(t)
	cfg := &config{
		Shares: []shareBlock{{Name: "t", Protocols: []string{"webdav"}}},
		Serves: []serveBlock{{Protocol: "webdav", Addr: "127.0.0.1:0"}},
	}
	childExe = func() (string, error) { return "/nonexistent/never-run", nil }
	t.Cleanup(func() { childExe = os.Executable })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := runIsolated(ctx, cfg, os.Stdout, nil)
	if err == nil || !strings.Contains(err.Error(), "no pipe") {
		t.Fatalf("got %v", err)
	}
}

// A child that cannot be started leaves no pipe open behind it.
func TestAChildThatCannotStartLeavesNoPipeOpen(t *testing.T) {
	needProtocols(t, "webdav")
	var made []*os.File
	newPipe = func() (*os.File, *os.File, error) {
		r, w, err := os.Pipe()
		made = append(made, r, w)
		return r, w, err
	}
	t.Cleanup(func() { newPipe = os.Pipe })
	cfg := &config{
		Shares: []shareBlock{{Name: "t", Protocols: []string{"webdav"}}},
		Serves: []serveBlock{{Protocol: "webdav", Addr: "127.0.0.1:0"}},
	}
	childExe = func() (string, error) { return "/nonexistent/never-run", nil }
	t.Cleanup(func() { childExe = os.Executable })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runIsolated(ctx, cfg, os.Stdout, nil); err == nil {
		t.Fatal("a child that cannot start was reported fine")
	}
	if len(made) != 2 {
		t.Fatalf("%d pipe ends made, want 2", len(made))
	}
	for _, f := range made {
		if err := f.Close(); err == nil {
			t.Error("a pipe end was still open after the failed start")
		}
	}
}

// A descriptor that is not a pipe is never written to, whoever named it.
func TestSignalChildReadyWritesOnlyToAPipe(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "notapipe")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("FILESHARE_READY", strconv.Itoa(fd))
	signalChildReady()
	if st, err := f.Stat(); err != nil || st.Size() != 0 {
		t.Errorf("a regular file was written to: %v, %v", st, err)
	}
	if err := syscall.Close(fd); err != nil {
		t.Errorf("the descriptor was closed by the child: %v", err)
	}
}

// Whatever the variable holds, a child never writes to a descriptor that is not
// one the parent passed: the standard three stay open and stay quiet.
func TestSignalChildReadyLeavesTheStandardDescriptorsAlone(t *testing.T) {
	for _, v := range []string{"", "abc", "0", "1", "2", "-1"} {
		t.Setenv("FILESHARE_READY", v)
		signalChildReady()
		for fd := 0; fd < 3; fd++ {
			var st syscall.Stat_t
			if e := syscall.Fstat(fd, &st); e != nil {
				t.Fatalf("FILESHARE_READY=%q closed descriptor %d: %v", v, fd, e)
			}
		}
		got, set := os.LookupEnv("FILESHARE_READY")
		if v == "" {
			// Nothing was passed: the environment is left exactly as it was.
			if !set {
				t.Errorf("an empty variable was removed")
			}
		} else if set {
			t.Errorf("the variable was left set to %q", got)
		}
	}
}
