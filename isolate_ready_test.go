// SPDX-License-Identifier: BSD-3-Clause

//go:build unix

package main

import (
	"os/exec"
	"strconv"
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
