// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// The parent binds, the child inherits.
//
// This is what lets a child serve a PRIVILEGED port without being privileged:
// the parent binds 445 (as root, or with a capability) and the child gets the
// listener as file descriptor 3, having never needed the privilege itself. It
// also means a child that dies cannot take the port with it -- the parent still
// holds it, and the address is not left in TIME_WAIT for the next start.
func passListener(cmd *exec.Cmd, ln net.Listener) error {
	tcp, ok := ln.(*net.TCPListener)
	if !ok {
		return fmt.Errorf("the listener is a %T, not a TCP one", ln)
	}
	f, err := tcp.File()
	if err != nil {
		return err
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, f)
	cmd.Env = append(os.Environ(), "FILESHARE_LISTENER=3")
	return nil
}

// readyPipe is how a child tells the parent it takes SIGHUP as a reload: one
// byte on a pipe whose write end the child inherits.
type readyPipe struct{ r, w *os.File }

// newPipe is os.Pipe, replaceable so a test can make it fail.
var newPipe = os.Pipe

// passReady gives the child the write end of a new pipe, as the next file
// descriptor, and says which one in FILESHARE_READY.
func passReady(cmd *exec.Cmd) (*readyPipe, error) {
	r, w, err := newPipe()
	if err != nil {
		return nil, err
	}
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	cmd.Env = append(cmd.Env, "FILESHARE_READY="+strconv.Itoa(3+len(cmd.ExtraFiles)))
	cmd.ExtraFiles = append(cmd.ExtraFiles, w)
	return &readyPipe{r, w}, nil
}

// discard closes both ends of a pipe whose child never started.
func (p *readyPipe) discard() {
	if p == nil {
		return
	}
	p.r.Close()
	p.w.Close()
}

// watchReady drops the parent's copy of the write end and, in the background,
// sends the child's index on ready when its byte arrives. A child that dies
// first closes the pipe and sends nothing.
func watchReady(_ *exec.Cmd, p *readyPipe, index int, ready chan<- int) {
	p.w.Close()
	go func() {
		var b [1]byte
		n, _ := p.r.Read(b[:])
		p.r.Close()
		if n == 1 {
			ready <- index
		}
	}()
}

// signalChildReady is what a child does once SIGHUP is a reload for it. Run by
// hand, with nothing inherited, it does nothing.
func signalChildReady() {
	v := os.Getenv("FILESHARE_READY")
	if v == "" {
		return // nothing was inherited: the environment is left as it is
	}
	os.Unsetenv("FILESHARE_READY")
	fd, err := strconv.Atoi(v)
	if err != nil || fd < 3 {
		return
	}
	// Only a pipe: a descriptor that is anything else was not made by the parent.
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
		return
	}
	if f := os.NewFile(uintptr(fd), "ready"); f != nil {
		f.Write([]byte{1})
		f.Close()
	}
}

// inheritedListener picks up what the parent bound, or binds for itself when
// nobody handed it anything -- which is what happens if a person runs
// `serve-one` by hand.
func inheritedListener(addr string) (net.Listener, error) {
	if os.Getenv("FILESHARE_LISTENER") == "" {
		return net.Listen("tcp", addr)
	}
	f := os.NewFile(3, "listener")
	if f == nil {
		return nil, fmt.Errorf("the parent said it passed a listener and there is none")
	}
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("taking the listener the parent passed: %w", err)
	}
	f.Close() // FileListener dups it
	return ln, nil
}
