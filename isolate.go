// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/cobra"
)

// One process per protocol.
//
// Build tags answer "do not carry what I do not run". They cannot answer the
// other half: the protocols you DO run share one address space, and every
// image is open in it -- including the ones a protocol is refused. The NFS
// server may not serve a restricted share, but the bytes of that image are one
// bug away from it.
//
// With --isolate, the parent binds the listeners and then execs ITSELF once per
// protocol, handing each child only the shares that protocol may serve. A
// child opens nothing else: not the restricted image, not the other protocols'
// images. A panic, a leaked goroutine or an exhausted heap takes down one
// protocol rather than the file server, and each child can be confined by
// whatever the operating system offers, which is not a thing that can be done
// to a goroutine.
//
// This is not a plugin system and deliberately so: same binary, no framework,
// no gRPC, no second thing to version-match. See docs/plugins.md for the
// measurements behind that choice.
//
// # The rule that makes it honest
//
// A child opens the image itself, so an image served WRITABLE by two protocols
// would be two drivers over one file, with no common lock and two caches of the
// same metadata -- exactly what lockedfs.go exists to prevent inside one
// process. That configuration is REFUSED rather than served: make the share
// read-only, serve it over one protocol, or do not isolate. Read-only images
// are safe in as many processes as you like, because nothing mutates them.

// isolationRefusal reports why this configuration cannot be served one process
// per protocol, or "" when it can.
func isolationRefusal(cfg *config, shares []*share, serves []serveBlock) string {
	for _, sh := range shares {
		if sh.readOnly {
			continue // nothing mutates it: any number of readers is fine
		}
		var writable []string
		for _, b := range serves {
			p := protocolByName(b.Protocol)
			if p == nil {
				continue
			}
			served, _ := p.exports(cfg, []*share{sh})
			if len(served) == 1 {
				writable = append(writable, b.Protocol)
			}
		}
		if len(writable) > 1 {
			return fmt.Sprintf(
				"%s is writable over %s, and one process per protocol means that many drivers "+
					"writing one file with no lock between them. Say `protocols = [%q]` on the "+
					"share, or make it read_only, or do not isolate.",
				sh.name, list(writable), writable[0])
		}
	}
	return ""
}

// sharesForChild is what one protocol's process is allowed to know about. It
// is the least-privilege half of the whole idea: a name that is not in this
// list is a file the child never opens.
func sharesForChild(cfg *config, p *protocol) []string {
	var names []string
	for _, b := range cfg.Shares {
		sh := &share{name: b.Name, readOnly: b.ReadOnly, allow: b.Allow, writers: b.Writers, protocols: b.Protocols}
		if served, _ := p.exports(cfg, []*share{sh}); len(served) == 1 {
			names = append(names, b.Name)
		}
	}
	return names
}

// childExe is the program a child runs: this one. It is a variable so a test
// can point it at a binary it built rather than at the test binary.
var childExe = os.Executable

// runIsolated binds every listener, spawns a child per protocol, and waits.
//
// The parent binds so that a privileged port works with children that are not
// privileged -- and so that a child that dies cannot take the port with it.
// isolateAfterStart runs after each child starts (a test sends a signal from
// it).
var isolateAfterStart = func() {}

func runIsolated(ctx context.Context, cfg *config, out *os.File, files []string) error {
	if cfg.SSF != nil {
		return errors.New(errIsolateSSF)
	}
	exe, err := childExe()
	if err != nil {
		return fmt.Errorf("finding this program: %w", err)
	}

	// SIGHUP is the reload signal and its default action is to end the process:
	// the parent takes it from its first instruction, so one that arrives while
	// the children start cannot kill the parent and leave them unsupervised. It
	// is held (one is kept) and handed on once the children are up.
	stopHup := make(chan struct{})
	defer close(stopHup)
	hup := hangups(stopHup)

	type child struct {
		p   *protocol
		cmd *exec.Cmd
		ln  net.Listener
	}
	var children []child
	// ready receives the index of each child that has said it takes SIGHUP.
	ready := make(chan int, len(cfg.Serves))
	stopAll := func() {
		for _, c := range children {
			if c.cmd.Process != nil {
				c.cmd.Process.Kill()
			}
			c.ln.Close()
		}
	}

	for i := range cfg.Serves {
		b := cfg.Serves[i]
		p := protocolByName(b.Protocol)
		if b.quic() {
			stopAll()
			return fmt.Errorf("smb: transport = \"quic\" binds UDP itself and is not served in an isolated child yet")
		}
		names := sharesForChild(cfg, p)
		if len(names) == 0 {
			// Fail closed for THIS protocol only: without --share-only a child
			// would keep every share, so none is started, and the others
			// serve -- as they do without --isolate, which says so.
			fmt.Fprintf(out, "%-6s on %s — NOTHING: no share is served over this protocol, no process started\n", b.Protocol, b.Addr)
			continue
		}
		ln, err := net.Listen("tcp", b.Addr)
		if err != nil {
			stopAll()
			return fmt.Errorf("%s: %w", b.Protocol, err)
		}
		args := []string{"serve-one", "--protocol", b.Protocol, "--addr", ln.Addr().String()}
		for _, f := range files {
			args = append(args, "--config", f)
		}
		// The child re-reads the same files and keeps the validated serve
		// block at this index whole: TLS, client CAs, NTLM, signing, STS
		// and every other security field survive the exec.
		args = append(args, "--serve-index", strconv.Itoa(i))
		args = append(args, "--share-only", strings.Join(names, ","))
		cmd := exec.Command(exe, args...)
		cmd.Stdout, cmd.Stderr = out, os.Stderr
		if err := passListener(cmd, ln); err != nil {
			stopAll()
			return fmt.Errorf("%s: %w", b.Protocol, err)
		}
		readyEnd, err := passReady(cmd)
		if err != nil {
			stopAll()
			return fmt.Errorf("%s: %w", b.Protocol, err)
		}
		if err := cmd.Start(); err != nil {
			readyEnd.discard()
			stopAll()
			return fmt.Errorf("%s: %w", b.Protocol, err)
		}
		watchReady(cmd, readyEnd, len(children), ready)
		fmt.Fprintf(out, "%-6s on %s — process %d, serving %s\n",
			b.Protocol, ln.Addr(), cmd.Process.Pid, list(sharesForChild(cfg, p)))
		children = append(children, child{p, cmd, ln})
		isolateAfterStart()
	}

	if len(children) == 0 {
		return errors.New("no protocol serves a share: nothing to run")
	}

	// One child's death stops the lot: a file server reachable over two of the
	// three protocols it was told to serve is one nobody can reason about.
	done := make(chan error, len(children))
	var wg sync.WaitGroup
	for _, c := range children {
		wg.Add(1)
		go func(c child) {
			defer wg.Done()
			err := c.cmd.Wait()
			if err != nil {
				done <- fmt.Errorf("%s stopped: %w", c.p.name, err)
				return
			}
			done <- fmt.Errorf("%s stopped", c.p.name)
		}(c)
	}
	// The parent hands SIGHUP on, so each child reads its directory again as a
	// server run without --isolate does. Until a child takes the signal as a
	// reload it would be ended by it: a SIGHUP is forwarded only to a child that
	// has said it is ready (one byte on a pipe), and held for the others. No timer.
	isReady := make([]bool, len(children))
	held := make([]bool, len(children))
	for {
		select {
		case i := <-ready:
			isReady[i] = true
			if held[i] {
				held[i] = false
				signalReload(children[i].cmd.Process)
			}
		case <-hup:
			for i, c := range children {
				if isReady[i] {
					signalReload(c.cmd.Process)
				} else {
					held[i] = true
				}
			}
		case <-ctx.Done():
			stopAll()
			wg.Wait()
			return nil
		case err := <-done:
			stopAll()
			wg.Wait()
			return err
		}
	}
}

// childServeBlocks picks the parent's serve block for a child and returns it
// alone, with only its address replaced. It never rebuilds a block: a field the
// child did not copy would be a security setting silently dropped.
func childServeBlocks(serves []serveBlock, protocolName, addr string, index int) ([]serveBlock, error) {
	if index < 0 {
		index = slices.IndexFunc(serves, func(b serveBlock) bool { return b.Protocol == protocolName })
	}
	if index < 0 || index >= len(serves) || serves[index].Protocol != protocolName {
		return nil, fmt.Errorf("the configuration has no %q serve block to run", protocolName)
	}
	b := serves[index]
	b.Addr = addr
	return []serveBlock{b}, nil
}

// errIsolateSSF is why --isolate refuses a configuration with an ssf block: the
// receiver polls ONE stream, acknowledging what it takes, so a receiver in every
// process would split the events between them and most processes would never
// hear that a session was revoked. Serving without --isolate keeps the receiver
// in the one process that serves.
const errIsolateSSF = "ssf: the shared-signals receiver is not run with --isolate (a stream has one consumer, and every process would take events from the others); serve without --isolate"

// childConfigured sees the configuration a child is about to serve, before it
// opens anything: a test seam, so that what the exec'd process really serves
// can be asserted without a protocol client.
var childConfigured = func(*config) error { return nil }

// newServeOneCmd is what a child runs. It is hidden because a person does not
// type it: the parent does.
func newServeOneCmd(o *options) *cobra.Command {
	var (
		protocolName string
		addr         string
		only         string
		serveIndex   int
	)
	cmd := &cobra.Command{
		Use:           "serve-one",
		Short:         "Serve one protocol (this is what --isolate spawns; you do not type it)",
		Hidden:        true,
		Args:          noArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The parent forwards SIGHUP as soon as it has started this process,
			// which may be before the server below listens for it: take the
			// signal from the first instruction, or its default action would end
			// the child and with it the whole run.
			stopEarly := make(chan struct{})
			defer close(stopEarly)
			hangups(stopEarly)
			p := protocolByName(protocolName)
			if p == nil {
				return fmt.Errorf("this binary has no %q protocol", protocolName)
			}
			cfg, err := configOf(o, nil)
			if err != nil {
				return err
			}
			// A child serves ONE protocol and knows only the shares it was
			// given: everything else is dropped before an image is opened.
			// The block is the parent's, validated and whole: only the
			// address changes, to the listener the parent bound.
			cfg.Serves, err = childServeBlocks(cfg.Serves, protocolName, addr, serveIndex)
			if err != nil {
				return err
			}
			if !cmd.Flags().Changed("share-only") {
				return fmt.Errorf("%s: --share-only is required (without it a child would keep every share)", protocolName)
			}
			// The parent refused both; a child must never bind them either.
			cfg.Admin, cfg.Metrics = nil, nil
			keep := strings.Split(only, ",")
			var kept []shareBlock
			for _, b := range cfg.Shares {
				if slices.Contains(keep, b.Name) {
					kept = append(kept, b)
				}
			}
			cfg.Shares = kept
			if len(cfg.Shares) == 0 {
				return fmt.Errorf("%s was given no shares to serve", protocolName)
			}
			if cfg.SSF != nil {
				return errors.New(errIsolateSSF)
			}
			if err := childConfigured(cfg); err != nil {
				return err
			}
			srv, err := open(cfg, cmd.OutOrStdout())
			if err != nil {
				return err
			}
			defer srv.Close()

			ln, err := inheritedListener(addr)
			if err != nil {
				return err
			}
			ctx, stop := notifyContext(context.Background())
			defer stop()
			// The child runs as the parent does, over the listener the parent
			// bound: the same generation (TLS wrapping, panic recovery), directory
			// reload, and CRL/KRL refresh -- not a bare protocol serve.
			srv.inherited = []net.Listener{ln}
			srv.hupReady = signalChildReady
			return srv.run(ctx, cfg)
		},
	}
	cmd.Flags().StringVar(&protocolName, "protocol", "", "the protocol to serve")
	cmd.Flags().StringVar(&addr, "addr", "", "the address the parent bound")
	cmd.Flags().IntVar(&serveIndex, "serve-index", -1, "index of the serve block this child serves (default: the first of the protocol)")
	cmd.Flags().StringVar(&only, "share-only", "", "the shares this process may open (comma separated)")
	return cmd
}
