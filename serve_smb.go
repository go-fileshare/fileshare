// SPDX-License-Identifier: BSD-3-Clause

//go:build !nosmb

package main

import (
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/go-filesystems/smb"
)

// SMB is the protocol that can express everything this program's access model
// says, because its model is the same one: users, shares, who may connect, who
// may write. Nothing is lost in the translation.
func serveSMB(s *server, p *protocol, ln net.Listener) error {
	srv := smb.New()
	srv.SetName(s.name)
	// What SMB logs -- the unstorable_times = "log" lines -- goes where every
	// other line of this server goes, not to slog.Default().
	srv.Logger = slog.New(slog.NewTextHandler(s.out, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{} // the server's lines carry no timestamp; the supervisor adds one
			}
			return a
		}}))
	for name := range s.people() {
		// Only the people NTLMv2 can be computed for. The KEY is what goes in,
		// not the password: it is the same value either way, and it is what a
		// directory publishes for exactly this reason. The rest are told by
		// `check` rather than left to meet a refusal at a mount.
		if key, ok := s.ntKey(name); ok {
			if err := srv.AddUserHash(name, key); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	// [MS-SMB2] 3.3.5.4: RequireSigning puts SMB2_NEGOTIATE_SIGNING_REQUIRED in
	// the NEGOTIATE response, so a request that is neither signed nor encrypted
	// is refused. EncryptData is 3.3.5.5 steps 1-2 and 3.3.5.5.3 step 10: a client
	// that cannot encrypt (SMB 2.1, or no cipher in common) is refused at
	// SESSION_SETUP, and the rest are told to encrypt every message.
	if b := s.cfg.serveBlockFor("smb"); b != nil {
		srv.RequireSigning = b.requireSigning()
		srv.EncryptData = b.requireEncryption()
		fmt.Fprintf(s.out, "smb: %s\n", b.smbPolicy())
	}
	if err := s.smbKerberos(srv); err != nil {
		return err
	}
	// Somebody a directory reload adds is added here too, while this
	// generation serves: an addition needs no new generation.
	add := func(name string, key []byte) { srv.AddUserHash(name, key) }
	s.smbAddUser.Store(&add)

	served, _ := p.exports(s.cfg, s.currentShares())
	for _, sh := range served {
		var opts []smb.ShareOption
		if sh.readOnly {
			opts = append(opts, smb.ReadOnly())
		}
		if !sh.allowsAnyone() {
			if len(sh.allow) == 0 {
				// Written for somebody, and nobody is left: an empty
				// AllowUsers would be read as "everyone", so the share is
				// not offered at all.
				continue
			}
			opts = append(opts, smb.AllowUsers(sh.allow...))
		}
		if !sh.anyAllowedWrites() {
			if len(sh.writers) == 0 {
				opts = append(opts, smb.ReadOnly())
			} else {
				opts = append(opts, smb.WriteUsers(sh.writers...))
			}
		}
		if sh.capacity != nil {
			opts = append(opts, smb.WithCapacityFunc(sh.capacity))
		} else if sh.size > 0 {
			opts = append(opts, smb.WithCapacity(sh.size, sh.size))
		}
		if sh.block.UnstorableTimes != "" {
			opts = append(opts, smb.UnstorableTimes(timePolicy(sh.block.UnstorableTimes)))
		}
		if err := srv.Share(sh.name, sh.fsys, opts...); err != nil {
			return err
		}
	}
	return srv.Serve(ln)
}

// smbKerberos turns on Kerberos for SMB from the kerberos block, and NTLM off
// when the serve block says ntlm = false.
//
// ⛔ A keytab that cannot be read stops the server, as it stops NFS: serving on
// regardless would be a server that says "Kerberos" and takes NTLM only, or,
// with ntlm = false, a server nobody can log in to. ntlm = false with a keytab
// that holds no cifs/ principal of the realm is refused for the same reason.
func (s *server) smbKerberos(srv *smb.Server) error {
	k := s.cfg.Kerberos
	noNTLM := false
	if b := s.cfg.serveBlockFor("smb"); b != nil && b.NTLM != nil && !*b.NTLM {
		noNTLM = true
	}
	if k == nil {
		if noNTLM {
			return errNTLMOffNeedsKerberos
		}
		return nil
	}
	a, err := newSMBAcceptor(k, func(user string) bool { _, ok := s.person(user); return ok })
	if err != nil {
		return err
	}
	switch {
	case a != nil:
		srv.Kerberos = a
		fmt.Fprintf(s.out, "smb: Kerberos for %s (%s)\n", k.Realm, strings.Join(a.principals, ", "))
	case noNTLM:
		return fmt.Errorf("smb: ntlm = false, and the keytab %s holds no cifs/<host>@%s principal: nobody could log in", k.Keytab, k.Realm)
	default:
		fmt.Fprintf(s.out, "smb: the keytab %s holds no cifs/<host>@%s principal, so SMB stays NTLM-only\n", k.Keytab, k.Realm)
	}
	srv.DisableNTLM = noNTLM
	return nil
}

// timePolicy is the smb policy a validated unstorable_times names; "" and
// "ignore" are the default.
func timePolicy(word string) smb.TimePolicy {
	switch word {
	case "refuse":
		return smb.TimesRefuse
	case "log":
		return smb.TimesLog
	}
	return smb.TimesIgnore
}
