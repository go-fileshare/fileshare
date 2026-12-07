// SPDX-License-Identifier: BSD-3-Clause

//go:build !nonfs

package main

import (
	"bytes"
	"crypto/x509"
	"fmt"
	"net"
	"time"

	"github.com/go-authn/krb5"
	"github.com/go-filesystems/nfs"
	"github.com/go-filesystems/nfs/rpc"
	"github.com/go-filesystems/nfs/rpcgss"
	"github.com/jcmturner/gokrb5/v8/keytab"
)

// NFS, and what it can say about who is asking.
//
// Without a kerberos block it can say NOTHING: AUTH_UNIX is a claim the client
// makes about itself and the wire cannot disagree. A share that names who may
// use it never reaches this function then -- see protocol.exports -- and what
// is left is shares that are for everyone, where the only question is whether
// they are writable.
//
// WITH one, sec=krb5 carries a principal that a ticket proves, and a restricted
// share can be served at last. Each export then asks, on every operation, what
// this caller may do.
//
// Each share is exported at /name, so `mount host:/photos` is the same name a
// person types everywhere else.
// newNFSAcceptor is the RPCSEC_GSS acceptor serveNFS installs, named so a test
// can hand it the same tokens a client would.
func newNFSAcceptor(kt *keytab.Keytab) *krb5.Acceptor { return krb5.New(kt) }

// nfsExportIdentity is the export identity of a share, refused unless it is
// one newNFSNonce drew. A share built anywhere else would carry nil, and
// every such export would then have the SAME identity: a share removed and
// created again, or pointed at another image, would accept the old handles
// instead of answering them STALE.
func nfsExportIdentity(sh *share) (nfs.ExportOption, error) {
	if len(sh.nfsNonce) != nfsNonceLen {
		return nil, fmt.Errorf("share %q: its NFS export identity is %d bytes, not %d: "+
			"it was not drawn when the share was opened", sh.name, len(sh.nfsNonce), nfsNonceLen)
	}
	return nfs.ExportIdentity(sh.nfsNonce), nil
}

// newNFSHandleState draws the process's handle key and the generation table
// behind it. Variables so a test can make either fail, or hand back no state.
var (
	newNFSHandleKey   = nfs.NewHandleKey
	newNFSHandleState = drawNFSHandleState
	// pruneNFSHandles releases removed shares from the state; a variable so a
	// test can see that it ran and what it dropped.
	pruneNFSHandles = func(hs *nfs.HandleState, srv *nfs.Server) int { return hs.Prune(srv) }
)

func drawNFSHandleState() (*nfs.HandleState, error) {
	key, err := newNFSHandleKey()
	if err != nil {
		return nil, err
	}
	return nfs.NewHandleState(key)
}

// nfsHandleState is the one HandleState of the process, drawn on first use
// and shared by every generation's server, or the error that drawing it gave.
func (s *server) nfsHandleState() (*nfs.HandleState, error) {
	s.nfsHandlesOnce.Do(func() { s.nfsHandles, s.nfsHandlesErr = newNFSHandleState() })
	// The field is `any` so server.go builds with -tags nonfs; only this
	// function stores into it.
	hs, _ := s.nfsHandles.(*nfs.HandleState)
	return hs, s.nfsHandlesErr
}

func serveNFS(s *server, p *protocol, ln net.Listener) error {
	srv, err := nfs.New()
	if err != nil {
		return err
	}
	// Closed when Serve returns, so the generation is stopped before the next
	// one serves (HandleState asks for that). Closing does not release its
	// exports from the shared state: the next generation's Prune does.
	defer srv.Close()
	hs, err := s.nfsHandleState()
	if err != nil {
		return err
	}
	if err := srv.SetHandleState(hs); err != nil {
		return err
	}
	k := s.cfg.Kerberos
	if k != nil {
		s.nfsOnce.Do(func() {
			// go-authn/krb5 >= v0.3.4: the acceptor takes the client's name
			// and realm from the ticket, not the authenticator (gokrb5#577).
			kt, err := readKeytab(k.Keytab)
			if err != nil {
				s.nfsErr = err
				return
			}
			s.nfsState = newNFSAcceptor(kt)
		})
		if s.nfsErr != nil {
			return s.nfsErr
		}
		acceptor := s.nfsState.(*krb5.Acceptor)
		if err := srv.SetAuthenticator(rpcgss.New(acceptor)); err != nil {
			return err
		}
	}

	if c := s.tlsConfigs["nfs"]; c != nil {
		// Offered, not required: go-filesystems/nfs answers the AUTH_TLS
		// probe and upgrades, and still serves a client that never asks. A
		// client certificate, when client_ca_file asks for one, proves the
		// machine -- which is why a restricted share still needs kerberos.
		if err := srv.SetTLS(c); err != nil {
			return err
		}
	}

	certIdentity := s.nfsCRL != nil
	if certIdentity {
		// The name is read once per connection, from the certificate
		// crypto/tls verified against client_ca_file; nfs_identity.go says
		// what it means and what it cannot.
		if err := srv.SetCertificatePrincipal(func(chain []*x509.Certificate) (string, bool) {
			p, err := nfs.OtherNamePrincipal(chain[0])
			return p, err == nil
		}); err != nil {
			return err
		}
	}

	served, _ := p.exports(s.cfg, s.currentShares())
	for _, sh := range served {
		ident, err := nfsExportIdentity(sh)
		if err != nil {
			return err
		}
		opts := exportOptions(sh)
		opts = append(opts,
			// Which filesystem value this is, so a removed, re-pointed or
			// re-created share answers its old handles STALE.
			ident,
			// The size is known because the image was opened to find it, and
			// `df` on a mount that reports zero free bytes makes a client
			// refuse writes it could have done.
			nfs.WithCapacity(sh.size, sh.size),
		)
		if sh.capacity != nil {
			// A directory: what it is now, not what it was at the start.
			opts = append(opts, nfs.WithCapacityFunc(sh.capacity))
		}
		switch {
		case sh.anyoneWrites():
			opts = append(opts, nfs.ReadWrite())
		case (k != nil || certIdentity) && sh.restricted() && !sh.readOnly:
			// ⛔ The export has to be writable for the PREDICATE to have
			// anything to decide. Leaving it read-only because the share is
			// restricted would refuse the named writers too, silently, and
			// the share would look served while nobody could write it.
			opts = append(opts, nfs.ReadWrite())
		}
		switch {
		case certIdentity && sh.restricted():
			// Over TLS or not at all: the identity is in the certificate,
			// and a call in the clear carries none -- and would carry the
			// share's contents in the clear besides.
			opts = append(opts, nfs.RequireTLS(), nfs.AllowCall(s.certificateGate(k, sh)))
		case k != nil && sh.restricted():
			opts = append(opts, nfs.AllowPrincipal(principalGate(k, sh)))
		}
		if err := srv.Export("/"+sh.name, sh.fsys, opts...); err != nil {
			return err
		}
	}
	// A share removed since the last generation: release its history and the
	// reference to its filesystem. Its handles are STALE from here on.
	pruneNFSHandles(hs, srv)
	if len(served) == 0 {
		// Only a server whose shares come from the admin API gets here
		// (config.go refuses a serve block that would carry nothing
		// otherwise), and before its first share it has nothing to export.
		// go-filesystems/nfs refuses to serve nothing, and that error would
		// stop every protocol with it. The listener stays bound -- the
		// next share starts a generation that exports it -- and a client
		// that connects meanwhile is hung up on.
		return refuseAll(ln)
	}
	return srv.Serve(ln)
}

// exportOptions is what an export gets for the kind of driver behind it,
// before capacity and access. WithConcurrentPathOps is the embedder's word that
// the driver's read-only path calls are safe beside each other: it is given on
// the share's own flag (set by openDirectory for a host tree), never for an
// image driver, which lockedfs serialises. See share.concurrentPathOps.
func exportOptions(sh *share) []nfs.ExportOption {
	if sh.concurrentPathOps {
		return []nfs.ExportOption{nfs.WithConcurrentPathOps()}
	}
	return nil
}

// refuseAll accepts and closes every connection until the listener closes.
func refuseAll(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		c.Close()
	}
}

// principalGate turns a share's list of names into the question NFS asks.
//
// ⛔ The realm is compared, not just the name before the @. alice@EXAMPLE.ORG
// and alice@PARTNER.ORG are different people, and a server that matched on the
// short name would hand one realm's files to another realm's alice.
//
// An empty principal -- an AUTH_UNIX caller, or anyone at all if the keytab
// were missing -- maps to no user and is refused by both answers. That is the
// safe direction: a misconfiguration serves nothing rather than everything.
func principalGate(k *kerberosBlock, sh *share) func(string) (bool, bool) {
	return func(principal string) (read, write bool) {
		user := k.userOf(principal)
		if user == "" {
			return false, false
		}
		return sh.mayUse(local(user)), sh.mayUse(local(user)) && !sh.readOnlyFor(local(user))
	}
}

// certificateGate is what a share naming people asks of every NFS call when
// identities come from certificates -- on EVERY call, because NFSv3 has no
// session to decide once for: a file handle outlives any mount.
//
// In order: a Kerberos principal, when there is one, is asked as it always
// was; otherwise the connection's certificate -- not revoked (the CRL, failing
// closed), naming somebody, somebody this server admits the way it admits a
// token -- and then the share's own lists, with the groups the certificate
// carries.
func (s *server) certificateGate(k *kerberosBlock, sh *share) func(*rpc.Call) (bool, bool) {
	kerberos := func(string) (bool, bool) { return false, false }
	if k != nil {
		kerberos = principalGate(k, sh)
	}
	return func(c *rpc.Call) (read, write bool) {
		if c.Cred.Flavor == rpcsecGSS {
			return kerberos(c.Principal)
		}
		if c.TLS == nil || len(c.TLS.PeerCertificates) == 0 || c.Principal == "" {
			return false, false
		}
		leaf := c.TLS.PeerCertificates[0]
		// ⛔ Checked at every call, not only at the handshake: an NFS
		// connection lives for days, a certificate for hours -- and once it
		// expires the provider drops it from its CRL, so a revoked one
		// would come back (found by the security review).
		if now := time.Now(); now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
			return false, false
		}
		list, err := s.nfsCRL.get()
		if err != nil {
			return false, false
		}
		crl := list.(crlList)
		// The CRL speaks for the CA that signed it and for no other: a
		// certificate from another CA of client_ca_file is not in it,
		// revoked or not.
		if !bytes.Equal(leaf.RawIssuer, crl.issuer) || crl.revoked(leaf.SerialNumber) {
			return false, false
		}
		// localName: an NFS client certificate is signed by the CA this serve
		// block's client_ca_file pins -- the operator's choice for exactly
		// this -- and plain names are the only way an NFS share can name
		// somebody (oidc: rules need an oidc block, which NFS identity does
		// not). So its names ARE local names, whatever local_names says;
		// local_names governs what the oidc block admits.
		p := principal{name: c.Principal, federated: true, groups: groupsOfCert(leaf), localName: true}
		if s.admitFederated(p) != nil || s.federatedRevoked(p.name, "", "", leaf.NotBefore) != nil {
			return false, false
		}
		return sh.mayUse(p), sh.mayUse(p) && !sh.readOnlyFor(p)
	}
}

// rpcsecGSS is RPCSEC_GSS's credential flavour (RFC 2203).
const rpcsecGSS = 6
