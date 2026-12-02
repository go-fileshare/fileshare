// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-authn/directory"
	"github.com/go-authn/oidc"
)

// A token, as a way in.
//
// ⛔ Only WebDAV can carry one, and that is a fact about the protocols rather
// than a limit of this program: SMB authenticates with NTLMv2, SFTP with a key
// or a certificate, and NFS with nothing at all. None of them has anywhere to
// put an Authorization header. So a person who exists only at the identity
// provider can use WebDAV and nothing else here, and `check` says so with the
// same table it uses for everybody else.
//
// The token is verified by go-authn/oidc: signature, issuer, audience,
// expiry, and the refusals that come with them. What this file adds is the
// question that library has no business answering -- WHICH person this token
// is about, in the names this server's shares are written with.

// openOIDC builds the verifier, at startup rather than at the first request:
// a provider that is not answering is a server that cannot authenticate
// anybody through it, and it should say so before it listens.
func openOIDC(b *oidcBlock) (*oidc.Verifier, error) { return openOIDCType(b, "") }

// openOIDCType is openOIDC for tokens of one "typ": "at+jwt" for what STS
// takes (RFC 9068 4), so that an ID token addressed to the same audience is not
// taken for an access token. Same issuer, audience and claims as the oidc
// block -- there is no second provider configuration.
func openOIDCType(b *oidcBlock, typ string) (*oidc.Verifier, error) {
	if b == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return oidc.New(ctx, oidc.Config{
		Issuer:        b.Issuer,
		Audience:      b.Audience,
		JWKSURL:       b.JWKSURL,
		UsernameClaim: b.UsernameClaim,
		GroupsClaim:   b.GroupsClaim,
		Type:          typ,
	})
}

// idTokenSign names the claim that makes a verified token an ID token, or "".
// An ID token (OpenID Connect Core 3.1.3.6, 3.3.2.11) carries the login's
// "nonce", and "at_hash" or "c_hash" tying it to the access token or code issued
// beside it; an access token (RFC 9068 2.2) has none of them. A token is proof
// of a login for the client that asked, not a credential for this server, and
// the "typ" header cannot tell them apart where a provider types both "JWT".
func idTokenSign(tok *oidc.Token) string {
	for _, name := range []string{"nonce", "at_hash", "c_hash"} {
		if tok.Has(name) {
			return name
		}
	}
	return ""
}

// loginClientAddressed says a token is also addressed to the OAuth client that
// logs people in: what an ID token is, and what an access token for a RESOURCE
// is not. It applies only when a client_id is configured, and distinct from the
// audience this server answers to (the same string would refuse every token).
func loginClientAddressed(tok *oidc.Token, clientID, audience string) bool {
	return clientID != "" && clientID != audience && slices.Contains(tok.Audience(), clientID)
}

// lacksScope says a token carries neither "scope" (RFC 9068 2.2.3, a string)
// nor "scp" (Microsoft Entra, an array): what every access token a provider
// mints for a client has, and an ID token never does. It is the check that
// stands behind the access_token_typ = "JWT" opt-in, where the "typ" header
// cannot tell the two apart and nonce, at_hash and c_hash may all be absent.
func lacksScope(tok *oidc.Token) bool { return !tok.Has("scope") && !tok.Has("scp") }

// bearer is the person a request's token is about, or "" and a reason.
//
// The reason goes to the server's own output. A client that sent a token this
// server will not accept is told that it was not accepted, and nothing more:
// which check refused it is a fact about the account or the provider.
func (s *server) bearer(r *http.Request) (principal, bool) {
	if s.oidc == nil {
		return principal{}, false
	}
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || strings.TrimSpace(raw) == "" {
		return principal{}, false
	}
	p, _, ok := s.tokenPrincipal(r.Context(), s.oidc, strings.TrimSpace(raw))
	return p, ok
}

// tokenPrincipal is the one rule a provider's token passes, over WebDAV and at
// STS alike: verified by v, named by its username claim, and admitted by
// admitFederated -- so that STS can never be a way round "I do not know you
// is not you are allowed".
func (s *server) tokenPrincipal(ctx context.Context, v *oidc.Verifier, raw string) (principal, *oidc.Token, bool) {
	tok, err := v.Verify(ctx, raw)
	if err != nil {
		fmt.Fprintf(s.out, "a token was refused: %v\n", err)
		return principal{}, nil, false
	}
	if sign := idTokenSign(tok); sign != "" {
		fmt.Fprintf(s.out, "a token was refused: it is an ID token (%s), not an access token\n", sign)
		return principal{}, nil, false
	}
	if b := s.cfg.OIDC; b != nil && loginClientAddressed(tok, b.ClientID, b.Audience) {
		fmt.Fprintf(s.out, "a token was refused: it is also addressed to the login client_id, so it is an ID token, not an access token\n")
		return principal{}, nil, false
	}
	name := tok.Username()
	if name == "" {
		fmt.Fprintf(s.out, "a token carries no %s: nobody to be\n", s.usernameClaim())
		return principal{}, nil, false
	}
	// ⛔ An email names somebody only once the provider has verified it
	// (OpenID Connect Core 5.1, email_verified): unverified, it is what the
	// person typed. go-authn/oidc v0.2.0 falls back to the email only when
	// verified; a username_claim of "email" asks for the claim as it is,
	// so the same rule is applied here.
	if s.usernameClaim() == "email" && !tok.EmailVerified() {
		fmt.Fprintf(s.out, "a token names %q by an email its provider has not verified: refused\n", name)
		return principal{}, nil, false
	}
	// ⛔ A token proves who the PROVIDER says this is. It does not put them in
	// this server's shares: a name that no source here knows is somebody this
	// server cannot decide about, and the safe reading of "I do not know you"
	// is not "you are allowed".
	//
	// The exception is a configuration with no local names at all, where the
	// provider IS the directory -- said explicitly with `trust_all`, because
	// it is the difference between "these people" and "everybody that
	// provider has".
	//
	// And a share that names people through the provider -- oidc:groups:...,
	// oidc:user:... -- is that same statement made for one share: somebody
	// it names is known here, as far as that share goes.
	p := principal{name: name, federated: true, groups: tok.Groups(), localName: s.localNames()}
	if err := s.admitFederated(p); err != nil {
		fmt.Fprintf(s.out, "%q arrived with a valid token: %v\n", name, err)
		return principal{}, nil, false
	}
	// A token verifies until it expires; a revocation since it was issued
	// is what makes it stop counting sooner.
	iat, _ := tok.IssuedAt()
	if err := s.federatedRevoked(name, tok.Issuer(), tok.Subject(), iat); err != nil {
		fmt.Fprintf(s.out, "%q arrived with a valid token: %v\n", name, err)
		return principal{}, nil, false
	}
	return p, tok, true
}

// admitFederated is the one test somebody the identity provider vouches for
// passes, whatever carried its word -- a token over WebDAV, a certificate
// over SFTP or NFS: from a domain this server admits, and known here, or
// named by a rule, or trust_all.
func (s *server) admitFederated(p principal) error {
	if !s.cfg.OIDC.domainAllowed(p) {
		return fmt.Errorf("from a domain this server does not admit: refused")
	}
	_, local := s.person(p.name)
	if (!local || !p.localName) && !s.trustAllTokens() && !s.namedByARule(p) {
		if local {
			// The likeliest reason a site meets this after upgrading, so the
			// message says the line to add -- and what it means.
			return fmt.Errorf("is also the name of a local account, and the oidc block does not say "+
				"local_names = true (the provider's %q is not this file's %q unless it does): refused", p.name, p.name)
		}
		return fmt.Errorf("and is %s: refused", nobodyIn(s.dir))
	}
	return nil
}

// localNames reports whether the oidc block says the provider's names are
// this configuration's local names.
func (s *server) localNames() bool { return s.cfg.OIDC != nil && s.cfg.OIDC.LocalNames }

// namedByARule reports whether any share names this person through the
// identity provider.
func (s *server) namedByARule(p principal) bool {
	for _, sh := range s.currentShares() {
		if p.matches(sh.allowClaims) || p.matches(sh.writerClaims) {
			return true
		}
	}
	return false
}

// tokenIdentity is what `check` prints for people who exist only as tokens.
//
// A provider's people are not enumerable -- there is no list to read, only
// tokens as they arrive -- so this is what can honestly be said about them:
// the claim their name comes from, and the one protocol that can carry one.
func (s *server) tokenIdentity() *directory.Identity {
	return directory.NewIdentity("(anybody with a token)", directory.From(s.cfg.OIDC.Issuer))
}

func (s *server) usernameClaim() string {
	if s.cfg.OIDC != nil && s.cfg.OIDC.UsernameClaim != "" {
		return s.cfg.OIDC.UsernameClaim
	}
	return "preferred_username"
}

func (s *server) trustAllTokens() bool {
	return s.cfg.OIDC != nil && s.cfg.OIDC.TrustAll
}

// challenge tells a client what this server accepts, which is not always the
// same thing.
//
// RFC 7235 allows several challenges, and a server that offers a token where
// there is a provider AND a password where there are local people is telling
// the truth about both. A client picks the one it can answer.
func (s *server) challenge(w http.ResponseWriter) {
	if s.oidc != nil {
		w.Header().Add("WWW-Authenticate",
			fmt.Sprintf(`Bearer realm=%q, scope="openid"`, s.name))
	}
	if s.declaresPeople() {
		w.Header().Add("WWW-Authenticate", `Basic realm="`+s.name+`", charset="UTF-8"`)
	}
}
