//go:build !nowebdav

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A token, over the one protocol that can carry one.
//
// ⛔ The point of the test is the pair: WebDAV lets a token in, and a person
// who exists only as a token cannot use SMB or SFTP -- not because this
// program refuses them there, but because those protocols have nowhere to put
// an Authorization header. `check` says it, and this shows it.
func TestATokenOpensWebDAVAndNothingElse(t *testing.T) {
	needUsers(t)
	p := newIDP(t)
	dir := t.TempDir()
	img := image(t, dir, "photos.img", map[string]string{"/greeting.txt": "hello"})
	open := image(t, dir, "open.img", map[string]string{"/b.txt": "b"})
	body := people(t, dir) + fmt.Sprintf(`
oidc {
  issuer      = %q
  audience    = "fileshare"
  client_id    = "app"
  local_names = true   # this provider's names are this file's names
}

share "photos" {
  image   = %q
  allow   = ["alice", "bob"]
  writers = ["bob"]
}

share "open" { image = %q }
`, p.URL, hclPath(img), hclPath(open)) + serveBlocks()
	r := start(t, body)

	// alice is named in this file AND in the token, and local_names says the
	// two are the same person.
	token := p.sign(t, map[string]any{
		"iss": p.URL, "sub": "u-1", "aud": "fileshare",
		"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "alice",
	})
	if got, err := webdavGetToken(r, token, "/photos/greeting.txt"); err != nil || string(got) != "hello" {
		t.Errorf("a token was refused over webdav: %v (%q)", err, got)
	}

	// ⛔ A token this server cannot check is not a way in: another issuer,
	// another audience, and one that expired.
	other := newIDP(t)
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"another issuer", other.sign(t, map[string]any{
			"iss": other.URL, "sub": "u-1", "aud": "fileshare",
			"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "alice",
		})},
		{"another audience", p.sign(t, map[string]any{
			"iss": p.URL, "sub": "u-1", "aud": "somebody-else",
			"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "alice",
		})},
		{"expired", p.sign(t, map[string]any{
			"iss": p.URL, "sub": "u-1", "aud": "fileshare",
			"exp": time.Now().Add(-time.Hour).Unix(), "preferred_username": "alice",
		})},
		{"not a token", "not-a-token"},
	} {
		if _, err := webdavGetToken(r, tc.token, "/photos/greeting.txt"); err == nil {
			t.Errorf("%s was accepted", tc.name)
		}
	}

	// ⛔ A valid token for somebody this server has never heard of. The
	// provider vouches for them; that is not the same as this server having a
	// share for them, and the safe reading of "I do not know you" is not
	// "you are allowed".
	stranger := p.sign(t, map[string]any{
		"iss": p.URL, "sub": "u-2", "aud": "fileshare",
		"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "trevor",
	})
	if _, err := webdavGetToken(r, stranger, "/open/b.txt"); err == nil {
		t.Error("a valid token for somebody no source here knows was accepted")
	}

	// The share's own rules still decide: alice may read this one and bob is
	// the only writer, token or no token. A token says WHO somebody is; it
	// does not say what they may do here.
	if err := webdavPutToken(r, token, "/photos/new.txt", "mine"); err == nil {
		t.Error("a token got past the share's write rules")
	}

	// And the challenge says what this server accepts: both, here.
	res, err := http.Get("http://" + r.addrs["webdav"] + "/photos/greeting.txt")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	challenges := strings.Join(res.Header.Values("WWW-Authenticate"), " | ")
	if !strings.Contains(challenges, "Bearer") || !strings.Contains(challenges, "Basic") {
		t.Errorf("WWW-Authenticate = %q, want both a Bearer and a Basic challenge", challenges)
	}
}

// trust_all is the other shape: the provider IS the directory, and it is
// spelled out because it is the difference between "these people" and
// "everybody that provider has".
// An ID token is a login's proof for the client that asked, not a credential
// for this server: the WebDAV bearer refuses one that carries a login's claims,
// and keeps taking a plain access token.
func TestTheWebDAVBearerRefusesAnIDToken(t *testing.T) {
	p := newIDP(t)
	dir := t.TempDir()
	open := image(t, dir, "open.img", map[string]string{"/b.txt": "b"})
	body := people(t, dir) + fmt.Sprintf(`
oidc {
  issuer      = %q
  audience    = "fileshare"
  client_id    = "app"
  local_names = true
}

share "open" { image = %q }
`, p.URL, hclPath(open)) + serveBlocks()
	r := start(t, body)
	claims := func(extra map[string]any) map[string]any {
		m := map[string]any{"iss": p.URL, "sub": "u-1", "aud": "fileshare",
			"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "alice"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	// Signed by the in-process signer, so that the test runs without pyjwt.
	if got, err := webdavGetToken(r, p.joseSign(t, claims(nil)), "/open/b.txt"); err != nil || string(got) != "b" {
		t.Fatalf("control, an access token: %v (%q)", err, got)
	}
	for _, claim := range []string{"nonce", "at_hash", "c_hash"} {
		if got, err := webdavGetToken(r, p.joseSign(t, claims(map[string]any{claim: "x"})), "/open/b.txt"); err == nil {
			t.Errorf("a token carrying %q was taken for an access token: %q", claim, got)
		}
	}
}

func TestTrustAllAcceptsAnybodyTheProviderVouchesFor(t *testing.T) {
	needUsers(t)
	p := newIDP(t)
	dir := t.TempDir()
	img := image(t, dir, "open.img", map[string]string{"/b.txt": "b"})
	body := fmt.Sprintf(`
oidc {
  issuer    = %q
  audience  = "fileshare"
  client_id  = "app"
  trust_all = true
}

share "open" { image = %q }
`, p.URL, hclPath(img)) + serveBlocks()
	r := start(t, body)

	token := p.sign(t, map[string]any{
		"iss": p.URL, "sub": "u-2", "aud": "fileshare",
		"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "trevor",
	})
	if got, err := webdavGetToken(r, token, "/open/b.txt"); err != nil || string(got) != "b" {
		t.Errorf("trust_all refused somebody the provider vouched for: %v (%q)", err, got)
	}
	// A forged token is still a forged token.
	other := newIDP(t)
	forged := other.sign(t, map[string]any{
		"iss": p.URL, "sub": "u-2", "aud": "fileshare",
		"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "trevor",
	})
	if _, err := webdavGetToken(r, forged, "/open/b.txt"); err == nil {
		t.Error("trust_all accepted a token the provider did not sign")
	}
}

// A configuration naming a provider with nowhere to carry a token does not do
// what it says, and is refused rather than started.
func TestOIDCWithoutWebDAVIsRefused(t *testing.T) {
	needUsers(t)
	var withoutWebdav *protocol
	for _, pr := range protocols {
		if pr.name != "webdav" && pr.authenticates {
			withoutWebdav = pr
			break
		}
	}
	if withoutWebdav == nil {
		t.Skip("this binary has no authenticating protocol other than webdav")
	}
	dir := t.TempDir()
	img := image(t, dir, "open.img", map[string]string{"/b.txt": "b"})
	body := fmt.Sprintf(`
oidc {
  issuer   = "https://login.example.test"
  audience = "fileshare"
  client_id = "app"
}

share "open" { image = %q }

serve %q {}
`, hclPath(img), withoutWebdav.name)
	_, err := loadConfig([]string{write(t, dir, "c.hcl", body)})
	if err == nil || !strings.Contains(err.Error(), "neither webdav nor a federated sftp") {
		t.Errorf("error = %v", err)
	}
	// SFTP carries the provider's word too, once the oidc block says how:
	// its SSH CA, or opkssh.
	if protocolByName("sftp") != nil {
		ca := write(t, dir, "ca.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGzsRUMGgSpTy1SW6sfnPvRbiB5W8kL7LZ7mnxHgYgJv ca\n")
		sftpOnly := fmt.Sprintf(`
oidc {
  issuer      = "https://login.example.test"
  audience    = "fileshare"
  client_id    = "app"
  ssh_ca_file = %q
}

share "open" { image = %q }

serve "sftp" {}
`, hclPath(ca), hclPath(img))
		if _, err := loadConfig([]string{write(t, dir, "sftp.hcl", sftpOnly)}); err != nil {
			t.Errorf("an oidc block for sftp alone was refused: %v", err)
		}
	}
	// And a block that cannot verify anything is refused too.
	for _, missing := range []string{"issuer", "audience"} {
		body := fmt.Sprintf(`
oidc {
  %s = "x"
}

share "open" { image = %q }
`, map[string]string{"issuer": "audience", "audience": "issuer"}[missing], hclPath(img)) + serveBlocks()
		if _, err := loadConfig([]string{write(t, dir, missing+".hcl", body)}); err == nil {
			t.Errorf("an oidc block with no %s was accepted", missing)
		}
	}
}

// A provider block that serves WebDAV or STS names the login client: without
// it an ID token minted for the app could not be told from an access token.
func TestTheOIDCBlockNamesTheLoginClient(t *testing.T) {
	dir := t.TempDir()
	img := image(t, dir, "open.img", map[string]string{"/b.txt": "b"})
	for name, c := range map[string]struct{ client, want string }{
		"missing":          {"", "no client_id"},
		"the audience":     {`client_id = "fileshare"`, "client_id is the audience"},
		"another one (ok)": {`client_id = "app"`, ""},
	} {
		body := fmt.Sprintf(`
oidc {
  issuer   = "https://login.example.test"
  audience = "fileshare"
  %s
}

share "open" { image = %q }
`, c.client, hclPath(img)) + serveBlocks()
		_, err := loadConfig([]string{write(t, dir, strings.ReplaceAll(name, " ", "_")+".hcl", body)})
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: error = %v, want %q", name, err, c.want)
		}
	}
}

// check says which protocols a token can be carried by, which is one.
func TestCheckSaysWhereATokenWorks(t *testing.T) {
	needUsers(t)
	p := newIDP(t)
	dir := t.TempDir()
	img := image(t, dir, "open.img", map[string]string{"/b.txt": "b"})
	body := people(t, dir) + fmt.Sprintf(`
oidc {
  issuer   = %q
  audience = "fileshare"
  client_id = "app"
}

share "open" { image = %q }
`, p.URL, hclPath(img)) + serveBlocks()
	out, err := execute(t, "check", write(t, dir, "c.hcl", body))
	if err != nil {
		t.Fatalf("check: %v\n%s", err, out)
	}
	contains := []string{
		"accepted over webdav and nowhere else",
		"must also be named here",
		p.URL,
	}
	for _, want := range contains {
		if !strings.Contains(out, want) {
			t.Errorf("check did not say %q:\n%s", want, out)
		}
	}
	// Without local_names, check says the provider's names are not local
	// ones. With it and no domains, it warns; with domains too, it is quiet.
	if !strings.Contains(out, "the provider's names are not local names") {
		t.Errorf("check did not say provider names are not local names:\n%s", out)
	}
	local := strings.Replace(body, `audience = "fileshare"`, `audience = "fileshare"
  local_names = true`, 1)
	out, err = execute(t, "check", write(t, dir, "l.hcl", local))
	if err != nil {
		t.Fatalf("check: %v\n%s", err, out)
	}
	if !strings.Contains(out, "local_names, no domains:") {
		t.Errorf("check did not warn that local_names without domains hands out local accounts:\n%s", out)
	}
	scoped := strings.Replace(local, `local_names = true`, `local_names = true
  domains  = ["univ-example.fr"]`, 1)
	out, err = execute(t, "check", write(t, dir, "d.hcl", scoped))
	if err != nil {
		t.Fatalf("check: %v\n%s", err, out)
	}
	if strings.Contains(out, "no domains:") || strings.Contains(out, "not local names") {
		t.Errorf("check warned with local_names and domains both set:\n%s", out)
	}
}

// sign mints a token with pyjwt: an implementation nobody in this repository
// wrote, so a token that is accepted here is one a provider could really send.
func (p *idp) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	python := needPyJWT(t)
	pem := privatePEM(t, p.key)
	in, err := json.Marshal(map[string]any{"key": pem, "claims": claims})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(python, "-c", `
import sys, json, jwt
r = json.load(sys.stdin)
print(jwt.encode(r["claims"], r["key"], algorithm="RS256", headers={"kid": "k1"}))
`)
	cmd.Stdin = strings.NewReader(string(in))
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("pyjwt: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("pyjwt: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func needPyJWT(t *testing.T) string {
	t.Helper()
	for _, python := range []string{"python3", "python"} {
		p, err := exec.LookPath(python)
		if err != nil {
			continue
		}
		if err := exec.Command(p, "-c", "import jwt, cryptography").Run(); err == nil {
			return p
		}
	}
	if os.Getenv("FILESHARE_REQUIRE_JUDGE") != "" {
		t.Fatal("FILESHARE_REQUIRE_JUDGE is set and there is no python with pyjwt: the tokens here are " +
			"signed by an independent implementation, and this lane exists to run against it")
	}
	t.Skip("no python with pyjwt here: the tokens are signed by an independent implementation")
	return ""
}

func webdavGetToken(r *running, token, path string) ([]byte, error) {
	req, _ := http.NewRequest(http.MethodGet, "http://"+r.addrs["webdav"]+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %d", path, res.StatusCode)
	}
	return body, nil
}

func webdavPutToken(r *running, token, path, body string) error {
	req, _ := http.NewRequest(http.MethodPut, "http://"+r.addrs["webdav"]+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	io.Copy(io.Discard, res.Body)
	if res.StatusCode >= 300 {
		return fmt.Errorf("%s: %d", path, res.StatusCode)
	}
	return nil
}

// ⛔ Without local_names, the provider's "alice" is NOT the local alice: she
// gets none of the shares written for the local account, and the refusal
// names the line that would make them one (security audit F4). Before
// v0.20.0 a provider where people choose their own username handed anybody a
// local account's shares this way. An oidc: rule still names her.
func TestAProviderNameIsNotALocalAccountUnlessSaidSo(t *testing.T) {
	needUsers(t)
	p := newIDP(t)
	dir := t.TempDir()
	img := image(t, dir, "photos.img", map[string]string{"/greeting.txt": "hello"})
	ruled := image(t, dir, "ruled.img", map[string]string{"/r.txt": "ruled"})
	body := people(t, dir) + fmt.Sprintf(`
oidc {
  issuer   = %q
  audience = "fileshare"
  client_id = "app"
}

share "photos" {
  image   = %q
  allow   = ["alice", "bob"]
  writers = ["bob"]
}

share "ruled" {
  image = %q
  allow = ["oidc:user:alice"]
}

share "open" { image = %q }
`, p.URL, hclPath(img), hclPath(ruled), hclPath(image(t, dir, "open.img", nil))) + serveBlocks()
	r := start(t, body)
	token := p.sign(t, map[string]any{
		"iss": p.URL, "sub": "u-1", "aud": "fileshare",
		"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "alice",
	})
	if got, err := webdavGetToken(r, token, "/photos/greeting.txt"); err == nil {
		t.Errorf("the provider's alice read the local alice's share: %q", got)
	}
	// Named by a rule, she is known as far as that share goes.
	if got, err := webdavGetToken(r, token, "/ruled/r.txt"); err != nil || string(got) != "ruled" {
		t.Errorf("an oidc:user rule did not let the provider's alice in: %q, %v", got, err)
	}
	// A name no rule and no local account reach is told what would.
	stranger := p.sign(t, map[string]any{
		"iss": p.URL, "sub": "u-2", "aud": "fileshare",
		"exp": time.Now().Add(time.Hour).Unix(), "preferred_username": "bob",
	})
	if _, err := webdavGetToken(r, stranger, "/photos/greeting.txt"); err == nil {
		t.Error("the provider's bob reached the local bob's share")
	}
	if !strings.Contains(r.out.String(), "local_names = true") {
		t.Errorf("the refusal did not say what would make the names one:\n%s", r.out.String())
	}
}
