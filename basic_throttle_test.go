// SPDX-License-Identifier: BSD-3-Clause

//go:build !nowebdav

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/go-authn/directory"
)

func basicGet(t *testing.T, addr, user, password string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/open/b.txt", nil)
	req.SetBasicAuth(user, password)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// Wrong passwords are answered until the limit and refused after it: the right
// password is then refused too, for the window, and so is another name from
// the same source once the source limit is reached.
func TestWebDAVBasicGuessesAreThrottled(t *testing.T) {
	needUsers(t)
	dir := t.TempDir()
	pw := write(t, dir, "eli.pw", "swordfish\n")
	img := image(t, dir, "open.img", map[string]string{"/b.txt": "b"})
	r := start(t, fmt.Sprintf(`
user "eli" { password_file = %q }
share "open" { image = %q }
serve "webdav" { addr = "127.0.0.1:0" }
`, hclPath(pw), hclPath(img)))
	addr := r.addrs["webdav"]

	// A request with no credentials is the challenge round-trip every client
	// starts with: it is not a failure and is never counted.
	for i := 0; i < basicFailsPerSource+basicFailsPerPair; i++ {
		for _, path := range []string{"/open/b.txt", "/"} {
			res, err := http.Get("http://" + addr + path)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("no credentials on %s: %d, want 401", path, res.StatusCode)
			}
		}
	}
	if c := basicGet(t, addr, "eli", "swordfish"); c != http.StatusOK {
		t.Fatalf("the right password before any failure (after credential-less requests): %d", c)
	}
	for i := 0; i < basicFailsPerPair; i++ {
		if c := basicGet(t, addr, "eli", fmt.Sprintf("guess-%d", i)); c != http.StatusUnauthorized {
			t.Fatalf("guess %d: %d, want 401", i, c)
		}
	}
	if c := basicGet(t, addr, "eli", "guess-next"); c != http.StatusTooManyRequests {
		t.Errorf("after %d failures a guess is answered %d, want 429", basicFailsPerPair, c)
	}
	if c := basicGet(t, addr, "eli", "swordfish"); c != http.StatusTooManyRequests {
		t.Errorf("the right password during the window: %d, want 429", c)
	}
	// The refusal is the 429 alone, on a share and on the index: no challenge
	// body written after it.
	for _, path := range []string{"/open/b.txt", "/"} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
		req.SetBasicAuth("eli", "swordfish")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusTooManyRequests || string(body) != "too many failed attempts\n" || res.Header.Get("Retry-After") != "60" {
			t.Errorf("%s while throttled: %d %q Retry-After %q", path, res.StatusCode, body, res.Header.Get("Retry-After"))
		}
	}

	// Per source: many names, one address.
	for i := 0; i < basicFailsPerSource; i++ {
		basicGet(t, addr, fmt.Sprintf("name-%d", i), "x")
	}
	if c := basicGet(t, addr, "fresh-name", "x"); c != http.StatusTooManyRequests {
		t.Errorf("a new name from a source past its limit: %d, want 429", c)
	}
}

// Nobody can make somebody else's right password fail by failing as them:
// only a source's own failures count against it.
func TestOthersFailuresNeverRefuseASource(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	for i := 0; i < basicFailsPerPair+2; i++ {
		th.fail("2001:db8:ffff::/64", "alice")
	}
	// A flood of junk names from many sources: more names than the table
	// holds, more sources than it holds.
	for i := 0; i < 3*basicTable; i++ {
		th.fail(fmt.Sprintf("2001:db8:%x::/64", i), fmt.Sprintf("junk-%d", i))
	}
	if th.blocked("192.0.2.9", "alice") {
		t.Error("a fresh source was refused as alice because of other sources' failures")
	}
	if th.blocked("198.51.100.1", "junk-1") {
		t.Error("a fresh source was refused as a name others failed as")
	}
	if !th.blocked("2001:db8:ffff::/64", "alice") {
		t.Error("a source past its own limit as alice was not refused")
	}
	if th.blocked("2001:db8:ffff::/64", "bob") {
		t.Error("a source was refused as bob for its failures as alice, below its source limit")
	}
	// Memory is bounded: the table never holds more than its size.
	if n := len(th.pair.cur) + len(th.src.cur); n > 2*basicTable {
		t.Errorf("the tables hold %d keys, bound %d", n, 2*basicTable)
	}
	// And it forgets: two minutes on, the source may try again.
	now = now.Add(2 * time.Minute)
	if th.blocked("2001:db8:ffff::/64", "alice") {
		t.Error("still refused two minutes later")
	}
}

// Behind a listed proxy the client is who X-Forwarded-For says, so one
// client's failures do not throttle the others; from an unlisted address the
// header is ignored.
func TestWebDAVThrottleCountsTheClientBehindATrustedProxy(t *testing.T) {
	needUsers(t)
	dir := t.TempDir()
	pw := write(t, dir, "eli.pw", "swordfish\n")
	img := image(t, dir, "open.img", map[string]string{"/b.txt": "b"})
	r := start(t, fmt.Sprintf(`
user "eli" { password_file = %q }
share "open" { image = %q }
serve "webdav" {
  addr = "127.0.0.1:0"
  trusted_proxies = ["127.0.0.1"]
}
`, hclPath(pw), hclPath(img)))
	addr := r.addrs["webdav"]
	get := func(client, user, password string) int {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/open/b.txt", nil)
		req.Header.Set("X-Forwarded-For", client)
		req.SetBasicAuth(user, password)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for i := 0; i < basicFailsPerSource; i++ {
		get("203.0.113.1", fmt.Sprintf("n-%d", i), "x")
	}
	if c := get("203.0.113.1", "eli", "swordfish"); c != http.StatusTooManyRequests {
		t.Errorf("the client that failed: %d, want 429", c)
	}
	if c := get("203.0.113.2", "eli", "swordfish"); c != http.StatusOK {
		t.Errorf("another client behind the same proxy: %d, want 200", c)
	}
}

func TestRefusalTimesAreKeptPerSource(t *testing.T) {
	var r refusalTimes
	if got := r.of("ldap"); got != refusalUnseeded {
		t.Errorf("an unseen source: %v, want %v", got, refusalUnseeded)
	}
	r.learn("file", time.Millisecond)
	r.learn("ldap", 80*time.Millisecond)
	if r.of("file") != time.Millisecond || r.of("ldap") != 80*time.Millisecond {
		t.Errorf("one average per source: file %v ldap %v", r.of("file"), r.of("ldap"))
	}
	r.learn("ldap", 160*time.Millisecond)
	if got := r.of("ldap"); got != (80*7*time.Millisecond+160*time.Millisecond)/8 {
		t.Errorf("moving average: %v", got)
	}
	if !r.known("file") || r.known("other") {
		t.Error("known")
	}
}

// An unknown name spends what a refused known name took, so that how long a
// refusal takes does not say whether a name exists -- and it never asks a real
// account's verifier (a failed bind counts toward that user's lockout).
func TestUnknownUserDoesTheSameWorkWithoutTouchingAnAccount(t *testing.T) {
	var calls int
	known := directory.NewIdentity("eli", directory.WithVerifier(func(string) error {
		calls++
		time.Sleep(2 * time.Millisecond)
		return directory.ErrWrongPassword
	}))
	s := &server{who: map[string]*directory.Identity{"eli": known}}
	var slept, padded []time.Duration
	dummySleep = func(_ context.Context, d time.Duration) { slept = append(slept, d) }
	padSleep = func(_ context.Context, d time.Duration) { padded = append(padded, d) }
	t.Cleanup(func() { dummySleep, padSleep = realThrottleSleep, realThrottleSleep })

	if s.matches("eli", "x") {
		t.Fatal("a wrong password matched")
	}
	if calls != 1 {
		t.Fatalf("known name: %d checks, want 1", calls)
	}
	// The known failure is padded up to the floor; the unknown one spends it all.
	if len(padded) != 1 || padded[0] <= 0 || padded[0] > refusalUnseeded {
		t.Fatalf("a known failure was not padded to the floor: %v", padded)
	}
	if s.matches("nobody", "x") {
		t.Fatal("an unknown name matched")
	}
	if calls != 1 {
		t.Errorf("an unknown name asked a real identity's verifier (%d calls in all, want 1)", calls)
	}
	if len(slept) != 1 || slept[0] != s.refusals.floor() || slept[0]-padded[0] < time.Millisecond {
		t.Errorf("an unknown name did not spend the known refusal's time: %v", slept)
	}
}
