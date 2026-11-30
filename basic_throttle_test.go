// SPDX-License-Identifier: BSD-3-Clause

//go:build !nowebdav

package main

import (
	"fmt"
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

	if c := basicGet(t, addr, "eli", "swordfish"); c != http.StatusOK {
		t.Fatalf("the right password before any failure: %d", c)
	}
	for i := 0; i < basicFailsPerName; i++ {
		if c := basicGet(t, addr, "eli", fmt.Sprintf("guess-%d", i)); c != http.StatusUnauthorized {
			t.Fatalf("guess %d: %d, want 401", i, c)
		}
	}
	if c := basicGet(t, addr, "eli", "guess-next"); c != http.StatusTooManyRequests {
		t.Errorf("after %d failures a guess is answered %d, want 429", basicFailsPerName, c)
	}
	if c := basicGet(t, addr, "eli", "swordfish"); c != http.StatusTooManyRequests {
		t.Errorf("the right password during the window: %d, want 429", c)
	}

	// Per source: many names, one address.
	for i := 0; i < basicFailsPerSource; i++ {
		basicGet(t, addr, fmt.Sprintf("name-%d", i), "x")
	}
	if c := basicGet(t, addr, "fresh-name", "x"); c != http.StatusTooManyRequests {
		t.Errorf("a new name from a source past its limit: %d, want 429", c)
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
	var slept []time.Duration
	dummySleep = func(d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { dummySleep = time.Sleep })

	if s.matches("eli", "x") {
		t.Fatal("a wrong password matched")
	}
	if calls != 1 {
		t.Fatalf("known name: %d checks, want 1", calls)
	}
	if s.matches("nobody", "x") {
		t.Fatal("an unknown name matched")
	}
	if calls != 1 {
		t.Errorf("an unknown name asked a real identity's verifier (%d calls in all, want 1)", calls)
	}
	if len(slept) != 1 || slept[0] < time.Millisecond {
		t.Errorf("an unknown name did not spend the known refusal's time: %v", slept)
	}
}
