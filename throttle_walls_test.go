// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/directory"
)

// A full table still counts a new source: flooding it with one-off sources
// must not blind the throttle to the next one, and whoever has failed most
// stays in the table.
func TestAFullTableStillCountsNewSources(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	for i := 0; i < 20; i++ {
		th.fail("198.51.100.5", fmt.Sprintf("n%d", i))
	}
	for i := 0; i < 3*basicTable; i++ {
		th.fail(fmt.Sprintf("2001:db8:%x::/64", i%0xffff), fmt.Sprintf("junk-%d", i))
	}
	if n := th.src.count("198.51.100.5"); n < 20 {
		t.Errorf("a heavy offender was pushed out of the table: %d failures left", n)
	}
	for i := 0; i < basicFailsPerSource; i++ {
		th.fail("203.0.113.7", fmt.Sprintf("guess-%d", i))
	}
	if !th.blocked("203.0.113.7", "anyone") {
		t.Error("a new source failing past its limit on a full table was not refused")
	}
	if len(th.src.cur) > basicTable || len(th.pair.cur) > basicTable || len(th.net.cur) > basicTable || len(th.name.cur) > basicTable {
		t.Errorf("a table grew past %d keys", basicTable)
	}
}

func TestNetworkOf(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.9":          "192.0.2.0/24",
		"2001:db8:1:7::/64":  "2001:db8:1::/48",
		"2001:db8:1:ff::/64": "2001:db8:1::/48",
		"not an address":     "not an address",
	} {
		if got := networkOf(in); got != want {
			t.Errorf("networkOf(%q) = %q, want %q", in, got, want)
		}
	}
}

// A guesser who owns a range has a source for every attempt: the range as a
// whole is refused, and another range is not.
func TestARangeIsRefusedAsAWhole(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	for i := 0; i < basicFailsPerNet; i++ {
		th.fail(fmt.Sprintf("192.0.2.%d", i%250+1), fmt.Sprintf("n%d", i))
	}
	if !th.blocked("192.0.2.254", "alice") {
		t.Error("a clean source in a range that failed past its limit was not refused")
	}
	if th.blocked("192.0.3.1", "alice") {
		t.Error("a source in another range was refused")
	}
	for i := 0; i < basicFailsPerNet; i++ {
		th.fail(fmt.Sprintf("2001:db8:1:%x::/64", i), fmt.Sprintf("m%d", i))
	}
	if !th.blocked("2001:db8:1:ffff::/64", "alice") {
		t.Error("another /64 of a /48 that failed past its limit was not refused")
	}
	if th.blocked("2001:db8:2::/64", "alice") {
		t.Error("a /64 of another /48 was refused")
	}
}

func TestDelayGrowsAndIsCapped(t *testing.T) {
	for n, want := range map[int]time.Duration{
		0: 0, basicDelayFree: 0,
		basicDelayFree + 1: 200 * time.Millisecond,
		basicDelayFree + 2: 400 * time.Millisecond,
		basicDelayFree + 9: basicDelayMax,
		1000:               basicDelayMax,
	} {
		if got := delayFor(n); got != want {
			t.Errorf("delayFor(%d) = %v, want %v", n, got, want)
		}
	}
}

// A name that is being guessed from everywhere is answered slowly, and never
// refused: its owner's right password still gets through, a little late.
func TestANameBeingGuessedIsDelayedNotRefused(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	var slept []time.Duration
	throttleSleep = func(_ context.Context, d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { throttleSleep = realThrottleSleep })

	for i := 0; i < basicDelayFree-1; i++ {
		th.fail(fmt.Sprintf("192.0.%d.1", i), "Alice")
	}
	if !th.failed(context.Background(), "198.51.100.1", "alice") || len(slept) != 0 {
		t.Fatalf("within the free failures: delays %v", slept)
	}
	// Strangers' failures as alice: another source is not refused, and its
	// failure now waits.
	if th.blocked("198.51.100.77", "ALICE") {
		t.Fatal("a name that is being guessed was refused to somebody else")
	}
	if !th.failed(context.Background(), "198.51.100.2", "ALICE") {
		t.Fatal("a failure within the house was refused")
	}
	if len(slept) != 1 || slept[0] != 200*time.Millisecond {
		t.Errorf("delays = %v, want one of 200ms", slept)
	}
	if !th.failed(context.Background(), "198.51.100.3", "bob") || len(slept) != 1 {
		t.Errorf("another name was delayed: %v", slept)
	}
}

// Whoever failed as alice, her RIGHT password is answered at once: the
// password is verified before anything waits, and only a failure is delayed.
func TestTheRightPasswordIsNeverDelayed(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	var slept []time.Duration
	throttleSleep = func(_ context.Context, d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { throttleSleep = realThrottleSleep })
	for i := 0; i < 20; i++ {
		th.fail(fmt.Sprintf("192.0.%d.1", i), "alice")
	}
	s := &server{cfg: &config{}, who: map[string]*directory.Identity{"alice": directory.NewIdentity("alice",
		directory.WithVerifier(func(p string) error {
			if p == "right" {
				return nil
			}
			return directory.ErrWrongPassword
		}))}}
	s.basicOnce.Do(func() { s.basic = th })
	get := func(pw string) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "198.51.100.9:1234"
		r.SetBasicAuth("alice", pw)
		w := httptest.NewRecorder()
		if _, ok, refused := s.basicLogin(w, r); refused {
			return w.Code
		} else if ok {
			return http.StatusOK
		}
		return http.StatusUnauthorized
	}
	if c := get("right"); c != http.StatusOK || len(slept) != 0 {
		t.Fatalf("the right password after 20 foreign failures: %d, waits %v", c, slept)
	}
	if c := get("wrong"); c != http.StatusUnauthorized || len(slept) != 1 {
		t.Errorf("a wrong password: %d, waits %v, want 401 after one wait", c, slept)
	}
}

// A full house refuses a failure rather than letting it skip the wait, and so
// does one name that already has its share waiting.
func TestAFullHouseRefusesFailuresNeverSkipsTheWait(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	var slept []time.Duration
	throttleSleep = func(_ context.Context, d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { throttleSleep = realThrottleSleep })
	for i := 0; i < basicDelayFree+1; i++ {
		th.fail(fmt.Sprintf("192.0.%d.1", i), "alice")
	}
	th.pending = map[string]int{}
	th.waiting.Store(basicDelayHolders)
	if th.failed(context.Background(), "198.51.100.1", "alice") || len(slept) != 0 {
		t.Errorf("a failure past the house was answered: waits %v", slept)
	}
	if th.waiting.Load() != basicDelayHolders {
		t.Errorf("waiting = %d, want %d", th.waiting.Load(), basicDelayHolders)
	}
	th.waiting.Store(0)
	th.pending = map[string]int{"alice": basicDelayPerName}
	if th.failed(context.Background(), "198.51.100.1", "alice") || len(slept) != 0 {
		t.Errorf("a failure past the name's share was answered: waits %v", slept)
	}
	if !th.failed(context.Background(), "198.51.100.1", "bob") {
		t.Error("another name was refused")
	}
	if th.waiting.Load() != 0 || th.pending["alice"] != basicDelayPerName {
		t.Errorf("places leaked: waiting %d, pending %v", th.waiting.Load(), th.pending)
	}
}

// Places are counted per name and given back one at a time; a long name is
// cut to the same key whatever follows the cut.
func TestPlacesAreGivenBackOneByOne(t *testing.T) {
	th := newAuthThrottle(time.Now)
	if !th.hold("a") || !th.hold("a") || th.pending["a"] != 2 || th.waiting.Load() != 2 {
		t.Fatalf("two holds: pending %v waiting %d", th.pending, th.waiting.Load())
	}
	th.release("a")
	if th.pending["a"] != 1 || th.waiting.Load() != 1 {
		t.Errorf("one release: pending %v waiting %d", th.pending, th.waiting.Load())
	}
	th.release("a")
	if _, there := th.pending["a"]; there || th.waiting.Load() != 0 {
		t.Errorf("both released: pending %v waiting %d", th.pending, th.waiting.Load())
	}
	long := strings.Repeat("x", basicNameMax)
	if nameKey(long+"yz") != long || nameKey("ABC") != "abc" || nameKey(long) != long {
		t.Error("nameKey does not cut at basicNameMax and fold case")
	}
	if len(nameKey(long+"y")) != basicNameMax {
		t.Error("a name one past the limit was not cut")
	}
}

// The wait ends with the request: a client that went away holds nothing.
func TestTheDelayEndsWithTheRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { realThrottleSleep(ctx, time.Hour); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled request is still waiting")
	}
}

// A failed login takes the same whichever source holds the name: the slowest
// refusal learned, and an unknown name spends exactly that.
func TestEveryFailureTakesTheSlowestRefusal(t *testing.T) {
	s := &server{}
	s.refusals.learn("the file", time.Millisecond)
	s.refusals.learn("ldap", 90*time.Millisecond)
	var slept []time.Duration
	dummySleep = func(d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { dummySleep = time.Sleep })
	for i := 0; i < 50; i++ {
		s.dummyVerify("x")
	}
	for _, d := range slept {
		if d != 90*time.Millisecond {
			t.Fatalf("an unknown name slept %v, want %v every time", d, 90*time.Millisecond)
		}
	}
	if got := (&refusalTimes{}).floor(); got != refusalUnseeded {
		t.Errorf("floor with nothing learned = %v, want %v", got, refusalUnseeded)
	}
}

// A full table looks at a few entries to choose whom to forget, not at all of
// them: the least-failing key of the whole table is the victim only now and then.
func TestEvictionLooksAtAFewEntriesOnly(t *testing.T) {
	now := time.Unix(1e9, 0)
	const keys, trials = 200, 20
	wholeTable := 0
	for range trials {
		tb := newFailTable(func() time.Time { return now }, 1<<30, keys)
		for i := 0; i < keys; i++ {
			for j := 0; j <= i; j++ {
				tb.add(fmt.Sprintf("k%d", i))
			}
		}
		tb.add("new")
		if _, held := tb.cur["k0"]; !held {
			wholeTable++
		}
		if tb.count("new") != 1 || len(tb.cur) != keys {
			t.Fatalf("new key counted %d, table holds %d keys", tb.count("new"), len(tb.cur))
		}
	}
	if wholeTable > trials/2 {
		t.Errorf("the least-failing of the whole table went %d times in %d: the sample is not bounded", wholeTable, trials)
	}
}
