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
	if refused, _ := th.turn(context.Background(), "198.51.100.1", "alice"); refused || len(slept) != 0 {
		t.Fatalf("within the free failures: delays %v", slept)
	}
	th.fail("192.0.99.1", "Alice")
	// Strangers' failures as alice: another source is not refused, and its
	// failure now waits.
	if th.blocked("198.51.100.77", "ALICE") {
		t.Fatal("a name that is being guessed was refused to somebody else")
	}
	if refused, _ := th.turn(context.Background(), "198.51.100.2", "ALICE"); refused {
		t.Fatal("an attempt within the house was refused")
	}
	if len(slept) != 1 || slept[0] != 200*time.Millisecond {
		t.Errorf("delays = %v, want one of 200ms", slept)
	}
	if refused, _ := th.turn(context.Background(), "198.51.100.3", "bob"); refused || len(slept) != 1 {
		t.Errorf("another name was delayed: %v", slept)
	}
}

// aliceServer is a server whose alice has the password "right", a throttle
// that 20 strangers have failed as alice through, and a login that says what
// came of it: the status, and whether the request was cancelled first.
func aliceServer(t *testing.T) (th *authThrottle, login func(src, pw string, hungUp bool) int, slept *[]time.Duration) {
	t.Helper()
	now := time.Unix(1e9, 0)
	th = newAuthThrottle(func() time.Time { return now })
	slept = new([]time.Duration)
	throttleSleep = func(_ context.Context, d time.Duration) { *slept = append(*slept, d) }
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
	login = func(src, pw string, hungUp bool) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if hungUp {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			r = r.WithContext(ctx)
		}
		r.RemoteAddr = src + ":1234"
		r.SetBasicAuth("alice", pw)
		w := httptest.NewRecorder()
		if _, ok, refused := s.basicLogin(w, r); refused {
			return w.Code
		} else if ok {
			return http.StatusOK
		}
		return http.StatusUnauthorized
	}
	return th, login, slept
}

// A source that has logged in as alice before is answered at once, whoever
// has failed as her since: the right password of a known source never waits.
func TestTheRightPasswordOfAKnownSourceIsNeverDelayed(t *testing.T) {
	th, login, slept := aliceServer(t)
	th.remember("198.51.100.9", "ALICE")
	if c := login("198.51.100.9", "right", false); c != http.StatusOK || len(*slept) != 0 {
		t.Fatalf("a known source after 20 foreign failures: %d, waits %v", c, *slept)
	}
	if c := login("198.51.100.9", "wrong", false); c != http.StatusUnauthorized || len(*slept) != 1 {
		t.Errorf("a wrong password: %d, waits %v, want 401 after one wait", c, *slept)
	}
}

// A source that has never logged in as alice waits for its answer, right or
// wrong: an instant answer no longer tells the two apart. A guesser who hangs
// up before the wait ends is given nothing, not even the success.
func TestASourceNotKnownWaitsWhateverThePasswordIs(t *testing.T) {
	th, login, slept := aliceServer(t)
	if c := login("198.51.100.5", "wrong", false); c != http.StatusUnauthorized || len(*slept) != 1 {
		t.Fatalf("a wrong guess: %d, waits %v", c, *slept)
	}
	wrongWait := (*slept)[0]
	// Hanging up early: the right guess is not accepted, and counts as a failure.
	before := th.src.count("198.51.100.6")
	if c := login("198.51.100.6", "right", true); c != http.StatusUnauthorized {
		t.Fatalf("a right guess whose client hung up was accepted: %d", c)
	}
	if got := th.src.count("198.51.100.6"); got != before+1 {
		t.Errorf("a hung-up right guess left %d failures, want %d", got, before+1)
	}
	if th.known("198.51.100.6", "alice") {
		t.Error("a hung-up right guess made its source known")
	}
	if len(*slept) != 2 || (*slept)[1] != wrongWait {
		t.Errorf("a right guess waited %v, a wrong one %v", *slept, wrongWait)
	}
	// Staying: it waits as long as a wrong one did, is accepted, and is known now.
	if c := login("198.51.100.7", "right", false); c != http.StatusOK || len(*slept) != 3 || (*slept)[2] != wrongWait {
		t.Fatalf("a right guess that stayed: %d, waits %v (a wrong one waited %v)", c, *slept, wrongWait)
	}
	if c := login("198.51.100.7", "right", false); c != http.StatusOK || len(*slept) != 3 {
		t.Errorf("the second login of a known source: %d, waits %v", c, *slept)
	}
}

// A full house is no oracle: a right and a wrong password from strangers wait
// the same delay, without a place, and only then are told apart (200 and 401);
// neither is refused, and neither takes or leaks a place.
func TestAFullHouseIsNotAPasswordOracle(t *testing.T) {
	th, login, slept := aliceServer(t)
	th.waiting.Store(basicDelayHolders)
	if c := login("198.51.100.9", "wrong", false); c != http.StatusUnauthorized || len(*slept) != 1 {
		t.Fatalf("a wrong password past the house: %d, waits %v, want 401 after one wait", c, *slept)
	}
	if c := login("198.51.100.8", "right", false); c != http.StatusOK || len(*slept) != 2 || (*slept)[0] != (*slept)[1] {
		t.Errorf("a right password past the house: %d, waits %v, want 200 after the same wait", c, *slept)
	}
	if !th.known("198.51.100.8", "alice") {
		t.Error("a served login did not make its source known")
	}
	if th.waiting.Load() != basicDelayHolders || th.loose != 0 || len(th.wsrc)+len(th.wpair)+len(th.wnet) != 0 {
		t.Errorf("leaked: waiting %d, loose %d, counters %v %v %v", th.waiting.Load(), th.loose, th.wsrc, th.wpair, th.wnet)
	}
}

// Over a bound on waiters an attempt is refused with 429 BEFORE its password is
// looked at, so the refusal is the same for a right and a wrong one and nobody
// waits for it.
func TestWaiterBoundsRefuseWithoutLookingAtThePassword(t *testing.T) {
	cases := []struct {
		name string
		fill func(th *authThrottle)
	}{
		{"address", func(th *authThrottle) { th.wsrc["198.51.100.1"] = basicWaitersPerSource }},
		{"pair", func(th *authThrottle) { th.wpair[pairKey("198.51.100.1", "alice")] = basicWaitersPerPair }},
		{"range", func(th *authThrottle) { th.wnet[networkOf("198.51.100.1")] = basicWaitersPerNet }},
		{"name", func(th *authThrottle) {
			th.waiting.Store(basicDelayHolders)
			th.looseBy["alice"] = basicWaitersLoosePerName
		}},
		{"global", func(th *authThrottle) { th.waiting.Store(basicDelayHolders); th.loose = basicWaitersLoose }},
	}
	for _, c := range cases {
		for _, pw := range []string{"right", "wrong"} {
			th, login, slept := aliceServer(t)
			c.fill(th)
			if got := login("198.51.100.1", pw, false); got != http.StatusTooManyRequests || len(*slept) != 0 {
				t.Errorf("%s bound, %s password: %d, waits %v, want 429 and no wait", c.name, pw, got, *slept)
			}
			if th.known("198.51.100.1", "alice") || th.src.count("198.51.100.1") != 0 {
				t.Errorf("%s bound, %s password: a refused attempt left a trace", c.name, pw)
			}
		}
	}
}

// The attempts without a place of one name never refuse another name's: with
// "alice" at her bound, "bob" is still let in.
func TestLooseBoundIsPerName(t *testing.T) {
	th := newAuthThrottle(time.Now)
	th.waiting.Store(basicDelayHolders)
	var releases []func()
	for i := 0; i < basicWaitersLoosePerName; i++ {
		src := fmt.Sprintf("10.%d.%d.1", i/200, i%200)
		release, ok := th.admit(src, "alice", "alice")
		if !ok {
			t.Fatalf("attempt %d of alice refused below her bound", i)
		}
		releases = append(releases, release)
	}
	if _, ok := th.admit("203.0.113.1", "alice", "alice"); ok {
		t.Error("alice over her bound was admitted")
	}
	release, ok := th.admit("203.0.113.9", "bob", "bob")
	if !ok {
		t.Fatal("bob refused because of alice's attempts")
	}
	release()
	for _, r := range releases {
		r()
	}
	if th.loose != 0 || len(th.looseBy) != 0 {
		t.Errorf("not given back: loose %d, %v", th.loose, th.looseBy)
	}
}

// Below its bounds an attempt without a place is let in and counted, and the
// counts come back when it ends.
func TestAdmitCountsAndGivesBack(t *testing.T) {
	th := newAuthThrottle(time.Now)
	th.waiting.Store(basicDelayHolders)
	release, ok := th.admit("198.51.100.1", "alice", "alice")
	if !ok || th.loose != 1 || th.wsrc["198.51.100.1"] != 1 || th.wpair[pairKey("198.51.100.1", "alice")] != 1 || th.wnet["198.51.100.0/24"] != 1 {
		t.Fatalf("admitted %v: loose %d, %v %v %v", ok, th.loose, th.wsrc, th.wpair, th.wnet)
	}
	release()
	if th.loose != 0 || len(th.wsrc)+len(th.wpair)+len(th.wnet) != 0 || th.waiting.Load() != basicDelayHolders {
		t.Errorf("not given back: loose %d, %v %v %v, waiting %d", th.loose, th.wsrc, th.wpair, th.wnet, th.waiting.Load())
	}
	th.waiting.Store(0)
	release, ok = th.admit("198.51.100.1", "alice", "alice")
	if !ok || th.loose != 0 || th.waiting.Load() != 1 || th.pending["alice"] != 1 {
		t.Fatalf("a place was free but not taken: loose %d, waiting %d", th.loose, th.waiting.Load())
	}
	release()
	if th.waiting.Load() != 0 || len(th.pending) != 0 {
		t.Errorf("place not given back: waiting %d, pending %v", th.waiting.Load(), th.pending)
	}
}

// A known source that logs in again is stamped: after more than seenKeep from
// its first login, a full table does not evict it for a newcomer, while one
// that never came back is replaced.
func TestAKnownSourceInDailyUseSurvivesEviction(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	// Every pair logs in at the start; only the daily one comes back, every 20 h.
	for i := 0; i < basicTable; i++ {
		th.remember(fmt.Sprintf("10.%d.%d.1", i/256, i%256), "alice")
	}
	daily := "10.0.0.1"
	for day := 0; day < 3; day++ {
		now = now.Add(20 * time.Hour)
		th.touch(daily, "alice")
	}
	// 60 h in: everyone else has been silent past seenKeep.
	for i := 0; i < 50; i++ {
		th.remember(fmt.Sprintf("203.0.113.%d", i), "alice")
	}
	if !th.known(daily, "alice") {
		t.Fatal("a source that logged in every 20 hours was evicted")
	}
	if len(th.seen) != basicTable {
		t.Errorf("table size %d, want %d", len(th.seen), basicTable)
	}
}

// A full table of known sources keeps the ones that logged in lately: a new
// source is not kept in their place, but one silent for a day is replaced.
func TestKnownSourcesAreNotFlushedByNewOnes(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	for i := 0; i < basicTable; i++ {
		th.remember(fmt.Sprintf("10.%d.%d.1", i/256, i%256), "alice")
	}
	now = now.Add(seenKeep - time.Second)
	th.remember("203.0.113.1", "alice")
	if th.known("203.0.113.1", "alice") || len(th.seen) != basicTable {
		t.Errorf("a newcomer displaced a recent source: known %v, size %d", th.known("203.0.113.1", "alice"), len(th.seen))
	}
	now = now.Add(2 * time.Second)
	th.remember("203.0.113.1", "alice")
	if !th.known("203.0.113.1", "alice") || len(th.seen) != basicTable {
		t.Errorf("a source silent for a day was not replaced: size %d", len(th.seen))
	}
}

// The padding of a failure ends with the request, and the floor it pads to is
// bounded, so one slow directory cannot make failed logins hold their requests.
func TestThePadOfAFailureEndsWithTheRequestAndTheFloorIsBounded(t *testing.T) {
	s := &server{who: map[string]*directory.Identity{"eli": directory.NewIdentity("eli",
		directory.WithVerifier(func(string) error { return directory.ErrWrongPassword }))}}
	s.refusals.learn("slow", time.Hour)
	if f := s.refusals.floor(); f != refusalFloorMax {
		t.Fatalf("floor = %v, want the bound %v", f, refusalFloorMax)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if s.matchesCtx(ctx, "eli", "x") {
		t.Fatal("a wrong password matched")
	}
	if took := time.Since(start); took > refusalFloorMax/2 {
		t.Errorf("a cancelled request was held %v by the pad", took)
	}
}

// The table of known sources is bounded.
func TestKnownSourcesAreBounded(t *testing.T) {
	th := newAuthThrottle(time.Now)
	for i := 0; i < basicTable+10; i++ {
		th.remember(fmt.Sprintf("10.%d.%d.1", i/256, i%256), "alice")
	}
	if len(th.seen) > basicTable {
		t.Errorf("%d known pairs, bound %d", len(th.seen), basicTable)
	}
}

// A name that already has its share of places waiting still makes a newcomer
// wait the same, without a place; another name is untouched.
func TestANamesFullShareLeavesNewcomersWaitingWithoutAPlace(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	var slept []time.Duration
	throttleSleep = func(_ context.Context, d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { throttleSleep = realThrottleSleep })
	for i := 0; i < basicDelayFree+1; i++ {
		th.fail(fmt.Sprintf("192.0.%d.1", i), "alice")
	}
	th.pending["alice"] = basicDelayPerName
	if refused, hungUp := th.turn(context.Background(), "198.51.100.1", "alice"); refused || hungUp || len(slept) != 1 {
		t.Errorf("past the name's share: refused %v, waits %v", refused, slept)
	}
	if th.pending["alice"] != basicDelayPerName || th.waiting.Load() != 0 || th.loose != 0 {
		t.Errorf("places leaked: waiting %d, pending %v, loose %d", th.waiting.Load(), th.pending, th.loose)
	}
	if refused, _ := th.turn(context.Background(), "198.51.100.1", "bob"); refused || len(slept) != 1 {
		t.Errorf("another name was refused or delayed: %v", slept)
	}
	// A known source's wrong password never skips its wait while a place is
	// free, and is never refused when none is.
	th.pending = map[string]int{}
	th.slowFailure(context.Background(), "alice")
	if len(slept) != 2 {
		t.Errorf("a known source's failure waited %v", slept)
	}
	th.waiting.Store(basicDelayHolders)
	th.slowFailure(context.Background(), "alice")
	if len(slept) != 2 {
		t.Errorf("a known source's failure waited with no place: %v", slept)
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

// An unknown name's wait ends with the request, as a known name's pad does.
func TestTheWaitOfAnUnknownNameEndsWithTheRequest(t *testing.T) {
	s := &server{}
	s.refusals.learn("slow", time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	s.dummyVerify(ctx, "x")
	if took := time.Since(start); took > refusalFloorMax/2 {
		t.Errorf("a cancelled request was held %v by the dummy wait", took)
	}
}

// A failed login takes the same whichever source holds the name: the slowest
// refusal learned, and an unknown name spends exactly that.
func TestEveryFailureTakesTheSlowestRefusal(t *testing.T) {
	s := &server{}
	s.refusals.learn("the file", time.Millisecond)
	s.refusals.learn("ldap", 90*time.Millisecond)
	var slept []time.Duration
	dummySleep = func(_ context.Context, d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { dummySleep = realThrottleSleep })
	for i := 0; i < 50; i++ {
		s.dummyVerify(context.Background(), "x")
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

// turn reports a refusal, and does not wait, when admission fails.
func TestTurnReportsARefusalWhenAdmissionFails(t *testing.T) {
	now := time.Unix(1e9, 0)
	th := newAuthThrottle(func() time.Time { return now })
	var slept []time.Duration
	throttleSleep = func(_ context.Context, d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { throttleSleep = realThrottleSleep })
	for i := 0; i < basicDelayFree+1; i++ {
		th.fail(fmt.Sprintf("192.0.%d.1", i), "alice")
	}
	th.wsrc["198.51.100.1"] = basicWaitersPerSource
	refused, hungUp := th.turn(context.Background(), "198.51.100.1", "alice")
	if !refused || hungUp || len(slept) != 0 {
		t.Errorf("refused %v, hungUp %v, waits %v: want a refusal without a wait", refused, hungUp, slept)
	}
}
