// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"fmt"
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

	for i := 0; i < basicDelayFree; i++ {
		th.fail(fmt.Sprintf("192.0.%d.1", i), "Alice")
	}
	if !th.admit(context.Background(), "198.51.100.1", "alice") || len(slept) != 0 {
		t.Fatalf("within the free failures: delays %v", slept)
	}
	th.fail("192.0.99.1", "alice")
	if !th.admit(context.Background(), "198.51.100.1", "ALICE") {
		t.Fatal("a name that is being guessed was refused to somebody else")
	}
	if len(slept) != 1 || slept[0] != 200*time.Millisecond {
		t.Errorf("delays = %v, want one of 200ms", slept)
	}
	if !th.admit(context.Background(), "198.51.100.1", "bob") || len(slept) != 1 {
		t.Errorf("another name was delayed: %v", slept)
	}

	// A full house answers at once rather than holding one more goroutine.
	th.waiting.Store(basicDelayHolders)
	th.admit(context.Background(), "198.51.100.1", "alice")
	if len(slept) != 1 {
		t.Errorf("a wait began with %d already waiting: %v", basicDelayHolders, slept)
	}
	if th.waiting.Load() != basicDelayHolders {
		t.Errorf("waiting = %d after the answer, want %d", th.waiting.Load(), basicDelayHolders)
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

// An unknown name spends the time of ONE source, the first of the lookup
// order that holds anybody, however the map of people happens to iterate.
func TestUnknownNameSpendsTheFirstSourcesTime(t *testing.T) {
	file := directory.NewIdentity("a", directory.From("the file"))
	ldap := directory.NewIdentity("b", directory.From("ldap"))
	s := &server{who: map[string]*directory.Identity{"b": ldap, "a": file}}
	s.dir = directory.NewSet(&directory.Static{Name: "the file"}, &directory.Static{Name: "ldap"})
	s.refusals.learn("the file", time.Millisecond)
	s.refusals.learn("ldap", 90*time.Millisecond)
	var slept []time.Duration
	dummySleep = func(d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { dummySleep = time.Sleep })
	for i := 0; i < 50; i++ {
		s.dummyVerify("x")
	}
	for _, d := range slept {
		if d != time.Millisecond {
			t.Fatalf("an unknown name slept %v, want %v every time", d, time.Millisecond)
		}
	}
	// With no order to read, the least name, still the same every time.
	s.dir = nil
	if got := s.defaultWhere(); got != "ldap" {
		t.Errorf("without an order: %q, want ldap", got)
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
