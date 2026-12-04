// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A password is something a client may guess as fast as the network goes, so
// every FAILED attempt is counted and a source at its limit is refused (429)
// before a password is checked. One throttle serves every protocol that checks
// a password over HTTP (WebDAV Basic, S3 signatures).
//
// ⛔ What REFUSES is the failures of the SAME SOURCE (or its own network),
// never of somebody else's name:
//
//   - per source: the address (an IPv6 one as its /64);
//   - per (source, name): so that one source cannot hammer one account;
//   - per network: the /24 (IPv4) or /48 (IPv6) the source is in, a wall for
//     a guesser who owns a whole range and so a source for every attempt.
//
// What only DELAYS is the name: failures as a name from ANY source slow the
// answer to the next FAILURE of that name (delayFor) and never refuse a
// password.
//
// A per-name REFUSAL, or a delay before the password is checked, would let any
// stranger lock a person out by failing as them from anywhere, so the password
// is verified first, a right one is answered at once, and the name counter
// only makes a wrong one wait, up to basicDelayMax. Guesses spread over many sources
// are each bounded by their source's limit; telling those apart from a crowd
// behind one proxy is what trusted_proxies is for (X-Forwarded-For is believed
// only from the listed proxies).
//
// Memory is bounded: two generations of at most basicTable keys each. A key
// that finds a table full takes the place of the least-failing of a few
// entries sampled from it, so a new source or name is ALWAYS counted and a
// flood of one-off keys can only push out other one-off keys: whoever has
// failed the most stays. The throttle never fails open for a source.
const (
	basicFailsPerSource = 30
	basicFailsPerPair   = 10
	basicFailsPerNet    = 300
	basicTable          = 10000
	basicNameMax        = 256
	// basicEvictSample is how many entries are looked at to pick the one to
	// evict: constant work under the lock, whatever the table's size.
	basicEvictSample = 8
	// basicDelayFree is how many failures of a name in a minute are answered at
	// once; past them the answer waits 100 ms << (n - free), at most basicDelayMax.
	basicDelayFree = 10
	basicDelayMax  = 30 * time.Second
	// basicDelayHolders bounds the failures waiting at once, basicDelayPerName
	// those of one name. A failure that finds no place is refused (429), never
	// answered at once: a full house must not turn the delay off.
	basicDelayHolders = 4096
	basicDelayPerName = 64
)

// failTable counts failures per key in a sliding minute (two generations).
type failTable struct {
	mu        sync.Mutex
	now       func() time.Time
	limit     int
	max       int
	start     time.Time
	cur, prev map[string]int
}

func newFailTable(now func() time.Time, limit, max int) *failTable {
	return &failTable{now: now, limit: limit, max: max, start: now(), cur: map[string]int{}, prev: map[string]int{}}
}

// roll ages the generations; the caller holds the lock.
func (t *failTable) roll() time.Time {
	now := t.now()
	switch el := now.Sub(t.start); {
	case el < 0 || el >= 2*time.Minute:
		t.start, t.cur, t.prev = now, map[string]int{}, map[string]int{}
	case el >= time.Minute:
		t.start, t.prev, t.cur = t.start.Add(time.Minute), t.cur, map[string]int{}
	}
	return now
}

// weight is what a count of the previous minute still weighs now.
func (t *failTable) weight(prev int, now time.Time) int {
	left := time.Minute - now.Sub(t.start)
	return int(int64(prev) * int64(left) / int64(time.Minute))
}

// over says whether the key has used its failures.
func (t *failTable) over(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.roll()
	return t.cur[key]+t.weight(t.prev[key], now) >= t.limit
}

// count is what the key has failed in the sliding minute.
func (t *failTable) count(key string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.roll()
	return t.cur[key] + t.weight(t.prev[key], now)
}

// add counts one failure. A key the full table does not hold yet takes the
// place of the least-failing of a few entries: it is always counted.
func (t *failTable) add(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.roll()
	if _, there := t.cur[key]; !there && len(t.cur) >= t.max {
		victim, low, seen := "", 0, 0
		for k, n := range t.cur { // map order starts anywhere: a sample
			if seen == 0 || n < low {
				victim, low = k, n
			}
			if seen++; seen >= basicEvictSample {
				break
			}
		}
		delete(t.cur, victim)
	}
	t.cur[key]++
}

type authThrottle struct {
	src, pair, net, name *failTable
	// waiting counts the failures held by a delay; pending counts them per name.
	waiting atomic.Int64
	pmu     sync.Mutex
	pending map[string]int
	// seen holds the (source, name) pairs that have logged in successfully, and
	// when they last did.
	seen map[string]time.Time
	now  func() time.Time
}

// seenKeep is how long a source that logged in is safe from being forgotten to
// make room for a new one.
const seenKeep = 24 * time.Hour

func newAuthThrottle(now func() time.Time) *authThrottle {
	return &authThrottle{
		src:  newFailTable(now, basicFailsPerSource, basicTable),
		pair: newFailTable(now, basicFailsPerPair, basicTable),
		net:  newFailTable(now, basicFailsPerNet, basicTable),
		name: newFailTable(now, 0, basicTable),

		pending: map[string]int{},
		seen:    map[string]time.Time{},
		now:     now,
	}
}

// networkOf is the wider range a source belongs to: an IPv4 address as its
// /24, an IPv6 source (already its /64) as its /48; anything else as written.
func networkOf(src string) string {
	if p, err := netip.ParsePrefix(src); err == nil && p.Addr().Is6() {
		q, _ := p.Addr().Prefix(48)
		return q.String()
	}
	if a, err := netip.ParseAddr(src); err == nil && a.Is4() {
		q, _ := a.Prefix(24)
		return q.String()
	}
	return src
}

func nameKey(name string) string {
	name = strings.ToLower(name)
	if len(name) > basicNameMax {
		name = name[:basicNameMax]
	}
	return name
}

// throttleSleep waits d or until ctx ends; a variable so a test can see it.
var throttleSleep = realThrottleSleep

func realThrottleSleep(ctx context.Context, d time.Duration) {
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-tm.C:
	case <-ctx.Done():
	}
}

// delayFor is how long a name's answers wait after its failures.
func delayFor(n int) time.Duration {
	if n <= basicDelayFree {
		return 0
	}
	shift := n - basicDelayFree
	if shift > 9 { // 100 ms << 9 is past the cap, and a shift must not overflow
		return basicDelayMax
	}
	return min(basicDelayMax, 100*time.Millisecond<<shift)
}

// failed counts a wrong password and answers for it: a name that is being
// guessed makes the answer to a FAILURE wait. A correct password never reaches
// here, so it is never delayed. False is a refusal (429) to write: too many
// failures of the name are already waiting, and a failure must not skip the
// wait because the house is full.
func (t *authThrottle) failed(ctx context.Context, src, name string) bool {
	t.fail(src, name)
	key := nameKey(name)
	d := delayFor(t.name.count(key))
	if d == 0 {
		return true
	}
	if !t.hold(key) {
		return false
	}
	defer t.release(key)
	throttleSleep(ctx, d)
	return true
}

// hold takes a place among the failures waiting, in all and for this name.
func (t *authThrottle) hold(key string) bool {
	if t.waiting.Add(1) > basicDelayHolders {
		t.waiting.Add(-1)
		return false
	}
	t.pmu.Lock()
	defer t.pmu.Unlock()
	if t.pending[key] >= basicDelayPerName {
		t.waiting.Add(-1)
		return false
	}
	t.pending[key]++
	return true
}

func (t *authThrottle) release(key string) {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	if n := t.pending[key]; n > 1 {
		t.pending[key] = n - 1
	} else {
		delete(t.pending, key)
	}
	t.waiting.Add(-1)
}

func pairKey(src, name string) string {
	return src + "\x00" + nameKey(name)
}

// blocked: this source, this source as this name, or the network it is in, has
// failed too often.
func (t *authThrottle) blocked(src, name string) bool {
	return t.src.over(src) || t.pair.over(pairKey(src, name)) || t.net.over(networkOf(src))
}

func (t *authThrottle) fail(src, name string) {
	t.src.add(src)
	t.pair.add(pairKey(src, name))
	t.net.add(networkOf(src))
	t.name.add(nameKey(name))
}

// failOwn counts a refusal that may be a person's policy and not a guess (a
// HEAD answered 403, whose reason cannot be read): against this source and this
// source as this name only, so that it never reaches a neighbour through the
// network wall or the name's delay.
func (t *authThrottle) failOwn(src, name string) {
	t.src.add(src)
	t.pair.add(pairKey(src, name))
}

// throttle is the server's, made on first use.
func (s *server) throttle() *authThrottle {
	s.basicOnce.Do(func() { s.basic = newAuthThrottle(time.Now) })
	return s.basic
}

// refuseThrottled writes the 429 a throttled source gets.
func refuseThrottled(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
}

// basicLogin checks the Basic credentials of a request. refused means the
// request was throttled and the 429 is already written; otherwise ok says
// whether the password was right (and false with no credentials at all).
func (s *server) basicLogin(w http.ResponseWriter, r *http.Request) (name string, ok, refused bool) {
	name, password, has := r.BasicAuth()
	if !has {
		return "", false, false
	}
	t := s.throttle()
	src := clientSource(r, s.proxiesFor("webdav"))
	if t.blocked(src, name) {
		refuseThrottled(w)
		return name, false, true
	}
	// Verified first. A source that has logged in as this name before is
	// answered at once, whatever strangers have failed as it. Any other source
	// waits for its answer, right or wrong, so that the speed of an answer
	// tells a guesser nothing and hanging up early gains nothing.
	ctx := r.Context()
	if s.matchesCtx(ctx, name, password) {
		if t.known(src, name) {
			return name, true, false
		}
		if !t.stranger(ctx, src, name) {
			return name, false, false
		}
		t.remember(src, name)
		return name, true, false
	}
	if !t.failed(ctx, src, name) {
		refuseThrottled(w)
		return name, false, true
	}
	return name, false, false
}

// stranger makes a right password from a source that has never logged in as
// this name wait as long as a wrong one would, and counts a client that hangs
// up first as a failure, so that neither the speed of the answer nor the count
// left behind tells right from wrong. True means the password is accepted.
// A right password is NEVER refused: when the places are full it waits all the
// same, without taking one (the wait is bounded by basicDelayMax and by the
// request), so strangers who fill the places cannot lock the person out. The
// walls per source, pair and network still bound the guessing.
func (t *authThrottle) stranger(ctx context.Context, src, name string) bool {
	key := nameKey(name)
	d := delayFor(t.name.count(key) + 1) // what a failure of this name would wait
	if d > 0 {
		if t.hold(key) {
			defer t.release(key)
		}
		throttleSleep(ctx, d)
	}
	if ctx.Err() != nil {
		t.fail(src, name)
		return false
	}
	return true
}

// known says whether this source has logged in as this name before.
func (t *authThrottle) known(src, name string) bool {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	_, ok := t.seen[pairKey(src, name)]
	return ok
}

// remember keeps a source that has logged in as this name. A full table makes
// room by forgetting the longest-silent of a sample, and only when that one has
// been silent for seenKeep: otherwise the newcomer is not kept (it waits again
// next time), so that new sources cannot flush the ones that log in. Only a
// right password gets here.
func (t *authThrottle) remember(src, name string) {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	k := pairKey(src, name)
	now := t.now()
	if _, ok := t.seen[k]; !ok && len(t.seen) >= basicTable {
		victim, oldest, seen := "", time.Time{}, 0
		for k, at := range t.seen { // map order starts anywhere: a sample
			if seen == 0 || at.Before(oldest) {
				victim, oldest = k, at
			}
			if seen++; seen >= basicEvictSample {
				break
			}
		}
		if now.Sub(oldest) < seenKeep {
			return
		}
		delete(t.seen, victim)
	}
	t.seen[k] = now
}

// proxiesFor is the trusted_proxies of the protocol's serve block.
func (s *server) proxiesFor(protocol string) []netip.Prefix {
	if b := s.cfg.serveBlockFor(protocol); b != nil {
		return b.proxies
	}
	return nil
}

// refusalTimes keeps, per source of people, how long refusing a known name
// takes, so that an unknown name can spend the same: how long a refusal takes
// must not say whether the name exists, nor which source it would have gone to.
type refusalTimes struct {
	mu  sync.Mutex
	avg map[string]time.Duration
}

// refusalUnseeded is what a source nobody has been refused by yet is assumed to
// take: a bind over a network or a slow hash, not the nothing of a map lookup.
const refusalUnseeded = 20 * time.Millisecond

// refusalFloorMax bounds the floor: one slow directory must not make every
// failed login hold its request that long.
const refusalFloorMax = 5 * time.Second

func (t *refusalTimes) learn(where string, d time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.avg == nil {
		t.avg = map[string]time.Duration{}
	}
	if old, ok := t.avg[where]; ok {
		d = (old*7 + d) / 8
	}
	t.avg[where] = d
}

func (t *refusalTimes) known(where string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.avg[where]
	return ok
}

// floor is what EVERY failed login takes, whichever source holds the name and
// whether there is a name at all: the slowest refusal learned, and at least
// refusalUnseeded (a source nobody has been refused by yet is assumed to take
// that). A failure shorter than it is padded up to it.
func (t *refusalTimes) floor() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	d := refusalUnseeded
	for _, v := range t.avg {
		d = max(d, v)
	}
	return min(d, refusalFloorMax)
}

func (t *refusalTimes) of(where string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	if d, ok := t.avg[where]; ok {
		return d
	}
	return refusalUnseeded
}
