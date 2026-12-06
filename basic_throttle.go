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
	// basicDelayHolders bounds the attempts holding a place while they wait,
	// basicDelayPerName those of one name. An attempt that finds no place still
	// waits the same delay, without one, and is only refused (429) when a bound
	// below is over -- decided BEFORE its password is looked at, so that neither
	// the status nor the timing of a full house depends on the password.
	basicDelayHolders = 4096
	basicDelayPerName = 64
	// The attempts waiting at once, with or without a place, from one address,
	// one (address, name) pair and one range; those waiting without a place, per
	// name and in all. Over one of them an attempt is refused with no password
	// check. The per-name bound keeps the failures of one name from refusing the
	// attempts of another; the bound in all is only a ceiling on memory.
	basicWaitersPerSource    = 8
	basicWaitersPerPair      = 4
	basicWaitersPerNet       = 32
	basicWaitersLoosePerName = 256
	basicWaitersLoose        = 4096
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
	// wsrc, wpair and wnet count the attempts waiting per address, pair and
	// range; loose those waiting without a place. All under pmu.
	wsrc, wpair, wnet map[string]int
	loose             int
	looseBy           map[string]int // per name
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
		wsrc:    map[string]int{},
		wpair:   map[string]int{},
		wnet:    map[string]int{},
		looseBy: map[string]int{},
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

// turn is the wait of an attempt from a source that has not logged in as this
// name, taken BEFORE its password is looked at: what a failure of this name
// would wait. Right or wrong, every such attempt waits the same, so neither the
// speed of the answer nor the status tells a guesser anything. A full house
// changes nothing for it: an attempt without a place waits the same, and only
// a bound over (the waiters of the address, the pair, the range, or those
// without a place) refuses it -- also with no password check, so a refusal never
// depends on the password. hungUp says the request ended during the wait.
func (t *authThrottle) turn(ctx context.Context, src, name string) (refused, hungUp bool) {
	key := nameKey(name)
	d := delayFor(t.name.count(key) + 1)
	if d == 0 {
		return false, false
	}
	release, ok := t.admit(src, name, key)
	if !ok {
		return true, false
	}
	defer release()
	throttleSleep(ctx, d)
	return false, ctx.Err() != nil
}

// admit lets one more attempt wait, or says that a bound is over. It takes a
// place when the house has one, and counts the attempt against its address,
// pair and range either way.
func (t *authThrottle) admit(src, name, key string) (release func(), ok bool) {
	pk, nk := pairKey(src, name), networkOf(src)
	t.pmu.Lock()
	defer t.pmu.Unlock()
	if t.wsrc[src] >= basicWaitersPerSource || t.wpair[pk] >= basicWaitersPerPair || t.wnet[nk] >= basicWaitersPerNet {
		return func() {}, false
	}
	placed := t.holdLocked(key)
	if !placed {
		// Only THIS name's attempts without a place count against it: another
		// name's failures never refuse it (the ceiling in all is far above).
		if t.looseBy[key] >= basicWaitersLoosePerName || t.loose >= basicWaitersLoose {
			return func() {}, false
		}
		t.loose++
		t.looseBy[key]++
	}
	t.wsrc[src]++
	t.wpair[pk]++
	t.wnet[nk]++
	return func() {
		t.pmu.Lock()
		defer t.pmu.Unlock()
		if placed {
			t.releaseLocked(key)
		} else {
			t.loose--
			dec(t.looseBy, key)
		}
		dec(t.wsrc, src)
		dec(t.wpair, pk)
		dec(t.wnet, nk)
	}, true
}

// dec takes one from a counter and forgets the key at zero.
func dec(m map[string]int, k string) {
	if n := m[k]; n > 1 {
		m[k] = n - 1
	} else {
		delete(m, k)
	}
}

// slowFailure makes a known source's wrong password wait as a failure of the
// name does, when a place is free; it is never refused (a source that has logged
// in as this name is not a stranger guessing it).
func (t *authThrottle) slowFailure(ctx context.Context, name string) {
	key := nameKey(name)
	d := delayFor(t.name.count(key))
	if d == 0 || !t.hold(key) {
		return
	}
	defer t.release(key)
	throttleSleep(ctx, d)
}

// hold takes a place among the attempts waiting, in all and for this name.
func (t *authThrottle) hold(key string) bool {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	return t.holdLocked(key)
}

func (t *authThrottle) holdLocked(key string) bool {
	if t.waiting.Load() >= basicDelayHolders || t.pending[key] >= basicDelayPerName {
		return false
	}
	t.waiting.Add(1)
	t.pending[key]++
	return true
}

func (t *authThrottle) release(key string) {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	t.releaseLocked(key)
}

func (t *authThrottle) releaseLocked(key string) {
	dec(t.pending, key)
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
	ctx := r.Context()
	// A source that has logged in as this name before keeps its own path: the
	// password is verified at once, a right one is answered at once whatever
	// strangers have failed as the name.
	if t.known(src, name) {
		if s.matchesCtx(ctx, name, password) {
			t.touch(src, name)
			return name, true, false
		}
		t.fail(src, name)
		t.slowFailure(ctx, name)
		return name, false, false
	}
	// Any other source waits BEFORE its password is looked at, so the status and
	// the timing of the answer depend on the password only after the same delay
	// for right and wrong, full house or not. A client that hangs up first is
	// counted as a failure, whatever its password was.
	refused, hungUp := t.turn(ctx, src, name)
	if refused {
		refuseThrottled(w)
		return name, false, true
	}
	if hungUp {
		t.fail(src, name)
		return name, false, false
	}
	if s.matchesCtx(ctx, name, password) {
		t.remember(src, name)
		return name, true, false
	}
	t.fail(src, name)
	return name, false, false
}

// known says whether this source has logged in as this name before.
func (t *authThrottle) known(src, name string) bool {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	_, ok := t.seen[pairKey(src, name)]
	return ok
}

// touch notes that a known source has just logged in again, so that eviction,
// which picks the least recently seen, keeps the ones in use.
func (t *authThrottle) touch(src, name string) {
	t.pmu.Lock()
	defer t.pmu.Unlock()
	k := pairKey(src, name)
	if _, ok := t.seen[k]; ok {
		t.seen[k] = t.now()
	}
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
