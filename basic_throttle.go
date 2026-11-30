// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// A password is something a client may guess as fast as the network goes, so
// every FAILED attempt is counted and a source at its limit is refused (429)
// before a password is checked. One throttle serves every protocol that checks
// a password over HTTP (WebDAV Basic, S3 signatures).
//
// ⛔ What is counted is the failures of the SAME SOURCE, never anybody else's:
//
//   - per source: the address (an IPv6 one as its /64);
//   - per (source, name): so that one source cannot hammer one account.
//
// There is deliberately no per-name counter shared between sources. One would
// let any stranger lock a person out by failing as them from anywhere, and the
// right password would then be refused. Guesses spread over many sources are
// each bounded by their source's limit; telling those apart from a crowd behind
// one proxy is what trusted_proxies is for (X-Forwarded-For is believed only
// from the listed proxies).
//
// Memory is bounded: two generations of at most basicTable keys each. A key
// that finds the table full is NOT tracked -- the throttle fails open for it,
// so flooding it with names or sources can never refuse somebody else; it can
// only stop the throttle noticing the flood's own newcomers, which every other
// bound still covers.
const (
	basicFailsPerSource = 30
	basicFailsPerPair   = 10
	basicTable          = 10000
	basicNameMax        = 256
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

// add counts one failure, unless the table is full of other keys.
func (t *failTable) add(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.roll()
	if _, there := t.cur[key]; !there && len(t.cur) >= t.max {
		return
	}
	t.cur[key]++
}

type authThrottle struct{ src, pair *failTable }

func newAuthThrottle(now func() time.Time) *authThrottle {
	return &authThrottle{
		src:  newFailTable(now, basicFailsPerSource, basicTable),
		pair: newFailTable(now, basicFailsPerPair, basicTable),
	}
}

func pairKey(src, name string) string {
	name = strings.ToLower(name)
	if len(name) > basicNameMax {
		name = name[:basicNameMax]
	}
	return src + "\x00" + name
}

// blocked: this source, or this source as this name, has failed too often.
func (t *authThrottle) blocked(src, name string) bool {
	return t.src.over(src) || t.pair.over(pairKey(src, name))
}

func (t *authThrottle) fail(src, name string) {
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
	if s.matches(name, password) {
		return name, true, false
	}
	t.fail(src, name)
	return name, false, false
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

func (t *refusalTimes) of(where string) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	if d, ok := t.avg[where]; ok {
		return d
	}
	return refusalUnseeded
}
