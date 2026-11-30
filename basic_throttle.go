// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"net/http"
	"strings"
	"time"
)

// HTTP Basic is a password a client may guess as fast as the network goes, so
// every FAILED attempt is counted -- per source address and per name -- and a
// source or a name at its limit is refused (429) before a password is checked.
// It is the STS limiter (sts.go), not a second one: same sliding window, same
// bounded table, fed by failures instead of requests.
//
// Per name, so that guesses spread over many addresses still meet a limit; the
// price is that somebody who knows a name can make that name's logins wait a
// minute. That is the usual trade and is kept short: one minute, not a lockout.
// Behind a reverse proxy every client shares the proxy's address, which is why
// the per-source limit is the larger.
const (
	basicFailsPerSource = 30
	basicFailsPerName   = 10
	basicTable          = 10000
	basicNameMax        = 256
)

type basicThrottle struct{ src, usr *rateLimiter }

func newBasicThrottle(now func() time.Time) *basicThrottle {
	return &basicThrottle{
		src: newRateLimiter(now, basicFailsPerSource, basicTable),
		usr: newRateLimiter(now, basicFailsPerName, basicTable),
	}
}

func basicNameKey(name string) string {
	name = strings.ToLower(name)
	if len(name) > basicNameMax {
		name = name[:basicNameMax]
	}
	return name
}

func (t *basicThrottle) blocked(src, name string) bool {
	return t.src.limited(src) || t.usr.limited(basicNameKey(name))
}

func (t *basicThrottle) fail(src, name string) {
	t.src.allow(src)
	t.usr.allow(basicNameKey(name))
}

// basicLimiter is the server's, made on first use.
func (s *server) basicLimiter() *basicThrottle {
	s.basicOnce.Do(func() { s.basic = newBasicThrottle(time.Now) })
	return s.basic
}

// basicLogin checks the Basic credentials of a request. refused means the
// request was throttled and the 429 is already written; otherwise ok says
// whether the password was right (and false with no credentials at all).
func (s *server) basicLogin(w http.ResponseWriter, r *http.Request) (name string, ok, refused bool) {
	name, password, has := r.BasicAuth()
	if !has {
		return "", false, false
	}
	t := s.basicLimiter()
	src := clientSource(r, nil)
	if t.blocked(src, name) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
		return name, false, true
	}
	if s.matches(name, password) {
		return name, true, false
	}
	t.fail(src, name)
	return name, false, false
}
