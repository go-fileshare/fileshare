// SPDX-License-Identifier: BSD-3-Clause

//go:build !nos3

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Only a 403 whose error code is about the key or the signature is a guess.
func TestSigWatchCountsOnlySignatureRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"bad signature", http.StatusForbidden, "<Code>SignatureDoesNotMatch</Code>", true},
		{"unknown key", http.StatusForbidden, "<Code>InvalidAccessKeyId</Code>", true},
		{"a policy refusal", http.StatusForbidden, "<Code>AccessDenied</Code>", false},
		{"the words in a success", http.StatusOK, "SignatureDoesNotMatch", false},
		{"the words in a 400", http.StatusBadRequest, "InvalidAccessKeyId", false},
	} {
		w := &sigWatch{ResponseWriter: httptest.NewRecorder()}
		w.WriteHeader(tc.status)
		w.Write([]byte(tc.body))
		if got := w.badSignature(); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A HEAD's answer has no body to read a reason from, so it is never a proven
// guess: the caller counts its 403 against its own source and pair only.
func TestSigWatchNeverProvesAHeadGuess(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusOK, http.StatusNotFound} {
		w := &sigWatch{ResponseWriter: httptest.NewRecorder(), head: true}
		w.WriteHeader(status)
		// Even a body that names a bad signature is not believed on a HEAD.
		w.Write([]byte("<Code>SignatureDoesNotMatch</Code>"))
		if w.badSignature() {
			t.Errorf("HEAD %d is called a bad signature", status)
		}
	}
}

// HEAD 403s from many addresses of one /24, each far under its own limits, never
// refuse a neighbour: they weigh on the source and the pair, not on the network
// wall or the name. A proven guess (fail) does reach the network.
func TestHeadRefusalsNeverReachTheNeighbours(t *testing.T) {
	th := newAuthThrottle(time.Now)
	for h := 1; h <= 100; h++ {
		src := fmt.Sprintf("10.9.8.%d", h)
		for i := 0; i < basicFailsPerPair-1; i++ {
			th.failOwn(src, "alice")
		}
	}
	if th.blocked("10.9.8.200", "alice") || th.blocked("10.9.8.200", "bob") {
		t.Error("HEAD refusals from neighbours refused a source that did none")
	}
	if got := th.name.count(nameKey("alice")); got != 0 {
		t.Errorf("HEAD refusals slowed the name: %d", got)
	}
	// The same source is still bounded by its own count.
	for i := 0; i < basicFailsPerPair; i++ {
		th.failOwn("10.9.8.201", "alice")
	}
	if !th.blocked("10.9.8.201", "alice") {
		t.Error("a source that keeps being refused is not bounded by its own count")
	}
	// Proven guesses do count for the range.
	for h := 1; h <= 100; h++ {
		src := fmt.Sprintf("10.9.7.%d", h)
		for i := 0; i < basicFailsPerPair-1; i++ {
			th.fail(src, "alice")
		}
	}
	if !th.blocked("10.9.7.200", "bob") {
		t.Error("proven guesses from a whole range did not refuse the range")
	}
}

// Wrong signatures sent as HEAD are guesses like any other: they are counted.
func TestS3HeadGuessesAreThrottled(t *testing.T) {
	r := start(t, s3Config(t, t.TempDir()))
	for i := 0; i < basicFailsPerPair; i++ {
		resp, _ := s3Do(t, r, "alice", "wrong", http.MethodHead, "/")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("guess %d: %d, want 403", i, resp.StatusCode)
		}
	}
	resp, _ := s3Do(t, r, "alice", "wrong", http.MethodHead, "/")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("past the limit a HEAD guess is answered %d, want 429", resp.StatusCode)
	}
}

// A static-key S3 client guesses a password with every signature, so the same
// throttle that answers Basic guesses answers these: a source past its failures
// is refused (429) -- the right key included -- and a refusal that is not about
// the signature is not counted.
func TestS3SignatureGuessesAreThrottled(t *testing.T) {
	r := start(t, s3Config(t, t.TempDir()))

	// Right keys are never counted, however often they are used.
	for i := 0; i < 3*basicFailsPerSource; i++ {
		resp, _ := s3Do(t, r, "alice", "hunter2", http.MethodGet, "/")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("the right key before any guess: %d", resp.StatusCode)
		}
	}
	for i := 0; i < basicFailsPerPair; i++ {
		resp, _ := s3Do(t, r, "alice", "wrong", http.MethodGet, "/")
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("guess %d: %d, want 403", i, resp.StatusCode)
		}
	}
	resp, _ := s3Do(t, r, "alice", "wrong", http.MethodGet, "/")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("past the limit a guess is answered %d, want 429", resp.StatusCode)
	}
	resp, _ = s3Do(t, r, "alice", "hunter2", http.MethodGet, "/")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("the right key while this source is throttled: %d, want 429", resp.StatusCode)
	}
}
