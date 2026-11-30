// SPDX-License-Identifier: BSD-3-Clause

//go:build !nos3

package main

import (
	"net/http"
	"testing"
)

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
