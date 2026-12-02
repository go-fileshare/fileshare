// SPDX-License-Identifier: BSD-3-Clause

//go:build !nos3

package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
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

// A HEAD is answered without a body, so every 403 to one counts; anything else
// does not.
func TestSigWatchCountsAHeadRefusal(t *testing.T) {
	for status, want := range map[int]bool{
		http.StatusForbidden: true, http.StatusOK: false, http.StatusNotFound: false,
	} {
		w := &sigWatch{ResponseWriter: httptest.NewRecorder(), head: true}
		w.WriteHeader(status)
		if got := w.badSignature(); got != want {
			t.Errorf("HEAD %d: %v, want %v", status, got, want)
		}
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
