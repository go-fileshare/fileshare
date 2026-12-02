// SPDX-License-Identifier: BSD-3-Clause

//go:build !nos3

package main

import "testing"

// The S3 child keeps trusted_proxies, static_keys = false and sts from the
// parent's serve block: a dropped static_keys = false would leave long-lived
// keys working in a process the configuration said refuses them, and a dropped
// trusted_proxies would make the throttle count the proxy as the client.
func TestServeOneServesTheS3Block(t *testing.T) {
	dir := t.TempDir()
	top := "oidc {\n  issuer   = \"https://idp.example\"\n  audience = \"fileshare\"\n  client_id = \"app\"\n}\n"
	b := serveOneBlock(t, dir, "s3", top, "trusted_proxies = [\"127.0.0.1\"]\n  static_keys = false\n  sts = true")
	if len(b.proxies) != 1 {
		t.Errorf("s3 trusted_proxies dropped: %+v", b)
	}
	if b.StaticKeys == nil || *b.StaticKeys {
		t.Errorf("s3 static_keys = false dropped: the child would accept static keys: %+v", b)
	}
	if !b.STS {
		t.Errorf("s3 sts dropped: %+v", b)
	}
}
