// SPDX-License-Identifier: BSD-3-Clause

//go:build unix && !darwin

package launch

// rightsRefused is false off macOS: a receive is retried only where the
// kernel is known to leave the bytes behind when it refuses it. Linux
// delivers the bytes and flags the lost descriptors with MSG_CTRUNC instead;
// on a kernel not read, an error ends the read rather than risk reading the
// same message twice or the next one as this one.
func rightsRefused(error) bool { return false }
