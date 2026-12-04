// SPDX-License-Identifier: BSD-3-Clause

//go:build !unix

package main

func hangUpSelf() error { return nil }
