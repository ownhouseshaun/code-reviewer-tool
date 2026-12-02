package main

import "testing"

func TestRandomTokenIsLongAndUnique(t *testing.T) {
	a, b := randomToken(), randomToken()
	if len(a) != 64 || a == b {
		t.Fatalf("weak token: %q %q", a, b)
	}
}
