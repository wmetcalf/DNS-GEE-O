package dnsgeeo

import (
	"strings"
	"testing"
)

func TestOneTrailingDotIsTrimmedAndTwoAreKept(t *testing.T) {
	// two: an empty label. Trimmed to one it reached the WHOIS helper as a valid name.
	got := strings.Join(uniqueDomains([]string{"a.test.", "b.test..", " c.test ", "."}), "|")
	if want := "a.test|b.test..|c.test"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
