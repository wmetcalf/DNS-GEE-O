package dnsgeeo

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The helper reads DNSGEEO_WHOIS_REFRESH from the environment it inherits, and what it says
// about the age of its answer reaches the output.
func TestRunWhoisToolPassesRefreshAndFetchTime(t *testing.T) {
	tool := filepath.Join(t.TempDir(), "stub.py")
	script := `import json, os
print(json.dumps([{"domain": "example.com", "cache_hit": True, "whois_fetched_at": "2026-01-02T03:04:05+00:00",
                   "whois_refresh_error": "asked=" + os.environ.get("DNSGEEO_WHOIS_REFRESH", "")}]))`
	if err := os.WriteFile(tool, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DNSGEEO_WHOIS_REFRESH", "1")
	got, err := RunWhoisTool(context.Background(), "python3", tool, []string{"example.com"}, 5*time.Second, 1)
	if err != nil {
		t.Fatal(err)
	}
	info := got["example.com"]
	if info == nil || !info.CacheHit || info.WhoisFetchedAt != "2026-01-02T03:04:05+00:00" || info.WhoisRefreshError != "asked=1" {
		t.Fatalf("unexpected answer: %+v", info)
	}
}

// The helper must end before its caller kills it, so it is told the exact time it has.
func TestRunWhoisToolPassesTheExactTimeout(t *testing.T) {
	tool := filepath.Join(t.TempDir(), "stub.py")
	script := `import json, sys
print(json.dumps([{"domain": "example.com", "registrar": sys.argv[sys.argv.index("--timeout") + 1]}]))`
	if err := os.WriteFile(tool, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	for timeout, want := range map[time.Duration]string{
		500 * time.Millisecond: "0.500", 3500 * time.Millisecond: "3.500", 20 * time.Second: "20.000", 0: "8.000",
	} {
		got, err := RunWhoisTool(context.Background(), "python3", tool, []string{"example.com"}, timeout, 1)
		if err != nil || got["example.com"] == nil || got["example.com"].Registrar != want {
			t.Fatalf("%v: got %+v, %v", timeout, got["example.com"], err)
		}
	}
}
