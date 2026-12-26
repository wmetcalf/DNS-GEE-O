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
