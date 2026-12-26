package dnsgeeo

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
)

// A redis that restarted without its data answered every lookup "not listed": a clean result
// for every domain until the next daily load.
func TestLookupOnARedisWithoutTheListsIsAnError(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.Set("dnsgeeo:whois:example.com", "{}") // the WHOIS cache shares it
	engine, err := NewSignalEngine("redis://" + mr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if got, err := engine.Lookup(context.Background(), "bit.ly", nil); err == nil {
		t.Fatalf("answered %+v from an empty redis", got)
	}
	mr.SAdd("signals:suspicious_tlds", "xyz") // one list missing or not is the loader's to say
	if _, err := engine.Lookup(context.Background(), "bit.ly", nil); err != nil {
		t.Fatalf("refused with a list loaded: %v", err)
	}
}
