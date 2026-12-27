package dnsgeeo

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeDoH is a local DoH server. handle returns the answer to a query, or nil to never
// answer it.
type fakeDoH struct {
	*httptest.Server
	hits atomic.Int32
}

func newFakeDoH(t *testing.T, handle func(q *dns.Msg) *dns.Msg) *fakeDoH {
	t.Helper()
	f := &fakeDoH{}
	stop := make(chan struct{})
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		a := handle(q)
		if a == nil {
			select {
			case <-stop:
			case <-r.Context().Done():
			}
			return
		}
		packed, _ := a.Pack()
		_, _ = w.Write(packed)
	}))
	t.Cleanup(func() { close(stop); f.Close() })
	return f
}

// answers replies with one A and one AAAA record, after a delay.
func answers(delay time.Duration) func(*dns.Msg) *dns.Msg {
	return func(q *dns.Msg) *dns.Msg {
		time.Sleep(delay)
		a := new(dns.Msg)
		a.SetReply(q)
		a.RecursionAvailable = true
		record := "A 192.0.2.1"
		if q.Question[0].Qtype == dns.TypeAAAA {
			record = "AAAA 2001:db8::1"
		}
		rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN " + record)
		a.Answer = []dns.RR{rr}
		return a
	}
}

func rcode(code int) func(*dns.Msg) *dns.Msg {
	return func(q *dns.Msg) *dns.Msg {
		a := new(dns.Msg)
		a.SetRcode(q, code)
		a.RecursionAvailable = true
		return a
	}
}

func silent(*dns.Msg) *dns.Msg { return nil }

func only(qtype uint16, then, otherwise func(*dns.Msg) *dns.Msg) func(*dns.Msg) *dns.Msg {
	return func(q *dns.Msg) *dns.Msg {
		if q.Question[0].Qtype == qtype {
			return then(q)
		}
		return otherwise(q)
	}
}

// lookup resolves one name through the batch entry point, as the CLI does.
func lookup(t *testing.T, timeout time.Duration, v6 bool, servers ...string) (HostResult, time.Duration) {
	t.Helper()
	client := &http.Client{Transport: insecureTransport()}
	r := NewRRResolver(servers)
	r.Transport = &DoHTransport{Client: client}
	r.PreferIPv6 = v6
	start := time.Now()
	out, err := ResolveAndEnrichBatch(context.Background(), r, []string{"example.com"},
		&Config{LookupTimeout: timeout, PreferIPv6: v6}, nil, nil, nil, r.Transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	return out[0], time.Since(start)
}

func deadURL(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return "https://" + l.Addr().String()
}

func TestDoHSilentFirstServerIsAnsweredByTheNextWithinTheTimeout(t *testing.T) {
	first, second := newFakeDoH(t, silent), newFakeDoH(t, answers(0))
	res, took := lookup(t, 2*time.Second, true, first.URL, second.URL)
	if !res.Resolved || len(res.IPs) != 2 || res.DNSServer != second.URL || res.Error != "" {
		t.Fatalf("got %+v", res)
	}
	if took < time.Second || took > 1900*time.Millisecond {
		t.Fatalf("took %v, want the second try at half the timeout", took)
	}
	if first.hits.Load() != 1 {
		t.Fatalf("the silent server was asked %d times; the AAAA query should stay with the one that answers", first.hits.Load())
	}
}

func TestDoHSlowFirstServerIsNotCutShort(t *testing.T) {
	first, second := newFakeDoH(t, answers(700*time.Millisecond)), newFakeDoH(t, silent)
	res, _ := lookup(t, time.Second, false, first.URL, second.URL)
	if !res.Resolved || res.DNSServer != first.URL {
		t.Fatalf("an answer inside the timeout was lost: %+v", res)
	}
}

func TestDoHDeadFirstServerIsAnsweredByTheNextAtOnce(t *testing.T) {
	broken := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer broken.Close()
	for name, first := range map[string]string{"refuses connections": deadURL(t), "answers HTTP 502": broken.URL} {
		t.Run(name, func(t *testing.T) {
			second := newFakeDoH(t, answers(0))
			res, took := lookup(t, 4*time.Second, false, first, second.URL)
			if !res.Resolved || res.DNSServer != second.URL {
				t.Fatalf("got %+v", res)
			}
			if took > 1500*time.Millisecond {
				t.Fatalf("took %v: a failed server must not be waited for", took)
			}
		})
	}
}

func TestDoHBothServersFailing(t *testing.T) {
	a, b := newFakeDoH(t, silent), newFakeDoH(t, silent)
	res, took := lookup(t, 600*time.Millisecond, true, a.URL, b.URL)
	if res.Resolved || res.Error != "timeout" {
		t.Fatalf("two silent servers: got %+v", res)
	}
	if took > 1500*time.Millisecond {
		t.Fatalf("took %v: the timeout covers both tries", took)
	}
	if a.hits.Load() != 1 || b.hits.Load() != 1 {
		t.Fatalf("asked %d and %d times, want once each", a.hits.Load(), b.hits.Load())
	}
	if res, _ := lookup(t, 2*time.Second, false, deadURL(t), deadURL(t)); res.Error != "lookup_failed" {
		t.Fatalf("two dead servers: got %q", res.Error)
	}
}

func TestDoHRealAnswersAreNotRetried(t *testing.T) {
	for _, tc := range []struct {
		code int
		want string
	}{
		{dns.RcodeNameError, "nxdomain"},
		{dns.RcodeServerFailure, "servfail"},
		{dns.RcodeRefused, "refused"},
		{dns.RcodeSuccess, "no_records"},
	} {
		t.Run(dns.RcodeToString[tc.code], func(t *testing.T) {
			first, second := newFakeDoH(t, rcode(tc.code)), newFakeDoH(t, answers(0))
			res, _ := lookup(t, 2*time.Second, true, first.URL, second.URL)
			if res.Resolved || res.Error != tc.want || res.DNSServer != first.URL {
				t.Fatalf("got %+v, want error %q", res, tc.want)
			}
			if second.hits.Load() != 0 {
				t.Fatal("a real answer was asked again elsewhere")
			}
		})
	}
}

func TestDoHAAAAIsTriedOnTheNextServerToo(t *testing.T) {
	first := newFakeDoH(t, only(dns.TypeAAAA, silent, answers(0)))
	second := newFakeDoH(t, answers(0))
	if res, _ := lookup(t, time.Second, true, first.URL, second.URL); len(res.IPs) != 2 {
		t.Fatalf("got %+v, want the A and the AAAA address", res)
	}
}

func TestDoHUnansweredAAAAIsNotNoRecords(t *testing.T) {
	f := newFakeDoH(t, only(dns.TypeAAAA, silent, rcode(dns.RcodeSuccess)))
	if res, _ := lookup(t, 300*time.Millisecond, true, f.URL); res.Error != "timeout" {
		t.Fatalf("got %+v, want timeout: nobody said there is no AAAA record", res)
	}
}

func TestDoHLateAAAAKeepsTheAAnswer(t *testing.T) {
	f := newFakeDoH(t, only(dns.TypeAAAA, silent, answers(0)))
	if res, _ := lookup(t, 300*time.Millisecond, true, f.URL); !res.Resolved || len(res.IPs) != 1 {
		t.Fatalf("got %+v", res)
	}
}

func TestClassifyWrappedErrors(t *testing.T) {
	refused := &net.OpError{Op: "dial", Err: errors.New("connect: connection refused")}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timeout"},
		{fmt.Errorf("doh: request failed: %w", context.DeadlineExceeded), "timeout"},
		{fmt.Errorf("a: %w", fmt.Errorf("b: %w", &net.DNSError{Err: "x", IsTimeout: true})), "timeout"},
		{&net.DNSError{Err: "refused", Name: "example.com"}, "refused"},
		{fmt.Errorf("doh: request failed: %w", refused), "lookup_failed"},
		{context.Canceled, "lookup_failed"},
		{noRecordsError("refused.example.com"), "no_records"},
	} {
		if got := classifyLookupError(tc.err); got != tc.want {
			t.Errorf("%v: got %q, want %q", tc.err, got, tc.want)
		}
	}
}

// The two default servers share one DoH name. Each must be reached at its own address, or
// "the next server" is the same one again, behind the same lookup of its name.
func TestKnownDoHServersAreDialedAtTheirOwnAddress(t *testing.T) {
	for server, want := range map[string]string{
		"8.8.8.8:53": "8.8.8.8:443", "8.8.4.4:53": "8.8.4.4:443", "9.9.9.9:53": "9.9.9.9:443"} {
		var dialed []string
		dial := func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			return nil, errors.New("no route")
		}
		tr := newDoHTransport(dial)
		tr.known[server].Transport.(*http.Transport).Proxy = nil // whatever the environment says
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		if _, err := tr.Exchange(context.Background(), msg, server); err == nil {
			t.Fatal("expected an error")
		}
		url, _ := ResolveDoHURL(server)
		name := url[len("https://"):len(url)-len("/dns-query")] + ":443"
		if len(dialed) != 2 || dialed[0] != want || dialed[1] != name {
			t.Errorf("%s: dialed %v, want %s and then %s", server, dialed, want, name)
		}
	}
}

func TestAnAddressThatSwallowsPacketsFallsBackToTheName(t *testing.T) {
	names := make(chan string, 4)
	tr := newDoHTransport(func(ctx context.Context, _, addr string) (net.Conn, error) {
		if addr == "8.8.8.8:443" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		names <- addr
		return nil, errors.New("no route")
	})
	tr.known["8.8.8.8:53"].Transport.(*http.Transport).Proxy = nil
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	_, _ = tr.Exchange(ctx, msg, "8.8.8.8:53")
	select {
	case got := <-names:
		if got != "dns.google:443" {
			t.Fatalf("dialed %s", got)
		}
	default:
		t.Fatal("the name was never dialed")
	}
}

func TestDoHNamesTheServerThatGaveTheAddresses(t *testing.T) {
	first := newFakeDoH(t, only(dns.TypeAAAA, silent, rcode(dns.RcodeSuccess)))
	second := newFakeDoH(t, answers(0))
	res, _ := lookup(t, time.Second, true, first.URL, second.URL)
	if len(res.IPs) != 1 || res.DNSServer != second.URL {
		t.Fatalf("got %+v, want the address and the name of the second server", res)
	}
}

func TestAFailedMaliciousCheckIsLeftOut(t *testing.T) {
	msg := func(code int, ra bool) *dns.Msg {
		m := new(dns.Msg)
		m.Rcode, m.RecursionAvailable = code, ra
		return m
	}
	for name, tc := range map[string]struct {
		resp *dns.Msg
		err  error
		want string
	}{
		"timeout":  {nil, context.DeadlineExceeded, `{"domain":"example.com","resolved":false,"error":"timeout"}`},
		"servfail": {msg(dns.RcodeServerFailure, true), nil, `{"domain":"example.com","resolved":false,"dns_server":"x","error":"servfail"}`},
		"clean":    {msg(dns.RcodeNameError, true), nil, `{"domain":"example.com","resolved":false,"dns_server":"x","malicious":false,"error":"nxdomain"}`},
		"blocked":  {msg(dns.RcodeNameError, false), nil, `{"domain":"example.com","resolved":false,"dns_server":"x","malicious":true,"error":"nxdomain"}`},
	} {
		t.Run(name, func(t *testing.T) {
			tr := &mockTransport{response: tc.resp, err: tc.err}
			r := NewRRResolver([]string{"x"})
			r.Transport = tr
			out, _ := ResolveAndEnrichBatch(context.Background(), r, []string{"example.com"},
				&Config{CheckMalicious: true}, nil, nil, nil, tr, nil)
			if tc.err != nil {
				out[0].DNSServer = ""
			}
			got, _ := json.Marshal(out[0])
			if string(got) != tc.want {
				t.Fatalf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

func insecureTransport() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // local fakes only
}
