package dnsgeeo

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSTransport abstracts DNS message exchange over different protocols.
type DNSTransport interface {
	Exchange(ctx context.Context, msg *dns.Msg, server string) (*dns.Msg, error)
}

// UDPTransport sends DNS queries over UDP using miekg/dns.
type UDPTransport struct {
	Timeout time.Duration
}

func (t *UDPTransport) Exchange(ctx context.Context, msg *dns.Msg, server string) (*dns.Msg, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	client := &dns.Client{Timeout: timeout}
	resp, _, err := client.ExchangeContext(ctx, msg, server)
	return resp, err
}

// dohServerMap maps well-known DNS server IPs to their DoH endpoint URLs.
var dohServerMap = map[string]string{
	"8.8.8.8:53": "https://dns.google/dns-query",
	"8.8.4.4:53": "https://dns.google/dns-query",
	"9.9.9.9:53": "https://dns.quad9.net/dns-query",
}

// ResolveDoHURL maps a server address to a DoH URL.
// If the server starts with "https://", it is returned as-is.
// Known IPs are mapped via dohServerMap.
// Unknown servers return an error.
func ResolveDoHURL(server string) (string, error) {
	if strings.HasPrefix(server, "https://") {
		return server, nil
	}
	if url, ok := dohServerMap[server]; ok {
		return url, nil
	}
	host := strings.TrimSuffix(server, ":53")
	return "", fmt.Errorf("--doh: no DoH endpoint known for server %s; use an https:// URL in --dns instead", host)
}

// DoHTransport sends DNS queries over HTTPS using RFC 8484 wire format.
type DoHTransport struct {
	Client *http.Client
	// known holds a client per dohServerMap entry, dialing that address.
	known map[string]*http.Client
}

func (t *DoHTransport) Exchange(ctx context.Context, msg *dns.Msg, server string) (*dns.Msg, error) {
	url, err := ResolveDoHURL(server)
	if err != nil {
		return nil, err
	}

	packed, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("doh: failed to pack DNS message: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(packed))
	if err != nil {
		return nil, fmt.Errorf("doh: failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	client := t.known[server]
	if client == nil {
		client = t.Client
	}
	if client == nil {
		client = http.DefaultClient
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: server returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, fmt.Errorf("doh: failed to read response body: %w", err)
	}

	response := new(dns.Msg)
	if err := response.Unpack(body); err != nil {
		return nil, fmt.Errorf("doh: failed to unpack DNS response: %w", err)
	}

	return response, nil
}

const dohClientTimeout = 10 * time.Second

// dohAddrDial is how long a known server's own address may take to connect before its name
// is dialed instead. http.Transport dials without the caller's deadline.
const dohAddrDial = 500 * time.Millisecond

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// NewDoHTransport creates a DoHTransport with shared HTTP clients.
func NewDoHTransport() *DoHTransport {
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	return newDoHTransport(d.DialContext)
}

// newDoHTransport gives every known server a client that connects to the server's own
// address. The default pair shares the name dns.google: by name, both would be one
// connection behind one system DNS lookup, and a single lost packet of that lookup stalls it
// for longer than the default timeout. TLS still verifies the name.
func newDoHTransport(dial dialFunc) *DoHTransport {
	t := &DoHTransport{
		Client: &http.Client{Timeout: dohClientTimeout},
		known:  map[string]*http.Client{},
	}
	for server, url := range dohServerMap {
		ip, _, _ := net.SplitHostPort(server)
		name := strings.TrimSuffix(strings.TrimPrefix(url, "https://"), "/dns-query") + ":443"
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != name { // a proxy
				return dial(ctx, network, addr)
			}
			actx, cancel := context.WithTimeout(ctx, dohAddrDial)
			conn, err := dial(actx, network, net.JoinHostPort(ip, "443"))
			cancel()
			if err != nil && ctx.Err() == nil { // the name may have another address (IPv6)
				return dial(ctx, network, addr)
			}
			return conn, err
		}
		t.known[server] = &http.Client{Transport: transport, Timeout: dohClientTimeout}
	}
	return t
}
