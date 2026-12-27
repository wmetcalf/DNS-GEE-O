package dnsgeeo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/miekg/dns"
	geoip2 "github.com/oschwald/geoip2-golang"
)

// ---------------- Types ----------------

type Config struct {
	DNSServers     []string
	LookupTimeout  time.Duration
	Parallelism    int
	PreferIPv6     bool
	CheckMalicious bool
	DoH            bool
	Signals        bool
	SignalsRedis   string
	TrancoTier     string
	EnableWhois    bool
	WhoisToolPath  string
	WhoisPython    string
	WhoisTimeout   time.Duration
	WhoisWorkers   int

	CityDBPath     string
	ASNDBPath      string
	LOLFSaaSDBPath string
	IPCacheSize int
	IPCacheTTL  time.Duration
}

type GeoInfo struct {
	CountryISO  string  `json:"country_iso,omitempty"`
	CountryName string  `json:"country_name,omitempty"`
	Region      string  `json:"region,omitempty"`
	City        string  `json:"city,omitempty"`
	Latitude    float64 `json:"latitude,omitempty"`
	Longitude   float64 `json:"longitude,omitempty"`
}

type ASNInfo struct {
	Number uint   `json:"number,omitempty"`
	Org    string `json:"organization,omitempty"`
}

type IPEnriched struct {
	IP     string   `json:"ip"`
	Family string   `json:"family"`
	Geo    *GeoInfo `json:"geo,omitempty"`
	ASN    *ASNInfo `json:"asn,omitempty"`
}

type HostResult struct {
	Domain       string         `json:"domain"`
	Resolved     bool           `json:"resolved"`
	DNSServer    string         `json:"dns_server,omitempty"`
	Malicious    *bool          `json:"malicious,omitempty"`
	IPs          []IPEnriched   `json:"ips,omitempty"`
	Whois        *WhoisToolInfo `json:"whois,omitempty"`
	WhoisError   string         `json:"whois_error,omitempty"`
	LOLFSaaS     *LOLFSaaSMatch `json:"lolfsaas,omitempty"`
	Signals      *SignalResult  `json:"signals,omitempty"`
	SignalsError string         `json:"signals_error,omitempty"`
	Error        string         `json:"error,omitempty"`
}

// -------------- Resolver ---------------

type RRResolver struct {
	servers    []string
	rr         uint32
	Transport  DNSTransport
	PreferIPv6 bool
}

func NewRRResolver(servers []string) *RRResolver {
	if len(servers) == 0 {
		servers = []string{"8.8.8.8:53", "8.8.4.4:53"}
	}
	return &RRResolver{servers: servers}
}

func (r *RRResolver) nextIndex() int {
	return int(atomic.AddUint32(&r.rr, 1)-1) % len(r.servers)
}

func (r *RRResolver) nextServer() string {
	return r.servers[r.nextIndex()]
}

func (r *RRResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, string, error) {
	if len(r.servers) == 0 {
		return nil, "", errors.New("no DNS servers configured")
	}

	if r.Transport != nil {
		return r.lookupDoH(ctx, host)
	}

	var usedServer string
	var mu sync.Mutex
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			server := r.nextServer()
			mu.Lock()
			if usedServer == "" {
				usedServer = server
			}
			mu.Unlock()
			d := &net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, network, server)
		},
	}
	ips, err := resolver.LookupIPAddr(ctx, host)
	mu.Lock()
	finalServer := usedServer
	mu.Unlock()
	return ips, finalServer, err
}

const maxCNAMEHops = 10

// exchange asks servers[idx] and, when that fails or has not answered after half of the time
// left, one more server: the next configured one. The first try keeps running beside the
// second, so a slow answer is not lost and the caller's deadline covers both. Any DNS answer
// is final, whatever its rcode. It returns the index of the server that answered.
func (r *RRResolver) exchange(ctx context.Context, msg *dns.Msg, idx int) (*dns.Msg, int, error) {
	type reply struct {
		msg *dns.Msg
		idx int
		err error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // ends the try that was not needed
	replies := make(chan reply, 2)
	ask := func(i int) {
		q := msg.Copy()
		go func() {
			m, err := r.Transport.Exchange(ctx, q, r.servers[i])
			replies <- reply{m, i, err}
		}()
	}

	ask(idx)
	var half <-chan time.Time // never fires without a deadline
	if deadline, ok := ctx.Deadline(); ok {
		t := time.NewTimer(time.Until(deadline) / 2)
		defer t.Stop()
		half = t.C
	}
	next := (idx + 1) % len(r.servers)
	for pending, retried := 1, false; ; {
		select {
		case <-half:
			half = nil
			if !retried {
				retried = true
				pending++
				ask(next)
			}
		case got := <-replies:
			pending--
			if got.err == nil {
				return got.msg, got.idx, nil
			}
			if !retried && ctx.Err() == nil {
				retried = true
				pending++
				ask(next)
			} else if pending == 0 {
				return nil, got.idx, got.err
			}
		}
	}
}

func (r *RRResolver) lookupDoH(ctx context.Context, host string) ([]net.IPAddr, string, error) {
	idx := r.nextIndex()
	server := r.servers[idx]
	var ips []net.IPAddr
	qname := dns.Fqdn(host)

	for i := 0; i < maxCNAMEHops; i++ {
		if ctx.Err() != nil {
			return nil, server, ctx.Err()
		}

		// Query A records
		msgA := new(dns.Msg)
		msgA.SetQuestion(qname, dns.TypeA)
		msgA.RecursionDesired = true

		respA, idxA, err := r.exchange(ctx, msgA, idx)
		idx, server = idxA, r.servers[idxA] // stay with the one that answers
		if err != nil {
			return nil, server, err
		}

		// Check DNS error codes before parsing answers
		switch respA.Rcode {
		case dns.RcodeSuccess:
			// ok
		case dns.RcodeNameError:
			return nil, server, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		case dns.RcodeServerFailure:
			return nil, server, &net.DNSError{Err: "server misbehaving", Name: host}
		case dns.RcodeRefused:
			return nil, server, &net.DNSError{Err: "refused", Name: host}
		default:
			return nil, server, fmt.Errorf("dns: unexpected rcode %d for %s", respA.Rcode, host)
		}

		// Check for CNAME in the answer
		var foundCNAME string
		for _, rr := range respA.Answer {
			switch v := rr.(type) {
			case *dns.A:
				ips = append(ips, net.IPAddr{IP: v.A})
			case *dns.CNAME:
				foundCNAME = v.Target
			}
		}

		// Query AAAA records only when IPv6 is enabled
		if r.PreferIPv6 {
			msgAAAA := new(dns.Msg)
			msgAAAA.SetQuestion(qname, dns.TypeAAAA)
			msgAAAA.RecursionDesired = true

			respAAAA, idxAAAA, err := r.exchange(ctx, msgAAAA, idx)
			if err != nil && len(ips) == 0 && foundCNAME == "" {
				return nil, server, err // unanswered is not "no records"
			}
			if err == nil {
				if len(ips) == 0 {
					idx, server = idxAAAA, r.servers[idxAAAA]
				}
				for _, rr := range respAAAA.Answer {
					switch v := rr.(type) {
					case *dns.AAAA:
						ips = append(ips, net.IPAddr{IP: v.AAAA})
					case *dns.CNAME:
						if foundCNAME == "" {
							foundCNAME = v.Target
						}
					}
				}
			}
		}

		// If we got IPs, we're done
		if len(ips) > 0 {
			return ips, server, nil
		}

		// If we got a CNAME but no IPs, follow it
		if foundCNAME != "" {
			qname = foundCNAME
			continue
		}

		// No IPs, no CNAME — we're done
		break
	}

	if len(ips) == 0 {
		return nil, server, noRecordsError(host)
	}
	return ips, server, nil
}

// noRecordsError is an answer without an address, its CNAMEs followed.
type noRecordsError string

func (e noRecordsError) Error() string { return "no A/AAAA records found for " + string(e) }

func ParseServers(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return []string{"8.8.8.8:53", "8.8.4.4:53"}
	}
	parts := strings.Split(csv, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, ":") {
			p = p + ":53"
		}
		out = append(out, p)
	}
	return out
}

func classifyLookupError(err error) string {
	if err == nil {
		return ""
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.As(err, new(noRecordsError)) {
		return "no_records" // before the text below: the name may hold any word
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "connection refused"):
		return "lookup_failed" // nobody answered; "refused" is a DNS answer
	case strings.Contains(msg, "no such host"):
		return "nxdomain"
	case strings.Contains(msg, "server misbehaving"):
		return "servfail"
	case strings.Contains(msg, "refused"):
		return "refused"
	case strings.Contains(msg, "i/o timeout"):
		return "timeout"
	default:
		return "lookup_failed"
	}
}

// -------------- DB open/cache ----------

var ipCache *expirable.LRU[string, IPEnriched]

func InitCache(size int, ttl time.Duration) {
	if size <= 0 {
		size = 10000
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	ipCache = expirable.NewLRU[string, IPEnriched](size, nil, ttl)
}

func OpenDBs(cfg *Config) (city *geoip2.Reader, asn *geoip2.Reader, err error) {
	if cfg.CityDBPath != "" {
		c, e := geoip2.Open(cfg.CityDBPath)
		if e != nil {
			return nil, nil, e
		}
		city = c
	}
	if cfg.ASNDBPath != "" {
		a, e := geoip2.Open(cfg.ASNDBPath)
		if e != nil {
			if city != nil {
				_ = city.Close()
			}
			return nil, nil, e
		}
		asn = a
	}
	return city, asn, nil
}

// -------------- Malicious domain check -------------

// CheckMaliciousDomain uses Quad9's threat intelligence to check if a domain is malicious.
// Quad9 (9.9.9.9) blocks malicious domains by returning NXDOMAIN with RA flag set to 0.
// NOTE: This check runs regardless of primary DNS resolution status, as Quad9 may have
// different results (blocked domains vs genuinely non-existent domains).
// An error means the check gave no verdict, not that the domain is clean.
func CheckMaliciousDomain(ctx context.Context, domain string, timeout time.Duration, transport DNSTransport) (bool, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	msg.RecursionDesired = true

	var response *dns.Msg
	var err error

	if transport != nil {
		tctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		response, err = transport.Exchange(tctx, msg, "9.9.9.9:53")
	} else {
		client := &dns.Client{Timeout: timeout}
		response, _, err = client.Exchange(msg, "9.9.9.9:53")
	}

	if err != nil {
		return false, err
	}

	switch response.Rcode {
	case dns.RcodeNameError:
		return !response.RecursionAvailable, nil
	case dns.RcodeSuccess:
		return false, nil
	}
	return false, fmt.Errorf("quad9 answered %s", dns.RcodeToString[response.Rcode])
}

// -------------- Core logic -------------

func ResolveAndEnrichBatch(ctx context.Context, r *RRResolver, inputs []string, cfg *Config, cityDB *geoip2.Reader, asnDB *geoip2.Reader, lolfsaasDB *LOLFSaaSDB, transport DNSTransport, signals *SignalEngine) ([]HostResult, error) {
	timeout := cfg.LookupTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	par := cfg.Parallelism
	if par <= 0 {
		par = 64
	}
	results := make([]HostResult, len(inputs))
	var whoisByDomain map[string]*WhoisToolInfo
	var whoisErr string
	if cfg.EnableWhois && cfg.WhoisToolPath != "" {
		domains := uniqueDomains(inputs)
		if len(domains) > 0 {
			perDomain := cfg.WhoisTimeout
			if perDomain <= 0 {
				perDomain = timeout
				if perDomain < 8*time.Second {
					perDomain = 8 * time.Second
				}
			}
			toolTimeout := perDomain * time.Duration(len(domains))
			if toolTimeout > 5*time.Minute {
				toolTimeout = 5 * time.Minute
			}
			wctx, cancel := context.WithTimeout(ctx, toolTimeout)
			info, err := RunWhoisTool(wctx, cfg.WhoisPython, cfg.WhoisToolPath, domains, toolTimeout, cfg.WhoisWorkers)
			cancel()
			if err != nil {
				whoisErr = err.Error()
				// Set empty map to distinguish "failed" from "disabled"
				whoisByDomain = make(map[string]*WhoisToolInfo)
			} else {
				whoisByDomain = info
			}
		}
	}

	sem := make(chan struct{}, par)
	var wg sync.WaitGroup

	for i, raw := range inputs {
		wg.Add(1)
		sem <- struct{}{}

		go func(idx int, token string) {
			defer wg.Done()
			defer func() { <-sem }()

			host := hostToken(token)
			if host == "" {
				results[idx] = HostResult{Domain: host, Resolved: false, Error: "lookup_failed"}
				return
			}

			if ip := net.ParseIP(host); ip != nil {
				info, _ := EnrichIP(ip, cityDB, asnDB)
				results[idx] = HostResult{
					Domain:   host,
					Resolved: true,
					IPs:      []IPEnriched{info},
				}
				return
			}

			cctx, cancel := context.WithTimeout(ctx, timeout)
			addrs, usedServer, err := r.LookupIPAddr(cctx, host)
			cancel()

			var errText string
			if err != nil {
				errText = classifyLookupError(err)
			}
			if errText == "" && len(addrs) == 0 {
				errText = "no_records"
			}

			// Always run malicious check if enabled, regardless of DNS resolution status
			// This is important because Quad9 may block malicious domains that our DNS can't resolve
			var maliciousPtr *bool
			if cfg.CheckMalicious {
				// Left out when the check failed: "false" would read as clean.
				if isMalicious, err := CheckMaliciousDomain(ctx, host, timeout, transport); err == nil {
					maliciousPtr = &isMalicious
				}
			}

			uniq := unique(addrs, cfg.PreferIPv6)
			enriched := make([]IPEnriched, 0, len(uniq))
			for _, a := range uniq {
				info, _ := EnrichIP(a.IP, cityDB, asnDB)
				enriched = append(enriched, info)
			}

			result := HostResult{
				Domain:    host,
				Resolved:  len(enriched) > 0,
				DNSServer: usedServer,
				Malicious: maliciousPtr,
				IPs:       enriched,
				Error:     errText,
			}
			// Simplified WHOIS handling: if WHOIS was enabled, check results
			if cfg.EnableWhois && cfg.WhoisToolPath != "" && whoisByDomain != nil {
				if info, ok := whoisByDomain[host]; ok {
					result.Whois = info
				} else if whoisErr != "" {
					// Domain wasn't in successful results, so WHOIS lookup failed
					result.WhoisError = whoisErr
				}
			}
			if match := lolfsaasDB.Match(host); match != nil {
				result.LOLFSaaS = match
			}
			if signals != nil {
				// Collect nameservers from WHOIS if available
				var nameservers []string
				if result.Whois != nil {
					nameservers = result.Whois.NameServers
				}
				sigResult, sigErr := signals.Lookup(ctx, host, nameservers)
				if sigErr != nil {
					result.SignalsError = sigErr.Error()
				} else {
					if !sigResult.NewlyRegistered && result.Whois != nil && result.Whois.AgeDays != nil && *result.Whois.AgeDays < 30 {
						sigResult.NewlyRegistered = true
					}
					result.Signals = sigResult
				}
			}
			results[idx] = result
		}(i, raw)
	}

	wg.Wait()
	return results, nil
}

func unique(in []net.IPAddr, preferV6 bool) []net.IPAddr {
	seen := map[string]struct{}{}
	out := make([]net.IPAddr, 0, len(in))
	for _, a := range in {
		ip := a.IP
		if ip == nil {
			continue
		}
		if ip.To4() == nil && !preferV6 {
			continue
		}
		s := ip.String()
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, a)
	}
	return out
}

func EnrichIP(ip net.IP, cityDB *geoip2.Reader, asnDB *geoip2.Reader) (IPEnriched, error) {
	// Create cache key that includes which DBs are available
	// This prevents returning stale data when DB availability changes
	hasCityDB := cityDB != nil
	hasASNDB := asnDB != nil
	key := fmt.Sprintf("%s:%t:%t", ip.String(), hasCityDB, hasASNDB)

	if ipCache != nil {
		if v, ok := ipCache.Get(key); ok {
			return v, nil
		}
	}
	info := IPEnriched{IP: ip.String()}
	if ip.To4() != nil {
		info.Family = "v4"
	} else {
		info.Family = "v6"
	}

	if cityDB != nil {
		if rec, err := cityDB.City(ip); err == nil {
			g := GeoInfo{
				CountryISO:  rec.Country.IsoCode,
				CountryName: rec.Country.Names["en"],
				Latitude:    rec.Location.Latitude,
				Longitude:   rec.Location.Longitude,
			}
			if len(rec.Subdivisions) > 0 {
				g.Region = rec.Subdivisions[0].Names["en"]
			}
			if rec.City.Names != nil {
				g.City = rec.City.Names["en"]
			}
			info.Geo = &g
		}
	}
	if asnDB != nil {
		if rec, err := asnDB.ASN(ip); err == nil {
			info.ASN = &ASNInfo{
				Number: rec.AutonomousSystemNumber,
				Org:    rec.AutonomousSystemOrganization,
			}
		}
	}

	if ipCache != nil {
		ipCache.Add(key, info)
	}
	return info, nil
}

// -------------- helpers ----------------

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func atoi(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return def
}

type JSON = map[string]any

func Marshal(v any, pretty bool) ([]byte, error) {
	if pretty {
		return json.MarshalIndent(v, "", "  ")
	}
	return json.Marshal(v)
}
