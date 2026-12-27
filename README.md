# DNS-GEE-O

A dumb tool with an awesome theme song: https://suno.com/s/8hFKpK0zAaSaqEQ9

![DNS-GEE-O logo](dnsgeeologo.png)

DNS-GEE-O is a high-performance concurrent DNS resolver and GeoIP enrichment CLI tool written in Go. Resolve hostnames (A/AAAA records) or process raw IPs and enrich them with geographic location and ASN information using local MaxMind GeoLite2 or DB-IP MMDB databases.

## Features
- **Concurrent DNS Resolution**: Resolve multiple domains in parallel with configurable concurrency (default: 64)
- **Round-Robin DNS**: Distribute queries across multiple DNS servers (default: 8.8.8.8:53, 8.8.4.4:53)
- **DNS over HTTPS (DoH)**: Optional RFC 8484 wire-format DoH for encrypted DNS queries (`--doh`)
- **GeoIP Enrichment**: Add geographic location data (country, region, city, coordinates) to IP addresses
- **ASN Lookup**: Identify Autonomous System Numbers and organizations
- **Malicious Domain Detection**: Integrate with Quad9's threat intelligence to flag known malicious domains (works over both UDP and DoH)
- **Domain Signal Engine**: Optional Redis-backed threat intelligence lookups (`--signals`) — URL shorteners, free subdomain hosts, suspicious TLDs, newly registered domains, bad ASNs, DDNS providers, Tranco ranking, and more
- **Optional WHOIS/RDAP**: External Python helper for WHOIS/RDAP metadata and domain age
- **IPv4 and IPv6 Support**: Query both A and AAAA records
- **IP Caching**: LRU cache (10,000 entries, 10-minute TTL) to avoid repeated GeoIP lookups
- **File Output**: Save results to JSON files
- **Pretty Printing**: Human-readable JSON output
- **No Database Required**: DNS resolution works without GeoIP databases (enrichment is optional)

## Quick install
Use the installer (requires `curl`, `tar`, `go>=1.23`):

```bash
# For MaxMind GeoLite2 (requires free license key env var)
export MAXMIND_LICENSE_KEY=YOUR_KEY_HERE
bash install.sh
# Binary will be in ./bin/dnsgeeo and DBs in ./data/
# A default config will be written to ~/.config/dnsgeeo/dnsgeeo.conf
```

If you don't have a MaxMind key, you can still run the installer to **build the CLI**; it will skip DB download and tell you how to provide your own `.mmdb` paths (e.g., DB-IP Lite).

Installer options:
- `./install.sh --user-bin` installs to `~/.local/bin` and `~/.local/share/dnsgeeo`
- `./install.sh --global-bin` installs to `/usr/local/bin` and `/usr/local/share/dnsgeeo`
- `./install.sh --bin-dir /path --data-dir /path --config-path /path`
- `./install.sh --no-config` skips writing the default config
- `./install.sh --skip-whois` skips Python WHOIS helper setup
- `WHOIS_VENV_DIR=/path ./install.sh` overrides where the WHOIS venv is created (global install defaults to `/usr/local/share/dnsgeeo/venv`)
- `DNSGEEO_TMP_DIR=/tmp/dnsgeeo ./install.sh` overrides the temporary build directory if `./.tmp` isn't writable

### Setup Scripts

Local setup (CLI + WHOIS helper):

```bash
tools/setup_local.sh
```

Docker setup (API + MCP + Redis):

```bash
tools/setup_docker.sh
```

Flags:
- `tools/setup_local.sh --skip-whois --skip-db --python-bin python3.12 --venv-dir /tmp/dnsgeeo-venv`
- `tools/setup_docker.sh --no-build --pull`
- `tools/setup_docker.sh --down`

## Usage

Defaults (when the installer writes a config): Google public DNS for resolution (8.8.8.8/8.8.4.4), Quad9 for malicious checks, WHOIS/RDAP enabled, and GeoIP paths set to the installed databases.

### Output Format

Each result is a JSON object with a stable shape for LLM parsing. Example (fields omitted for brevity):

```json
{
  "domain": "site.duckdns.org",
  "resolved": true,
  "dns_server": "8.8.8.8:53",
  "malicious": false,
  "ips": [
    {
      "ip": "1.2.3.4",
      "family": "v4",
      "geo": {"country_iso": "US", "country_name": "United States"},
      "asn": {"number": 12345, "organization": "Example ASN"}
    }
  ],
  "whois": {
    "domain": "site.duckdns.org",
    "root_domain": "duckdns.org",
    "is_afraid_hosted": false,
    "psl_is_private": true,
    "psl_public_registrable_domain": "duckdns.org",
    "psl_public_suffix": "org",
    "psl_registrable_domain": "site.duckdns.org",
    "psl_private_suffix": "duckdns.org",
    "psl_private_owner": "DuckDNS",
    "ddns_provider_by_suffix": "duckdns",
    "ddns_providers_by_ns": [],
    "ddns_providers": ["duckdns"]
  }
}
```

Notes:
- Booleans are always present, except `malicious`: it is left out when the check is off or got no verdict (a timeout, an error answer). Missing does not mean clean.
- Arrays default to `[]` when unknown.
- `error` values are normalized: `nxdomain`, `timeout`, `servfail`, `refused`, `no_records`, `lookup_failed`. `refused` is a DNS answer; a server that cannot be reached is `lookup_failed`.

### Basic DNS Resolution

```bash
# Resolve a single domain
./bin/dnsgeeo google.com

# Resolve multiple domains
./bin/dnsgeeo --list "google.com,github.com,cloudflare.com"

# Mix domains and IPs
./bin/dnsgeeo --list "google.com,8.8.8.8,github.com"
```

### With GeoIP Enrichment

```bash
# Use GeoIP databases
./bin/dnsgeeo google.com \
  --city-db ./data/GeoLite2-City.mmdb \
  --asn-db ./data/GeoLite2-ASN.mmdb \
  --pretty
```

### Malicious Domain Detection

```bash
# Check domains against Quad9 threat intelligence
./bin/dnsgeeo --list "google.com,isitblocked.org" \
  --check-malicious \
  --pretty
```

Enabled by default; use `--check-malicious=false` to disable.

### WHOIS / RDAP (External Helper)

The installer configures the WHOIS/RDAP helper by default. You can still install it manually (creates a venv under `~/.cache`):

```bash
tools/install_whois_tool.sh
```

Run DNS + WHOIS/RDAP in one shot (enabled by default; pass `--whois=false` to disable):

```bash
./bin/dnsgeeo --list "example.com" \
  --whois \
  --whois-tool ./tools/whois_rdap.py \
  --whois-python ~/.cache/dnsgeeo-whois-venv/bin/python \
  --pretty
```

The helper caches results by registrable (root) domain to avoid repeated WHOIS/RDAP lookups across subdomains. Cache defaults to `~/.cache/dnsgeeo-whois-cache.json` with a 24-hour TTL (Docker compose in this repo sets 48 hours via env).
Only successful WHOIS/RDAP results are cached. Cached responses include `whois.cache_hit=true`, and `whois.whois_fetched_at` says when the answer was looked up.
Set `whois_refresh: true` (`/resolve` and the MCP tool; `DNSGEEO_WHOIS_REFRESH=1` for the CLI) to look a domain up again although an answer is saved. When the registry refuses, fails or does not answer in time, or a refresh limit is reached, you get the saved answer with its date and the reason in `whois.whois_refresh_error`. With nothing saved it is an ordinary lookup.
WHOIS/RDAP output includes `is_afraid_hosted` (always present; `true` when nameservers end with `.afraid.org`).
WHOIS/RDAP output includes `psl_is_private` (always present) when the hostname is under a PSL PRIVATE suffix (often multi-tenant or user-controlled subdomains), plus `psl_private_suffix` / `psl_public_suffix` for context. When available, `psl_private_owner` is populated from PSL private section comments. For private suffixes, WHOIS/RDAP queries use the private suffix apex (e.g., `duckdns.org`) rather than the full subdomain.
WHOIS/RDAP output includes DDNS provider hints based on suffix/NS matches: `ddns_provider_by_suffix`, `ddns_providers_by_ns`, and combined `ddns_providers` (always present; arrays are `[]` when unknown).

WHOIS/RDAP result fields are stable for LLM parsing (booleans always present; arrays default to `[]`).

You can also dump the PSL private suffix list (with owner comments) for programmatic use:

```bash
tools/whois_rdap.py --psl-private-list --pretty
```

Or via the Go CLI:

```bash
dnsgeeo --psl-private-list --pretty
```

### DNS over HTTPS (DoH)

Encrypt all DNS traffic using RFC 8484 wire-format DoH:

```bash
# Enable DoH (Google DNS by default)
./bin/dnsgeeo --doh --pretty example.com

# Custom DoH endpoint
./bin/dnsgeeo --doh --dns "https://dns.google/dns-query" --pretty example.com
```

Known server mappings: `8.8.8.8`/`8.8.4.4` → `dns.google`, `9.9.9.9` → `dns.quad9.net` (malicious checks only). Unknown IPs with `--doh` require an `https://` URL in `--dns`.

A server that fails is followed at once by the next one in `--dns`, and one that has not answered after half of the time left is asked alongside it; the first DNS answer counts. This happens once per query and stays within `--timeout-ms`. A DNS answer (`nxdomain`, `servfail`, `refused`, no records) is never asked again. The known servers are first dialed at their own address (not through a proxy), so the default pair does not depend on one connection or on a system DNS lookup of `dns.google`.

Environment variable: `DNSGEEO_DOH=true`

### Domain Signal Engine

Redis-backed threat intelligence lookups. Requires Redis and data loaded via `data_refresh.py`:

```bash
# Start Redis and load signal data
docker run -d -p 6379:6379 redis:7-alpine
DNSGEEO_SIGNALS=true DNSGEEO_DATA_REFRESH_HOURS=1 python3 tools/data_refresh.py

# Query with signals
./bin/dnsgeeo --signals --signals-redis redis://localhost:6379/0 --pretty bit.ly
```

Signal sources and what they detect:

| Signal | Source | Description |
|--------|--------|-------------|
| `url_shortener` | [Sublime Security](https://github.com/sublime-security/static-files) + [PeterDaveHello](https://github.com/PeterDaveHello/url-shorteners) | ~1,700 URL shortener domains |
| `free_subdomain_host` | Sublime Security | Free subdomain hosting (github.io, herokuapp.com, etc.) |
| `free_file_host` | Sublime Security | Free file hosting services |
| `free_email_provider` | Sublime Security | ~22k free email provider domains |
| `disposable_email_provider` | Sublime Security | ~10k disposable/temporary email domains |
| `suspicious_tld` | Sublime Security | TLDs frequently used in abuse |
| `parked_nameservers` | Sublime Security | Detect parked/squatted domains by NS |
| `tranco_rank` | [Tranco](https://tranco-list.eu/) via Sublime | Domain popularity ranking (10k/50k/1M) |
| `afraid_public_reg` | [afraid.org scraper](data/afraid_public_domains.txt) | Domains allowing free public subdomain registration |
| `ddns_provider` | Hardcoded + [dyn-dns-list](https://github.com/alexandrosmagos/dyn-dns-list) | DDNS provider detection (38k+ domains) |
| `newly_registered` | [cenk/nrd](https://github.com/cenk/nrd) + WHOIS age | Domains registered in the last 30 days |
| `lolfsaas` | [LOLFSaaS](https://lolfsaas.github.io/) | Legitimate services abused for C2, phishing, exfil |
| `psl_is_private` | [Public Suffix List](https://publicsuffix.org/) | Domain under a private PSL suffix (multi-tenant) |

Example output with `--signals`:

```json
{
  "domain": "evil.duckdns.org",
  "resolved": true,
  "malicious": true,
  "signals": {
    "url_shortener": false,
    "free_subdomain_host": false,
    "suspicious_tld": false,
    "afraid_public_reg": false,
    "newly_registered": false,
    "tranco_rank": null,
    "ddns_provider": "duckdns",
    "ddns_domain": "duckdns.org",
    "ddns_domain_provider": "duckdns.org",
    "psl_is_private": false,
    "lolfsaas": {
      "name": "DuckDNS",
      "category": "C2 Channel",
      "abuse": {"phishing": 1, "c2": 1, "exfil": 0, "payload": 0, "creds": 0}
    }
  }
}
```

Environment variables: `DNSGEEO_SIGNALS=true`, `DNSGEEO_SIGNALS_REDIS=redis://host:6379/0`, `DNSGEEO_TRANCO_TIER=1m`

Data refreshes every 24 hours by default (`DNSGEEO_DATA_REFRESH_HOURS`). Atomic swap ensures zero query downtime during refresh.

### Custom DNS Servers

```bash
# Use specific DNS servers
./bin/dnsgeeo --list "example.com,google.com" \
  --dns "8.8.8.8:53,8.8.4.4:53"
```

### Performance Tuning

```bash
# Adjust concurrency for bulk lookups
./bin/dnsgeeo --list "$(cat domains.txt | tr '\n' ',')" \
  --parallel 100 \
  --timeout-ms 3000
```

### Output to File

```bash
# Save results to a file
./bin/dnsgeeo --list "google.com,github.com" \
  --output results.json \
  --pretty
```

### IPv4 Only

```bash
# Disable IPv6 lookups
./bin/dnsgeeo google.com --prefer-ipv6=false
```

## CLI Flags

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `--list` | string | | Comma-separated list of hostnames or IPs |
| `--dns` | string | `8.8.8.8:53,8.8.4.4:53` | Comma-separated DNS servers (host:port) |
| `--timeout-ms` | int | `2000` | Per-host lookup timeout in milliseconds, retry included; the malicious check has the same limit again |
| `--parallel` | int | `64` | Max concurrent lookups |
| `--prefer-ipv6` | bool | `true` | Also query AAAA (IPv6) addresses |
| `--city-db` | string | `$GEOLITE2_CITY_DB` | Path to GeoLite2-City.mmdb |
| `--asn-db` | string | `$GEOLITE2_ASN_DB` | Path to GeoLite2-ASN.mmdb |
| `--check-malicious` | bool | `true` | Check domains against Quad9 threat intelligence |
| `--doh` | bool | `false` | Use DNS over HTTPS (RFC 8484) for all DNS queries |
| `--signals` | bool | `false` | Enable Redis-backed domain signal lookups |
| `--signals-redis` | string | `redis://localhost:6379/0` | Redis URL for signal lookups |
| `--tranco-tier` | string | `10k` | Tranco dataset size: `10k`, `50k`, `1m` |
| `--whois` | bool | `true` | Include WHOIS/RDAP data via external tool |
| `--whois-tool` | string | | Path to `whois_rdap.py` |
| `--whois-python` | string | `python3` | Python executable for `whois_rdap.py` |
| `--whois-timeout-ms` | int | `20000` | Timeout for `whois_rdap.py` in milliseconds |
| `--psl-private-list` | bool | `false` | Output PSL private suffix list and exit |
| `--output` | string | | Output file path (default: stdout) |
| `--pretty` | bool | `false` | Pretty-print JSON output |
| `--config` | string | | Optional key=value config file (see below) |
| `--maxmind-license-key` | string | `$MAXMIND_LICENSE_KEY` | MaxMind license key used for GeoLite2 auto-downloads |
| `--db-update-hours` | int | `0` | Refresh GeoLite2 DBs if older than this many hours (0 disables) |

### Configuration Files

`dnsgeeo` accepts simple `key=value` config files (comments start with `#` or `;`). CLI flags always take precedence over config entries. Place configs anywhere and pass them via `--config /path/to/dnsgeeo.conf`, or drop a file into `~/.config/dnsgeeo/dnsgeeo.conf`, `/usr/local/etc/dnsgeeo.conf`, or `/etc/dnsgeeo.conf` to have it loaded automatically.

Example config:

```ini
# examples/dnsgeeo.conf
check-malicious=true
pretty=true
parallel=64
timeout-ms=2000
doh=true
signals=true
signals-redis=redis://localhost:6379/0
tranco-tier=1m
whois=true
whois-timeout-ms=20000
city-db=./data/GeoLite2-City.mmdb
asn-db=./data/GeoLite2-ASN.mmdb
```

## API + MCP

This repo includes a Python REST API and MCP server that wrap the CLI.

### Docker (API + MCP + Redis)

```bash
docker compose up --build
```

The compose mounts `./data` read-only at `/geoip` as a seed: put your `GeoLite2-City.mmdb` and
`GeoLite2-ASN.mmdb` there and the container copies them into place at start (they are licensed
and never baked into the image; alternatively set `MAXMIND_LICENSE_KEY` for the auto-download).
Without either, the API answers with empty geo/ASN and says so at startup. The databases and the
refreshed signal lists live in the `dnsgeeo-data` named volume (`/app/data`), so they survive
`docker compose up --build` and are fetched once (the volume's real docker name is `dnsgeeo-data`, not project-prefixed, so the
`docker volume` commands below name it as written — which also means two independent deployments on ONE host share it unless
one overrides the name) — the `-lb` compose shares that one volume across
its four replicas, and every refresh — the startup one and the daily one — takes turns on a lock in it, so
the GeoLite2 databases are downloaded once per refresh, not four times. Files the image ships in `data/`
(the hand-maintained `afraid_public_domains.txt`) are synced into the volume at start the way a package
manager treats a config file: a file the runtime never changed follows a rebuilt image, a file the refresh
rewrote is the volume's. Leftover download temporaries older than an hour are swept at start. The scraper that
regenerates `afraid_public_domains.txt` (`tools/scrape_afraid_registry.py`) refuses to write a scrape that stopped
before the registry's last page and exits 1 — a truncated list would become the next run's shrink baseline —
unless `--allow-partial` says so. `DNSGEEO_MCP=0` runs the REST API without the MCP server (any other spelling
than 1/true/yes/on or 0/false/no/off is logged and takes the default, on); if the MCP server exits, the
API keeps serving. A `docker stop` exits 0 at any point (the drain stays under docker's stop timeout), including during the startup refresh;
the API ending on its own exits the container non-zero (its own status, or 1), and an API with a
resolve stuck past its own timeout (`/health/deep`, three probes 30 s apart, after a 5-minute grace) is ended the same
way, so `restart: unless-stopped` brings back a fresh one in both cases.

**Renamed volume (deployments of this branch before the volume was named):** the volume used to be
project-prefixed (`dnsgeeo_dnsgeeo-data`, or `<project>_dnsgeeo-data`); `docker compose up` now binds
`dnsgeeo-data` and leaves the old one dangling. Copy it across once:
`docker run --rm -v dnsgeeo_dnsgeeo-data:/src:ro -v dnsgeeo-data:/dst busybox cp -a /src/. /dst/`
(then `docker volume rm dnsgeeo_dnsgeeo-data`).

**Migrating from the old `./data` bind mount:** the volume is seeded from the image (which carries no
`data/sublime/` lists) and by the first refresh. Curated lists, a pinned `lolfsaas.json` or PSL that lived in
`./data` are NOT picked up on their own — copy them into the volume once, before the first `up`:
`docker run --rm -v "$PWD/data:/src:ro" -v dnsgeeo-data:/dst busybox cp -r /src/. /dst/`.

Environment variables:
- `DNSGEEO_WHOIS_REDIS_URL` (optional) - Redis cache for WHOIS/RDAP
- `DNSGEEO_DOWNLOAD_TIMEOUT_S` (default 180) - per-recv socket timeout for the signal lists, PSL and GeoLite2 fetches; an empty or non-numeric value is logged once and falls back to 180
- `DNSGEEO_DOWNLOAD_TOTAL_S` (default 1800) - wall-clock cap on one download, connect and TLS handshake and response headers and body alike, so a server that trickles bytes (or header bytes, or never completes the handshake) cannot hold a refresh forever (a 40 MB list needs a little under ~23 kB/s to fit, the headers spend part of the budget); a truncated body is never kept
- `DNSGEEO_PYTHON` - the interpreter `serve_all.sh` and `healthcheck.sh` run the servers and helpers with (default: `python` when present, else `python3`); set it when neither is the right one (a venv on a bare-metal install)
- `DNSGEEO_HEALTH_PROBE` / `DNSGEEO_HEALTH_GRACE_S` / `DNSGEEO_HEALTH_INTERVAL_S` / `DNSGEEO_HEALTH_RETRIES` (default true / 300 / 30 / 3) - the supervisor's own liveness probe of `/health/deep` (docker's healthcheck hits `/health`); booleans accept 1/true/yes/on and 0/false/no/off, numbers fall back to the default with a warning
- `DNSGEEO_STOP_GRACE_S` (default 4, so the drain plus the helper wait plus teardown stays under docker's 10 s stop timeout) - how long a `docker stop` lets in-flight requests drain before the API is ended; the composes set it to 20 with a 30 s `stop_grace_period`, both from `.env` (`DNSGEEO_STOP_GRACE_S` and `DNSGEEO_STOP_GRACE_PERIOD`) — raise the two together, about 10 s apart, and outside the compose only with a matching `docker run --stop-timeout`
- `DNSGEEO_ALLOWED_DNS` - the resolvers a `/resolve` request or the MCP tool may name in `dns` (comma-separated `host:port` or `https://` DoH URLs). Default: 8.8.8.8, 8.8.4.4, 9.9.9.9 and their DoH endpoints; a set value REPLACES that list (include the public ones if callers may still name them). Anything else is refused (400): a caller-supplied resolver is an outbound request from this server, and the API port is unauthenticated
- `DNSGEEO_DEFAULT_DNS` - the resolver(s) a request that names none is sent to; unset = the `dns=` of the binary's own config file (`~/.config/dnsgeeo/dnsgeeo.conf`, `/usr/local/etc/dnsgeeo.conf`, `/etc/dnsgeeo.conf` — the first that exists, as the binary reads them; `doh=` there is honoured the same way when `DNSGEEO_DOH` is unset), else the binary's built-in 8.8.8.8/8.8.4.4. Upgrade note: a bare-metal install whose config file names a non-public resolver must add it to `DNSGEEO_ALLOWED_DNS`, or every request that names no resolver is refused (500) rather than sent to a resolver the allowlist forbids (public egress a restricted `DNSGEEO_ALLOWED_DNS` alone does not stop — set both). Must itself be on the allowlist, and under DoH (both composes set `DNSGEEO_DOH=true`) it must be an `https://` DoH URL or one of 8.8.8.8/8.8.4.4/9.9.9.9 — the binary can map no other IP to a DoH endpoint and would exit on every run
- `/resolve` accepts at most 5000 names (more is 413; a list of more than 5000 entries is refused by the schema, 422) / 100000 UTF-8 bytes of names (more is 413) per request — names are read as the binary reads them: each entry split on commas, trimmed, blanks dropped; an entry that is not argv-safe (a leading `-`, a control byte, a space, a `/`) never reaches the binary (the list is a single argument to it) and gets a row of its own after the others, `"resolved": false, "error": "not a domain name"`, with invisible characters written as escapes; a batch with no usable name at all is 400 — and a request body of at most 1 MiB (413 before it is parsed, also for a chunked body; the `-lb` nginx refuses larger bodies too). The MCP port wears the same 1 MiB cap: FastMCP would otherwise buffer and parse the whole JSON-RPC body before any tool guard ran
- `DNSGEEO_RESOLVE_TIMEOUT_S` (default 120) - wall-clock cap on one dnsgeeo binary run behind `/resolve` (the `-lb` stack's nginx `proxy_read_timeout`, 150 s in `tools/nginx-lb.conf`, must stay above it)
- `DNSGEEO_GEOIP_TOTAL_TIMEOUT_S` (default 3600, minimum 1) - total budget for one GeoLite2 refresh (both editions plus extraction)
- `DNSGEEO_HEALTH_WEDGE_GRACE_S` (default 30) - `/health/deep` (what the container's own probe uses) answers 503 only when a resolve has been in flight this long PAST `DNSGEEO_RESOLVE_TIMEOUT_S`; a merely saturated pool is 200
- `DNSGEEO_IMAGE_DATA_ADOPT` (default false) - for one start, let the image's copy replace a volume file that has no provenance record
- `DNSGEEO_STARTUP_FORCE_REFRESH` (default false) - re-download every list at container start even when the volume's copies are fresh; forced ONCE per volume per start wave (on the `-lb` stack the replicas that were already waiting while a sibling forced refresh normally; a later restart forces again). A forced run that completed counts for the wave even if it lost lists or its GeoLite2 refresh failed (the siblings' ordinary refresh fetches what is missing, and a MaxMind failure would only repeat); one that was killed does not
- `DNSGEEO_REFRESH_LOCK_WAIT_S` (default 3600) - how long a replica's queued startup work and its daily refresh wait for another replica's refresh lock per attempt (queued startup work retries until it wins, each expiry logged; a daily refresh that times out is skipped for that day). A replica queued behind a sibling binds its API at once on a restart, but on a FIRST-EVER start with signals on it waits — up to this same value — for the sibling's first signal load to reach Redis, so that it never answers every signal as a clean miss; raising this knob raises that wait too (a redis that cannot be asked is retried for `DNSGEEO_SIGNALS_WAIT_UNREACHABLE_S`, default 60, then the API binds). `0` = never queue: a replica that finds the lock held leaves the startup sweep and refresh to the daily cycle and the image sync and GeoIP seeding to its next start
- `DNSGEEO_SKIP_DATA_REFRESH` (default false) - never download: the refresh runs OFFLINE at start and each cycle, loading the volume's copies into Redis as they are (curated lists, egress-filtered deployments); a list the volume lacks is reported, not fetched — and counts as a failed source (exit 2), so an offline start on an empty volume is never mistaken for a successful refresh (and `signals:last_refresh`, the replicas' first-load gate, stays unset until every list is present: a `-lb` replica then waits one sibling refresh before binding)
- `DNSGEEO_DATA_REFRESH_SECONDS` - the daily loop's period in seconds, overriding `DNSGEEO_DATA_REFRESH_HOURS` (tests)
- `DNSGEEO_IMAGE_DATA_DIR` (default `/app/data-image`) / `DNSGEEO_GEOIP_SEED_DIR` - where the image's copies of the data files and the GeoLite2 seeds live; the data directory itself is `dirname` of `DNSGEEO_LOLFSAAS_DB` (relocate the data by moving that path, the PSL, the whois cache and the afraid list together)
- `DNSGEEO_REFRESH_LOCK` (default `<data dir>/.refresh.lock`) - the flock every replica takes for any write to the shared volume
- `DNSGEEO_GEOIP_REFRESH_HOURS` (default 96) / `DNSGEEO_GEOIP_FORCE_DOWNLOAD` - GeoLite2 refresh age (0 or less = always) and a start-time force (1/true/yes/on): applied at container start only, never by the daily cycle, and once per volume per start wave like `DNSGEEO_STARTUP_FORCE_REFRESH`
- `DNSGEEO_BIN`, `DNSGEEO_API_HOST` / `DNSGEEO_API_PORT`, `DNSGEEO_MCP_HOST` / `DNSGEEO_MCP_PORT` - the resolver binary and the two listeners
- `DNSGEEO_LOLFSAAS_DB`, `DNSGEEO_PSL_PATH`, `DNSGEEO_WHOIS_CACHE_PATH`, `DNSGEEO_AFRAID_DOMAINS_PATH`, `DNSGEEO_WHOIS_WORKERS` - data file paths (the Dockerfile sets the first two under `/app/data`) and the WHOIS helper pool size
- `DNSGEEO_WHOIS_CACHE_TTL_HOURS` (default: 24; docker-compose sets 48). This and `DNSGEEO_WHOIS_WORKERS` must be integers; a non-numeric value is logged and the default used (it used to fail every WHOIS lookup while `/health` stayed green)
- `DNSGEEO_WHOIS_REFRESH_INTERVAL_S` (default: 60) - Least time between two forced lookups of one domain
- `DNSGEEO_WHOIS_REFRESH_PER_MINUTE` (default: 10) - Forced lookups a minute, all domains together
- `DNSGEEO_CITY_DB` / `DNSGEEO_ASN_DB` (override DB paths in container)
- `DNSGEEO_WHOIS_TOOL` / `DNSGEEO_WHOIS_PYTHON` (override WHOIS helper paths)
- `DNSGEEO_DOH` (default: `true` in Docker) - Enable DNS over HTTPS
- `DNSGEEO_SIGNALS` (default: `true` in Docker) - Enable Redis-backed signal lookups
- `DNSGEEO_TRANCO_TIER` (default: `1m` in Docker) - Tranco ranking dataset size
- `DNSGEEO_DATA_REFRESH_HOURS` (default: 24) - How often to refresh signal data

**Security Note:** Tool paths (`--whois-tool`, `--whois-python`) are **NOT exposed via API/MCP** for security. They can only be configured via CLI flags or environment variables on the server. API clients cannot inject custom tool paths. Python executables are validated against an allowlist or must be absolute paths, and tool paths must be `.py` files.

### REST API (FastAPI)

Start locally:

```bash
python3 -m tools.api_server
```

Example request:

```bash
curl -s http://localhost:8080/resolve \
  -H 'content-type: application/json' \
  -d '{"domains":["microsoft.com"],"check_malicious":true,"whois":true}'
```

PSL private list:

```bash
curl -s http://localhost:8080/psl-private-list
```

With WHOIS timeout override:

```bash
curl -s http://localhost:8080/resolve \
  -H 'content-type: application/json' \
  -d '{"domains":["microsoft.com"],"check_malicious":true,"whois":true,"whois_timeout_ms":20000}'
```

### MCP Server (fastmcp)

Start locally:

```bash
python3 -m tools.mcp_server
```

Start both in one process (API + MCP):

```bash
tools/serve_all.sh
```

Tool name:
- `dnsgeeo_resolve` with the same parameters as `/resolve`
- `dnsgeeo_psl_private_list` to fetch PSL private suffixes

Example MCP session (HTTP transport on port `9091` when using `docker compose`). The server runs
streamable HTTP **stateless**: no `mcp-session-id` is issued or required, every request stands
alone, and the `-lb` stack spreads them across replicas by load (a client that sends a session id
is accepted; it is simply not needed):

```bash
# initialize (the reply is an SSE `event: message` frame)
curl -s -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":"1","method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}' \
  http://localhost:9091/mcp
# list the tools
curl -s -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":"2","method":"tools/list"}' http://localhost:9091/mcp
# call one
curl -s -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":"3","method":"tools/call","params":{"name":"dnsgeeo_resolve","arguments":{"domains":["example.com"],"whois":true}}}' \
  http://localhost:9091/mcp
```

## Makefile

Common targets:
- `make build`
- `make test`
- `make docker-build`
- `make docker-up`
- `make docker-down`
- `make api`
- `make mcp`
- `make install-whois`

See `examples/dnsgeeo.conf` for a reusable baseline and `examples/mon-colispickup.conf` for a working sample that mirrors:

```bash
./bin/dnsgeeo --check-malicious --pretty \
  --city-db ./data/GeoLite2-City.mmdb \
  --asn-db ./data/GeoLite2-ASN.mmdb \
  mon-colispickup.com
```

It also demonstrates enabling automatic GeoLite2 refreshes every 24 hours by setting `maxmind-license-key` and `db-update-hours`. The REST/MCP servers never run that auto-update (they pass `--db-update-hours 0` and `--output=` on every request: the server's own data refresh owns the databases, and the JSON must reach stdout); a `city-db=`/`asn-db=`/`lolfsaas-db=` line (or the `GEOLITE2_*`/`DNSGEEO_LOLFSAAS_DB` defaults) must name a database the binary can open, or every `/resolve` is refused as a server misconfiguration: the server asks the binary once per file version rather than exiting on every request. Hosts (from `--list` or positional args) must still be supplied on the CLI so configs can be shared safely.

## Output Format

### Basic DNS Resolution

```json
[
  {
    "domain": "google.com",
    "resolved": true,
    "ips": [
      {
        "ip": "142.250.113.139",
        "family": "v4"
      },
      {
        "ip": "2607:f8b0:4023:1006::71",
        "family": "v6"
      }
    ]
  }
]
```

### With GeoIP Enrichment

```json
[
  {
    "domain": "example.com",
    "resolved": true,
    "ips": [
      {
        "ip": "93.184.216.34",
        "family": "v4",
        "geo": {
          "country_iso": "US",
          "country_name": "United States",
          "region": "California",
          "city": "Los Angeles",
          "latitude": 34.05,
          "longitude": -118.24
        },
        "asn": {
          "number": 15133,
          "organization": "EDGECAST"
        }
      }
    ]
  }
]
```

### With Malicious Detection

```json
[
  {
    "domain": "isitblocked.org",
    "resolved": true,
    "malicious": true,
    "ips": [
      {
        "ip": "74.208.236.124",
        "family": "v4"
      }
    ]
  }
]
```

### Failed Resolution

```json
[
  {
    "domain": "nonexistent-domain-12345.com",
    "resolved": false,
    "error": "nxdomain"
  }
]
```

## Performance

The tool is optimized for bulk DNS resolution with minimal overhead:

### Architecture Highlights

- **Concurrent Processing**: Up to 64 parallel lookups by default (configurable via `--parallel`)
- **Round-Robin DNS**: Load balancing across multiple DNS servers
- **Connection Reuse**: Single resolver instance reused across all lookups
- **IP Caching**: LRU cache (10,000 entries, 10-minute TTL) for GeoIP lookups
- **Memory Efficient**: Semaphore-based goroutine pooling prevents memory explosion
- **Proper DNS Library**: Uses `miekg/dns` with automatic UDP→TCP fallback

### Benchmarks

```bash
# 150 domains in ~120ms
time ./bin/dnsgeeo --list "$(cat large-list.txt)" --parallel 64

# Results:
# real    0m0.123s
# user    0m0.011s
# sys     0m0.013s
```

### Scalability

The `--parallel` flag controls **concurrency**, not **capacity**:
- Can process unlimited domains with any parallelism setting
- Only N goroutines run concurrently at any time
- Remaining domains queue and wait for available slots
- Example: 1000 domains with `--parallel 64` = max 64 concurrent, all 1000 processed

## Architecture

### Code Structure

```
cmd/dnsgeeo/main.go              # CLI entrypoint, flag parsing
internal/dnsgeeo/dnsgeo.go       # Core resolution & enrichment logic
internal/dnsgeeo/transport.go    # DNSTransport interface (UDP + DoH)
internal/dnsgeeo/signals.go      # Redis-backed signal engine
internal/dnsgeeo/lolfsaas.go     # LOLFSaaS file-based matching (non-signals path)
tools/data_refresh.py            # Signal data download and Redis ingestion
tools/api_server.py              # FastAPI REST server
tools/mcp_server.py              # MCP server
tools/server_common.py           # Shared Go binary invocation
```

### Key Components

**Round-Robin DNS Resolver (`RRResolver`)**
- Custom `net.Resolver` that rotates through configured DNS servers
- Thread-safe atomic counter for server selection
- Single resolver instance reused for all lookups

**Batch Processing (`ResolveAndEnrichBatch`)**
- Spawns goroutines with configurable parallelism (semaphore pattern)
- Processes both hostnames (DNS lookup) and raw IPs (direct enrichment)
- Pre-allocated results array for lock-free writes

**IP Enrichment (`EnrichIP`)**
- Uses LRU cache to avoid repeated GeoIP lookups
- Queries both City and ASN databases
- Thread-safe caching

**Malicious Domain Detection (`CheckMaliciousDomain`)**
- Uses Quad9's threat intelligence DNS (9.9.9.9)
- Detects blocked domains via NXDOMAIN with RA flag = 0
- Checks **all domains** regardless of primary DNS resolution status (important for detecting malicious domains that may be blocked or unreachable)
- A check that failed gives no verdict: `malicious` is left out
- Uses `miekg/dns` library for proper DNS message parsing
- Works identically over both UDP and DoH (wire-format preserves all flags)

**DNS over HTTPS (`DNSTransport`)**
- `DNSTransport` interface with `UDPTransport` and `DoHTransport` implementations
- RFC 8484 wire-format: `Pack()` → HTTPS POST → `Unpack()` — identical `dns.Msg` response
- CNAME following (max 10 hops) for the DoH resolver path
- Context-aware: respects timeouts and cancellation

**Domain Signal Engine (`SignalEngine`)**
- Redis-backed pipelined lookups — single round-trip per domain (~20 commands)
- Suffix decomposition for wildcard matching (e.g., `evil.workers.dev` checks `workers.dev`)
- 14 signal types from 10+ data sources
- Atomic data refresh via staging keys + RENAME (zero query downtime)
- Opt-in via `--signals`; no Redis dependency when disabled

## Examples Directory

See the [examples](examples/) directory for detailed use cases:

- **Basic DNS Resolution** - Simple domain lookups
- **Bulk Domain Processing** - Processing large lists from files
- **GeoIP Enrichment** - Adding geographic data to IPs
- **Malicious Domain Detection** - Security analysis workflows
- **Security Analysis** - Combining features for threat hunting

## Dependencies

- [github.com/oschwald/geoip2-golang](https://github.com/oschwald/geoip2-golang) - MaxMind GeoIP2 database reader
- [github.com/hashicorp/golang-lru/v2](https://github.com/hashicorp/golang-lru) - Thread-safe expiring LRU cache
- [github.com/miekg/dns](https://github.com/miekg/dns) - DNS library for raw DNS queries, DoH wire-format, and flag parsing
- [github.com/redis/go-redis/v9](https://github.com/redis/go-redis) - Redis client for signal engine lookups

## Notes on GeoIP Databases

- **MaxMind GeoLite2** (free): City & ASN — requires a free account and **license key** to download. Attribution is required.
- **DB-IP Lite** (free): City — monthly MMDB, **CC-BY 4.0** (attribution required). If you use DB-IP, pass its City `.mmdb` via `--city-db`.

### Attribution

If you ship this in a product, add attribution per your chosen dataset's license:
- **MaxMind**: "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com."
- **DB-IP**: "IP Geolocation by DB-IP, https://db-ip.com"
