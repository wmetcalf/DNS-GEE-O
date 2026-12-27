#!/usr/bin/env python3
"""Refresh all dnsgeeo data sources if stale."""

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))   # sibling modules (server_common) resolve from a script run, `-m tools.data_refresh` and `from tools import data_refresh` alike
import http.client
import os
import socket
import tempfile
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


def log(msg):
    sys.stderr.write(msg + "\n")


def needs_refresh(path, refresh_hours):
    if refresh_hours <= 0:
        # refresh_hours=0 means "force refresh" (always return True)
        return True
    if not os.path.exists(path):
        return True
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return True
    age_hours = (time.time() - mtime) / 3600.0
    if age_hours < 0:   # a FUTURE mtime is not a fresh file (geoip_fetch.needs_refresh, its twin, has the same floor)
        return True
    return age_hours >= refresh_hours


def download_timeout() -> int:
    """DNSGEEO_DOWNLOAD_TIMEOUT_S, seconds; empty or non-numeric falls back to 180 with ONE
    warning instead of every download failing with an int() error."""
    raw = os.environ.get("DNSGEEO_DOWNLOAD_TIMEOUT_S", "").strip()
    if not raw:
        return 180
    try:
        return max(1, int(raw))
    except ValueError:
        log(f"warning: DNSGEEO_DOWNLOAD_TIMEOUT_S={raw!r} is not a number of seconds; using 180")
        return 180


def download_total_budget() -> int:
    """DNSGEEO_DOWNLOAD_TOTAL_S (default 1800): wall-clock cap on ONE download — connect, TLS handshake,
    response headers and body alike. The socket timeout only bounds each recv, so a server that trickles
    bytes forever never trips it. 1800 s puts the floor for the 40 MB NRD list at a little under ~23 kB/s
    (the headers spend part of it)."""
    raw = os.environ.get("DNSGEEO_DOWNLOAD_TOTAL_S", "").strip()
    try:
        return max(1, int(raw)) if raw else 1800
    except ValueError:
        log(f"warning: DNSGEEO_DOWNLOAD_TOTAL_S={raw!r} is not a number of seconds; using 1800")
        return 1800


class hard_deadline:
    """A watchdog that SHUTS the response's socket one second after the wall-clock budget. The budget was
    only checked after read1() returned, and read1() can sit inside http.client for as long as the peer
    keeps a chunk-size line alive — a socket timeout bounds each recv, not the trickle (one byte per
    0.5 s held a 2 s budget for 20 s in the test, indefinitely in principle) — so the only hard stop is
    to end the connection from outside the read. Nothing to do when the response has no socket underneath
    `fired` says the watchdog, not the peer, ended the read.
    Armed at CONNECT (`attach` from the opener below, the one arming path): the response headers are read inside
    urlopen, and a peer dribbling one header byte per recv kept download_url inside it for as long as it liked —
    a body watchdog built after urlopen returned — while the shared refresh lock was held."""

    def __init__(self, deadline):
        self.sock = None   # attached by the opener's connection the moment it exists (attach()); nothing else arms this
        self.deadline = deadline
        self.fired = False
        self.timer = None

    @property
    def delay(self):
        return max(0.0, self.deadline - time.monotonic()) + 1.0

    def attach(self, sock):
        """The socket to cut, as soon as it exists (before the request is even sent); re-attached after a TLS wrap
        (the raw socket object is detached by the wrap and no longer owns the descriptor)."""
        self.sock = sock
        if self.fired:   # the budget is already over (a redirect hop, or a socket that replaced a cut one): this one is cut at once, never left unwatched
            self._cut(); return
        if self.timer is None:
            self._arm()

    def _arm(self):
        self.timer = threading.Timer(self.delay, self._cut); self.timer.daemon = True; self.timer.start()

    def _cut(self):
        self.fired = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.timer is not None:
            self.timer.cancel()
        return False


def _deadline_opener(watchdog):
    """urllib's default opener (proxies from the environment, redirects, TLS) with connections that hand their
    socket to the watchdog the moment it exists: one budget for connect, headers and body alike."""
    def attaching(cls):
        class Conn(cls):
            def __init__(self, *a, **k):
                super().__init__(*a, **k)
                self._create_connection = self._connect
            def _connect(self, address, timeout=None, source_address=None):
                # the TCP connect runs BEFORE there is a socket to cut: each address attempt gets what is left of the budget
                # (+1 s, like the timer) as its timeout, re-read per attempt — socket.create_connection gave EVERY resolved
                # address the same timeout (8 addresses for raw.githubusercontent.com: 4.8x the budget measured with 4) —
                # and none at all once the budget is spent. Name resolution stays the resolver's own timeouts (getaddrinfo cannot be cut)
                host, port = address; err = None
                for family, kind, proto, _, sockaddr in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
                    remaining = watchdog.deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("the download budget (DNSGEEO_DOWNLOAD_TOTAL_S) is spent before the connection is made")
                    sock = None
                    try:   # the constructor INSIDE the try, as create_connection has it: an AAAA on a host without IPv6 (EAFNOSUPPORT) must fall through to the next address, not end the loop
                        sock = socket.socket(family, kind, proto)
                        sock.settimeout(min(timeout, remaining + 1.0) if timeout is not None else remaining + 1.0)
                        if source_address:
                            sock.bind(source_address)
                        sock.connect(sockaddr)
                        sock.settimeout(timeout)   # the request's own per-recv timeout from here; the watchdog bounds the rest
                    except OSError as exc:
                        err = exc
                        if sock is not None:
                            sock.close()
                        continue
                    watchdog.attach(sock); return sock
                raise err if err is not None else OSError(f"no address for {host}")
            def connect(self):
                if hasattr(self, "_context"):   # HTTPS: the wrap DETACHES the raw socket object (its descriptor moves to the SSLSocket), so a timer
                    real = self._context        # firing inside the handshake shut a dead descriptor and cut nothing, then never re-armed: the
                    class Ctx:                  # SSLSocket is attached BEFORE the handshake, which then runs under the budget like everything else
                        def __getattr__(s, n): return getattr(real, n)
                        def wrap_socket(s, sock, **kw):
                            ssock = real.wrap_socket(sock, do_handshake_on_connect=False, **kw); watchdog.attach(ssock)
                            try:
                                ssock.do_handshake()
                            except BaseException:   # SSLSocket._create closed the socket on a failed handshake; moved out of it, the close moves too (the connection's own close hits the detached raw socket, a no-op: 31 live sockets after 30 failures measured)
                                ssock.close(); raise
                            return ssock
                    self._context = Ctx()
                super().connect(); watchdog.attach(self.sock)
        return Conn
    class H(urllib.request.HTTPHandler):
        def http_open(self, req): return self.do_open(attaching(http.client.HTTPConnection), req)
    class HS(urllib.request.HTTPSHandler):
        def https_open(self, req): return self.do_open(attaching(http.client.HTTPSConnection), req, context=self._context)
    class R(urllib.request.HTTPRedirectHandler):   # a redirect off HTTP(S) (ftp://) went to a handler with no watchdog: refused; and a
        def redirect_request(self, req, fp, code, msg, headers, newurl):   # redirect from https to http would carry on in cleartext: refused too
            scheme = urllib.parse.urlsplit(newurl).scheme.lower()
            if scheme not in ("http", "https"):
                raise urllib.error.HTTPError(newurl, code, f"redirect to a {scheme}:// URL refused (only HTTP and HTTPS are downloaded)", headers, fp)
            if req.type == "https" and scheme != "https":
                raise urllib.error.HTTPError(newurl, code, "redirect from https to http refused (a download that started encrypted stays encrypted)", headers, fp)
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    return urllib.request.build_opener(H, HS, R)


def _copy_with_deadline(response, out, url, chunk=1 << 20, *, watchdog):
    """Copy the body in bounded reads under the wall-clock budget, and REFUSE a truncated body:
    read1() returns b'' on a short Content-Length body where read() raised IncompleteRead, so
    the byte count is checked against the declared length — a fragment must never replace a
    good file. A transfer that completes just past the budget is kept (only pending data is
    abandoned). The watchdog is download_url's, armed at connect: its deadline is the budget, and
    the headers already spent part of it."""
    deadline = watchdog.deadline
    declared = response.getheader("Content-Length") if hasattr(response, "getheader") else None
    # http.client keeps a header's trailing whitespace ("100 ") and joins REPEATED headers ("100, 100"):
    # both are valid lengths; two DIFFERENT values are not a length at all and the body cannot be trusted
    values = sorted({v.strip() for v in declared.split(",")} - {""}) if declared else []
    if len(values) > 1:
        raise OSError(f"{url}: conflicting Content-Length headers {values}; refusing the body")
    expected = int(values[0]) if values and values[0].isdigit() else None
    total = 0
    if True:   # (the block below was a with-statement over a second watchdog; the one arming path is the opener's attach)
        try:
            while True:
                buf = response.read1(chunk) if hasattr(response, "read1") else response.read(chunk)
                if not buf:
                    break
                out.write(buf)
                total += len(buf)
                if time.monotonic() > deadline:
                    more = response.read1(chunk) if hasattr(response, "read1") else response.read(chunk)
                    if more:
                        raise TimeoutError(f"body of {url} still arriving after {download_total_budget()}s (DNSGEEO_DOWNLOAD_TOTAL_S)")
                    break
        except (OSError, http.client.HTTPException) as exc:   # the watchdog's shutdown surfaces as IncompleteRead / a closed socket: name the budget, not the peer
            if watchdog.fired:
                raise TimeoutError(f"body of {url} still arriving after {download_total_budget()}s (DNSGEEO_DOWNLOAD_TOTAL_S); the connection was cut") from None
            raise
        if watchdog.fired and (expected is None or total != expected):
            # a close-delimited body (no Content-Length, not chunked) reads the cut as a clean EOF: a fragment must never replace a good
            # file. A Content-Length body that arrived whole is whole, even if the watchdog fired in the instant after its last read
            raise TimeoutError(f"body of {url} still arriving after {download_total_budget()}s (DNSGEEO_DOWNLOAD_TOTAL_S); the connection was cut before the body was complete") from None
    if expected is not None and total != expected:
        raise IOError(f"truncated body from {url}: {total} of {expected} bytes")


def offline() -> bool:
    """DNSGEEO_SKIP_DATA_REFRESH: never download — but still LOAD the volume's copies into Redis
    (redis has no volume in either compose: skipping the whole run left every signal key empty
    while the log said the volume's data was being served)."""
    return os.environ.get("DNSGEEO_SKIP_DATA_REFRESH", "").strip().lower() in ("1", "true", "yes", "on")


FAILURES: list = []   # every download or child that failed this run: main() reports them in its exit status


def download_url(url, dest_path):
    """Download a URL to a file atomically."""
    if offline():
        if os.path.exists(dest_path):
            log(f"offline (DNSGEEO_SKIP_DATA_REFRESH): not downloading {url}; using the volume's {dest_path}")
        else:   # a failure like any other: an exit 0 with the list missing was indistinguishable from success
            log(f"offline (DNSGEEO_SKIP_DATA_REFRESH): not downloading {url}; {dest_path} is MISSING and stays missing")
            FAILURES.append(url)
        return False
    tmp_path = None
    try:
        # a UNIQUE temp (mkstemp, O_EXCL) — replicas share /app/data, and a PID is no
        # distinguisher: each container's PID namespace hands out the same numbers
        os.makedirs(os.path.dirname(dest_path) or ".", exist_ok=True)   # a DNSGEEO_*_DB in a not-yet-created subdirectory
        fd, tmp_path = tempfile.mkstemp(prefix=os.path.basename(dest_path) + ".", suffix=".tmp",
                                        dir=os.path.dirname(dest_path) or ".")
        req = urllib.request.Request(url, headers={"User-Agent": "dnsgeeo/1.0"})
        # own the descriptor FIRST: if urlopen raised before os.fdopen ran, the fd was leaked
        # (the temp unlinked but pinned as "(deleted)") once per failed download
        watchdog = hard_deadline(time.monotonic() + download_total_budget())   # armed at connect (see the class)
        with os.fdopen(fd, "wb") as out, watchdog:
            try:
                response = _deadline_opener(watchdog).open(req, timeout=download_timeout())
            except (OSError, http.client.HTTPException):   # the cut mid-headers surfaces as RemoteDisconnected / BadStatusLine / a URLError: name the budget
                if watchdog.fired:
                    raise TimeoutError(f"response headers of {url} still not complete after {download_total_budget()}s (DNSGEEO_DOWNLOAD_TOTAL_S); the connection was cut (connect, TLS handshake or headers)") from None
                if watchdog.sock is None and time.monotonic() > watchdog.deadline:   # NO socket was ever there to cut and the budget is over: a connect (or a name lookup) outlived it — a 403 answered in the second before the timer fires is not that
                    raise TimeoutError(f"no connection to {url} within {download_total_budget()}s (DNSGEEO_DOWNLOAD_TOTAL_S): connect or name resolution") from None
                raise
            with response:
                ctype = (response.headers.get("Content-Type") or "").lower()
                _copy_with_deadline(response, out, url, watchdog=watchdog)
        with open(tmp_path, "rb") as fh:   # a 200 whose body is an HTML page (a captive portal, a CDN error page with a matching Content-Length)
            head = fh.read(512).lstrip()   # replaced the volume's good list and became the signal set; no source of ours is markup
        if ctype.startswith("text/html") or head[:1] == b"<":
            raise ValueError(f"the response is an HTML page, not the list ({ctype or 'no content-type'}; body starts {head[:40]!r})")
        if os.path.getsize(tmp_path) == 0:   # a 200 with Content-Length: 0 passed every check and replaced the good list with nothing (and stamped it fresh)
            raise ValueError("the response body is empty; no source of ours is an empty file")
        os.chmod(tmp_path, 0o644)   # mkstemp is 0600; keep the file world-readable like before
        os.replace(tmp_path, dest_path)
        return True
    except Exception as exc:
        log(f"Download failed ({url}): {exc}")
        FAILURES.append(url)
        return False
    finally:
        # also on SystemExit (the SIGTERM handler below): a temp on the persistent volume
        # that nothing sweeps is the cost of skipping this
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


def refresh_lolfsaas(dest_path, refresh_hours):
    if not needs_refresh(dest_path, refresh_hours):
        return
    log("Refreshing LOLFSaaS data...")
    url = "https://raw.githubusercontent.com/lolfsaas/lolfsaas.github.io/main/data.json"
    if download_url(url, dest_path):
        log(f"Updated {dest_path}")


def refresh_psl(dest_path, refresh_hours):
    if not needs_refresh(dest_path, refresh_hours):
        return
    log("Refreshing Public Suffix List...")
    url = "https://publicsuffix.org/list/public_suffix_list.dat"
    if download_url(url, dest_path):
        log(f"Updated {dest_path}")


def psl_owner_from_comment(comment):
    """The organisation named by a PSL private-section comment, or '' when the line is not an owner:
    a section marker, 'Submitted by ...', or a person with an e-mail address. The colon is optional
    (`// Org : URL` and a bare `// Org` both occur). tools/whois_rdap.py applies the SAME rule: the two
    producers of psl_private_owner (this redis hash, the helper's own parse) must agree."""
    if comment.startswith("===") or "Submitted by" in comment or "@" in comment or "<" in comment:
        return ""
    return (comment.split(":", 1)[0] if ":" in comment else comment).strip()


def iter_psl_private_entries(psl_path):
    """Yield (suffix, owner) tuples from the PSL private section. The owner of a block is its FIRST
    eligible comment line (a block starts after a blank line or a rule): a maintainer's name on a
    later line no longer overwrites the organisation."""
    in_private = False
    current_owner = ""
    block_has_owner = False
    with open(psl_path) as f:
        for line in f:
            line = line.strip()
            if line == "// ===BEGIN PRIVATE DOMAINS===":
                in_private = True
                continue
            if not in_private:
                continue
            if not line:
                block_has_owner = False
                continue
            if line.startswith("//"):
                owner = psl_owner_from_comment(line[2:].strip())
                if owner and not block_has_owner:
                    current_owner, block_has_owner = owner, True
                continue
            block_has_owner = False
            suffix = line.lstrip("*.!").lower()
            if suffix:
                yield suffix, current_owner


SIGNAL_LIVE_KEYS = (
    "signals:free_subdomain_hosts", "signals:suspicious_tlds", "signals:free_file_hosts",
    "signals:free_email_providers", "signals:disposable_email_providers", "signals:parked_nameservers",
    "signals:url_shorteners", "signals:tranco", "signals:lolfsaas", "signals:psl_private",
    "signals:ddns_suffixes", "signals:ddns_domains", "signals:nrd", "signals:afraid_public_reg",
)


def refresh_signals(redis_url, tranco_tier, data_dir, refresh_hours, lolfsaas_path=None, psl_path=None):
    """Download signal lists and load into Redis. The lolfsaas/PSL paths are the ones main()
    downloaded to (DNSGEEO_LOLFSAAS_DB / DNSGEEO_PSL_PATH); the afraid list is
    DNSGEEO_AFRAID_DOMAINS_PATH, as whois_rdap reads it — re-deriving fixed names under data_dir
    made every documented path knob load an EMPTY key without a word."""
    lolfsaas_path = lolfsaas_path or os.path.join(data_dir, "lolfsaas.json")
    psl_path = psl_path or os.path.join(data_dir, "public_suffix_list.dat")
    sublime_dir = os.path.join(data_dir, "sublime")
    os.makedirs(sublime_dir, exist_ok=True)

    # External list sources
    SUBLIME_BASE = (
        "https://raw.githubusercontent.com/sublime-security/static-files/main"
    )
    SUBLIME_LISTS = {
        "free_subdomain_hosts.txt": "signals:free_subdomain_hosts",
        "url_shorteners.txt": None,  # merged with PeterDaveHello
        "suspicious_tlds.txt": "signals:suspicious_tlds",
        "free_file_hosts.txt": "signals:free_file_hosts",
        "free_email_providers.txt": "signals:free_email_providers",
        "disposable_email_providers.txt": "signals:disposable_email_providers",
        "parked_domain_nameservers.txt": "signals:parked_nameservers",
    }
    TRANCO_FILES = {
        "10k": "tranco_top_10k.csv",
        "50k": "tranco_top_50k.csv",
        "1m": "tranco.csv",
    }
    PETERDAVEHELLO_URL = (
        "https://raw.githubusercontent.com/PeterDaveHello/url-shorteners/master/list"
    )

    # Download external lists
    for filename in SUBLIME_LISTS:
        dest = os.path.join(sublime_dir, filename)
        if needs_refresh(dest, refresh_hours):
            log(f"Downloading {filename}...")
            download_url(f"{SUBLIME_BASE}/{filename}", dest)

    # Download PeterDaveHello shorteners
    pdh_dest = os.path.join(sublime_dir, "peterdavehello_shorteners.txt")
    if needs_refresh(pdh_dest, refresh_hours):
        log("Downloading PeterDaveHello url-shorteners...")
        download_url(PETERDAVEHELLO_URL, pdh_dest)

    # Download alexandrosmagos/dyn-dns-list
    DYNDSN_URL = "https://raw.githubusercontent.com/alexandrosmagos/dyn-dns-list/master/links.csv"
    dyndns_dest = os.path.join(sublime_dir, "dyn_dns_list.csv")
    if needs_refresh(dyndns_dest, refresh_hours):
        log("Downloading dyn-dns-list...")
        download_url(DYNDSN_URL, dyndns_dest)

    # Download cenk/nrd (newly registered domains, 30-day rolling window)
    NRD_URL = "https://dl.cenk.app/nrd/nrd-last-30-days.txt"
    nrd_dest = os.path.join(sublime_dir, "nrd-last-30-days.txt")
    if needs_refresh(nrd_dest, refresh_hours):
        log("Downloading newly registered domains (30-day)...")
        download_url(NRD_URL, nrd_dest)

    # Download Tranco
    tranco_file = TRANCO_FILES.get(tranco_tier, "tranco_top_10k.csv")
    tranco_dest = os.path.join(sublime_dir, tranco_file)
    if needs_refresh(tranco_dest, refresh_hours):
        log(f"Downloading Tranco ({tranco_tier})...")
        download_url(f"{SUBLIME_BASE}/{tranco_file}", tranco_dest)

    # Now load everything into Redis
    try:
        import redis as redispy
    except ImportError:
        log("WARNING: redis package not installed; skipping signal loading")
        return

    try:
        try:
            r = redispy.from_url(redis_url)
        except ValueError:   # its text quotes the part it could not read, which may be the password
            raise ValueError("not a valid redis URL (a password's special characters must be percent-encoded)") from None
        r.ping()
    except Exception as exc:
        log(f"Redis connection failed: {exc}")
        FAILURES.append("redis-connect")
        return

    import json as jsonmod
    import time as timemod

    # Write all data to staging keys, then atomically RENAME to live keys.
    # This ensures queries never see empty/partial data during refresh.
    S = ":staging"  # suffix for staging keys
    pipe = r.pipeline()
    rename_pairs = []  # (staging_key, live_key) to RENAME after pipeline
    import contextlib

    @contextlib.contextmanager
    def _source(live_key):
        """One source's parse is its OWN failure. A file that downloaded cleanly but is not what it
        claims (an HTML error page with a matching Content-Length) used to raise out of refresh_signals
        before pipe.execute(), so NONE of the sources loaded — and every later cycle repeated it."""
        try:
            yield
        except Exception as exc:  # noqa: BLE001 — SystemExit (the SIGTERM handler) still propagates
            log(f"{live_key}: unusable source file, keeping the previous data for it: {type(exc).__name__}: {exc}")
            FAILURES.append(live_key)
            pipe.delete(live_key + S)   # queued behind whatever this block already staged
            rename_pairs[:] = [p for p in rename_pairs if p[1] != live_key]
    for lk in SIGNAL_LIVE_KEYS:   # a crashed run's staging keys, whether or not this run's source files exist
        pipe.delete(lk + S)

    # Helper to load a text file into a staging Redis set
    def load_set(filepath, live_key):
        with _source(live_key):
            _load_set(filepath, live_key)

    def _load_set(filepath, live_key):
        if not os.path.exists(filepath):
            return
        staging = live_key + S
        pipe.delete(staging)
        with open(filepath) as f:
            entries = [
                line.strip().lower()
                for line in f
                if line.strip() and not line.startswith("#")
            ]
        if entries:
            pipe.sadd(staging, *entries)
            rename_pairs.append((staging, live_key))

    # Load Sublime sets
    for filename, redis_key in SUBLIME_LISTS.items():
        if redis_key is not None:
            load_set(os.path.join(sublime_dir, filename), redis_key)

    # Load merged URL shorteners (Sublime + PeterDaveHello)
    with _source("signals:url_shorteners"):
        shortener_entries = set()
        for path in [os.path.join(sublime_dir, "url_shorteners.txt"), pdh_dest]:
            if os.path.exists(path):
                with open(path) as f:
                    for line in f:
                        line = line.strip().lower()
                        if line and not line.startswith("#"):
                            shortener_entries.add(line)
        staging = "signals:url_shorteners" + S
        pipe.delete(staging)   # unconditional like every other source: a crashed run's staging key must never linger
        if shortener_entries:
            pipe.sadd(staging, *shortener_entries)
            rename_pairs.append((staging, "signals:url_shorteners"))

    # Load afraid public registration domains
    afraid_path = os.environ.get("DNSGEEO_AFRAID_DOMAINS_PATH") or os.path.join(data_dir, "afraid_public_domains.txt")
    load_set(afraid_path, "signals:afraid_public_reg")

    # Load Tranco as sorted set
    with _source("signals:tranco"):
        if os.path.exists(tranco_dest):
            staging = "signals:tranco" + S
            pipe.delete(staging)
            with open(tranco_dest) as f:
                mapping = {}
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(",", 1)
                    if len(parts) == 2:
                        try:
                            rank = int(parts[0])
                            domain = parts[1].strip().lower()
                            mapping[domain] = rank
                        except ValueError:
                            continue
                if mapping:
                    pipe.zadd(staging, mapping)
                    rename_pairs.append((staging, "signals:tranco"))

    # Load LOLFSaaS as hash
    with _source("signals:lolfsaas"):
        if os.path.exists(lolfsaas_path):
            staging = "signals:lolfsaas" + S
            pipe.delete(staging)
            with open(lolfsaas_path) as f:
                lol_entries = jsonmod.load(f)
            for entry in lol_entries:
                for domain in entry.get("domains", []):
                    domain = domain.strip().lower()
                    if not domain:
                        continue
                    blob = jsonmod.dumps(
                        {
                            "name": entry.get("name", ""),
                            "category": entry.get("category", ""),
                            "abuse": entry.get("abuse", {}),
                            "matched_pattern": domain,
                        }
                    )
                    if domain.startswith("*."):
                        pipe.hset(staging, domain[2:], blob)
                    else:
                        pipe.hset(staging, domain, blob)
            rename_pairs.append((staging, "signals:lolfsaas"))

    # Load PSL private suffixes
    with _source("signals:psl_private"):
        if os.path.exists(psl_path):
            staging = "signals:psl_private" + S
            pipe.delete(staging)
            for suffix, owner in iter_psl_private_entries(psl_path):
                pipe.hset(staging, suffix, owner)
            rename_pairs.append((staging, "signals:psl_private"))

    # Load DDNS suffix providers as hash
    ddns_suffixes = {
        "duckdns.org": "duckdns",
        "dedyn.io": "desec_dedyn",
        "ddns.net": "noip",
        "dynv6.net": "dynv6",
        "dynu.net": "dynu",
        "changeip.com": "changeip",
        "dnsexit.com": "dnsexit",
    }
    staging = "signals:ddns_suffixes" + S
    pipe.delete(staging)
    for suffix, provider in ddns_suffixes.items():
        pipe.hset(staging, suffix, provider)
    rename_pairs.append((staging, "signals:ddns_suffixes"))

    # Load dyn-dns-list as hash (domain → provider)
    with _source("signals:ddns_domains"):
        if os.path.exists(dyndns_dest):
            staging = "signals:ddns_domains" + S
            pipe.delete(staging)
            with open(dyndns_dest) as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("Domain,"):
                        continue
                    parts = line.split(",", 3)
                    if len(parts) >= 3:
                        domain = parts[0].strip().lower()
                        provider = parts[2].strip().lower()
                        if domain and provider:
                            pipe.hset(staging, domain, provider)
            rename_pairs.append((staging, "signals:ddns_domains"))

    # Load newly registered domains as set
    with _source("signals:nrd"):
        if os.path.exists(nrd_dest):
            staging = "signals:nrd" + S
            pipe.delete(staging)
            with open(nrd_dest) as f:
                nrd_entries = [
                    line.strip().lower()
                    for line in f
                    if line.strip() and not line.startswith("#")
                ]
            if nrd_entries:
                pipe.sadd(staging, *nrd_entries)
                rename_pairs.append((staging, "signals:nrd"))
                log(f"NRD: {len(nrd_entries)} domains loaded")

    try:
        pipe.execute()
        # Atomic swap: RENAME staging keys to live keys in a transaction
        # only swap what was actually STAGED: a source that yielded no rows never created its
        # staging key, and a RENAME of a missing key inside the MULTI/EXEC would fail AFTER the
        # other renames had already landed — a partial swap with the previous value kept for
        # that one key, forever, behind a generic "pipeline failed"
        staged = [(sk, lk) for sk, lk in rename_pairs if r.exists(sk)]
        swapped = {lk for _, lk in staged}
        absent = []
        for lk in SIGNAL_LIVE_KEYS:   # EVERY source, not only those that reached rename_pairs
            if lk not in swapped:
                if r.exists(lk):
                    log(f"warning: {lk} produced no rows this refresh; keeping the previous data for it")
                else:   # redis has no volume in either compose: after an `up` there IS no previous data
                    absent.append(lk)
                    log(f"warning: {lk} produced no rows this refresh and redis holds NO previous data for it: every lookup against it misses")
        rename_pipe = r.pipeline(transaction=True)
        for staging_key, live_key in staged:
            rename_pipe.rename(staging_key, live_key)
        rename_pipe.execute()
        log(f"Signal data loaded into Redis: {len(swapped)} of {len(SIGNAL_LIVE_KEYS)} sources swapped"
            + (f", {len(absent)} ABSENT ({', '.join(k.split(':', 1)[1] for k in absent)})" if absent else ""))
        # The timestamp is the supervisor's "redis holds the signal sets" gate (serve_all.sh waits for it
        # before a replica binds on a first-ever start): stamp it only when every set IS there — a stamp
        # over an absent set would open the gate on replicas that then report every lookup a clean miss
        if absent:
            log(f"signals:last_refresh NOT stamped: {len(absent)} of {len(SIGNAL_LIVE_KEYS)} signal sets are absent from redis;"
                " replicas keep waiting for a complete load (bounded by their lock wait) rather than trusting an empty set")
        else:
            r.set("signals:last_refresh", str(int(timemod.time())))
    except Exception as exc:
        log(f"Redis pipeline failed: {exc}")
        FAILURES.append("redis-pipeline")
        # Clean up staging keys on failure — on a connection that may be the very thing that failed: a second error here must not
        # replace the summary and the honest exit status (every later run deletes the staging keys first anyway)
        for staging_key, _ in rename_pairs:
            try:
                r.delete(staging_key)
            except Exception as exc2:  # noqa: BLE001
                log(f"staging key {staging_key} not removed ({exc2}); the next run clears it")
                break


def refresh_geoip(refresh_hours):
    """Delegate to existing geoip_fetch.py which has its own staleness logic."""
    if offline():
        log("offline (DNSGEEO_SKIP_DATA_REFRESH): GeoLite2 refresh skipped")
        return
    try:
        # Import the existing geoip_fetch module
        script_dir = os.path.dirname(os.path.abspath(__file__))
        geoip_script = os.path.join(script_dir, "geoip_fetch.py")
        if os.path.exists(geoip_script):
            import subprocess

            env = os.environ.copy()
            # force (0) and missing-only (never) are this run's decisions and override; otherwise the
            # operator's DNSGEEO_GEOIP_REFRESH_HOURS stands (geoip_fetch's own default, 96, when unset) —
            # stamping the daily cadence over it re-downloaded both editions every day on one key
            operator = env.pop("DNSGEEO_GEOIP_REFRESH_HOURS", "").strip()   # whitespace-only = unset
            if refresh_hours <= 0 or refresh_hours >= 10**9:
                env["DNSGEEO_GEOIP_REFRESH_HOURS"] = str(refresh_hours)
            elif operator:
                env["DNSGEEO_GEOIP_REFRESH_HOURS"] = operator   # the operator's cadence, stripped
            # else: unset -> geoip_fetch's documented default (96 h)
            # its OWN total budget (two ~70 MB archives + extraction), not a multiple of the
            # per-download socket timeout; on expiry TERM first so the child's handler removes
            # its temporaries, KILL only if it ignores that
            raw = os.environ.get("DNSGEEO_GEOIP_TOTAL_TIMEOUT_S", "").strip()
            try:
                budget = max(1, int(raw)) if raw else 3600   # clamped like every other timeout: 0 would kill the child at once; 2 downloads + extraction
            except ValueError:
                log(f"warning: DNSGEEO_GEOIP_TOTAL_TIMEOUT_S={raw!r} is not a number of seconds; using 3600")
                budget = 3600
            proc = subprocess.Popen([sys.executable, geoip_script], env=env)
            try:
                try:
                    proc.wait(timeout=budget)
                    if proc.returncode != 0:   # a child that died (a bad knob, a failed download) must not read as a fine refresh
                        log(f"warning: GeoIP refresh exited with status {proc.returncode} (see the lines above); the databases were not refreshed")
                        FAILURES.append("geoip_fetch")
                except subprocess.TimeoutExpired:
                    log(f"GeoIP refresh exceeded {budget}s; terminating it")
                    FAILURES.append("geoip_fetch")
            finally:
                # ALSO on SystemExit/KeyboardInterrupt (the SIGTERM handler raises SystemExit, which
                # `except Exception` never sees): never leave the child downloading on its own
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
    except Exception as exc:
        log(f"GeoIP refresh failed: {exc}")
        FAILURES.append("geoip_fetch")


def signals_lost(redis_url):
    """Redis answers and holds NONE of the lists: it restarted without its data. One missing list
    is not that (its source may be failing for days), nor is a redis that cannot be asked."""
    try:
        import redis
        return not redis.from_url(redis_url, socket_timeout=3, socket_connect_timeout=3).exists(*SIGNAL_LIVE_KEYS)
    except Exception:  # noqa: BLE001 — cannot ask: the next turn does
        return False


def main(mode=""):
    """`--signals-lost`: exit 0 when the lists are gone from redis, 1 when not. `--reload-lost`: load
    them again from the volume, if they still are (a sibling replica may have been first)."""
    FAILURES.clear()   # run state, not process state: the import entry point may call main() more than once
    raw = os.environ.get("DNSGEEO_DATA_REFRESH_HOURS", "").strip()
    try:
        refresh_hours = int(raw) if raw else 24
    except ValueError:   # the shell sanitised its own copy; be as tolerant with the environment's
        log(f"warning: DNSGEEO_DATA_REFRESH_HOURS={raw!r} is not a whole number of hours; using 24")
        refresh_hours = 24
    force = os.environ.get("DNSGEEO_DATA_FORCE_REFRESH", "0") == "1"

    lolfsaas_path = os.environ.get("DNSGEEO_LOLFSAAS_DB", "/app/data/lolfsaas.json")
    psl_path = os.environ.get("DNSGEEO_PSL_PATH", "/app/data/public_suffix_list.dat")

    # DNSGEEO_DATA_REFRESH_HOURS=0 is the operator's "no periodic refresh" switch, NOT force:
    # without the force flag it means fetch only what is MISSING (a huge age keeps every
    # present file; needs_refresh still returns True for an absent one)
    effective_hours = 0 if force else (refresh_hours if refresh_hours > 0 else 10**9)
    if offline():
        effective_hours = 10**9   # every present file is kept as it is; an absent one is reported, not fetched
        log("offline (DNSGEEO_SKIP_DATA_REFRESH): no downloads; loading the volume's copies")

    # Signals only when enabled
    from server_common import env_bool   # the same spelling rule as the API and the supervisor's gate (sibling path inserted at import)
    signals_on = env_bool("DNSGEEO_SIGNALS")
    redis_url = (os.environ.get("DNSGEEO_SIGNALS_REDIS")
                 or os.environ.get("DNSGEEO_WHOIS_REDIS_URL", "redis://localhost:6379/0"))
    if mode:
        lost = signals_on and signals_lost(redis_url)
        if mode == "--signals-lost" or not lost:
            return 0 if lost or mode != "--signals-lost" else 1
        log("redis holds none of the signal lists (restarted without its data?): loading them again")
        effective_hours = 10**9   # what the volume has: a download is the daily refresh's
    else:
        refresh_geoip(effective_hours)
        refresh_lolfsaas(lolfsaas_path, effective_hours)
        refresh_psl(psl_path, effective_hours)

    if signals_on:
        tranco_tier = os.environ.get("DNSGEEO_TRANCO_TIER", "10k")
        data_dir = os.path.dirname(lolfsaas_path) or "/app/data"
        refresh_signals(redis_url, tranco_tier, data_dir, effective_hours, lolfsaas_path=lolfsaas_path, psl_path=psl_path)

    if FAILURES:   # everything that could run has run; the status says the run was not whole
        log(f"refresh completed with {len(FAILURES)} failure(s): {', '.join(FAILURES)}")
        return 3 if "geoip_fetch" in FAILURES else 2   # 3: GeoLite2 was NOT refreshed (the supervisor's once-per-wave force marker keys on it); 2: other failures
    return 0


if __name__ == "__main__":
    import signal
    # a docker stop reaches this child as SIGTERM; as an exception it runs the finally blocks
    # that remove half-written temporaries instead of leaving them on the volume
    def _term(*_):
        raise SystemExit(143)
    signal.signal(signal.SIGTERM, _term)
    raise SystemExit(main(*sys.argv[1:2]))
