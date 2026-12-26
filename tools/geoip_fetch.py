#!/usr/bin/env python3
import http.client
import os
import socket
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


CITY_EDITION = "GeoLite2-City"
ASN_EDITION = "GeoLite2-ASN"


def log(msg):
    sys.stderr.write(msg + "\n")


class hard_deadline:
    """A watchdog that SHUTS the response's socket one second after the wall-clock budget. The budget was
    only checked after read1() returned, and read1() can sit inside http.client for as long as the peer
    keeps a chunk-size line alive — a socket timeout bounds each recv, not the trickle (one byte per
    0.5 s held a 2 s budget for 20 s in the test, indefinitely in principle) — so the only hard stop is
    to end the connection from outside the read. Nothing to do when the response has no socket underneath
    (a test double). `fired` says the watchdog, not the peer, ended the read."""

    def __init__(self, deadline):   # the twin of data_refresh.hard_deadline (this script runs standalone, as a child): keep them in step
        self.sock = None   # attached by the opener's connection the moment it exists (attach()); nothing else arms this
        self.deadline = deadline
        self.fired = False
        self.timer = None

    @property
    def delay(self):
        return max(0.0, self.deadline - time.monotonic()) + 1.0

    def attach(self, sock):
        """The socket to cut, as soon as it exists (armed at connect: the response headers are read inside urlopen, and a
        peer dribbling header bytes held the child for as long as it liked); re-attached after a TLS wrap."""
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


def download_total_budget() -> int:
    """DNSGEEO_DOWNLOAD_TOTAL_S (default 1800), tolerant like download_timeout()."""
    raw = os.environ.get("DNSGEEO_DOWNLOAD_TOTAL_S", "").strip()
    try:
        return max(1, int(raw)) if raw else 1800
    except ValueError:
        log(f"warning: DNSGEEO_DOWNLOAD_TOTAL_S={raw!r} is not a number of seconds; using 1800")
        return 1800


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


def declared_length(declared, url):
    """The same rule as data_refresh._copy_with_deadline: http.client keeps trailing whitespace and joins
    repeated headers ("100, 100") — one distinct value is the length; differing values refuse the body."""
    values = sorted({v.strip() for v in declared.split(",")} - {""}) if declared else []
    if len(values) > 1:
        raise OSError(f"{url}: conflicting Content-Length headers {values}; refusing the body")
    return int(values[0]) if values and values[0].isdigit() else None


def _deadline_opener(watchdog):
    """The twin of data_refresh._deadline_opener: urllib's default opener with connections that hand their socket to the
    watchdog the moment it exists (and the SSLSocket before the handshake): one budget for connect, headers and body."""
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
                if hasattr(self, "_context"):
                    real = self._context
                    class Ctx:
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


def download_and_extract(edition_id, license_key, dest_path):
    # Build URL without license key (security: don't put secrets in URLs)
    url = (
        "https://download.maxmind.com/app/geoip_download"
        f"?edition_id={edition_id}&suffix=tar.gz"
    )
    with tempfile.TemporaryDirectory() as tmpdir:
        archive_path = os.path.join(tmpdir, f"{edition_id}.tar.gz")
        log(f"Downloading {edition_id}...")

        # Use HTTP Basic Auth - license key as username, empty password
        import base64
        credentials = base64.b64encode(f"{license_key}:".encode()).decode("ascii")
        headers = {"Authorization": f"Basic {credentials}"}

        req = urllib.request.Request(url)
        req.add_unredirected_header("Authorization", headers["Authorization"])   # the licence key goes to MaxMind and never rides a redirect to another host (urllib copies Request headers onto the redirected request)
        deadline = time.monotonic() + download_total_budget()
        watchdog = hard_deadline(deadline)   # armed at connect: one budget for connect, headers and body
        with watchdog, open(archive_path, "wb") as out_file:
            try:
                response = _deadline_opener(watchdog).open(req, timeout=download_timeout())
            except (OSError, http.client.HTTPException):
                if watchdog.fired:
                    raise TimeoutError(f"{edition_id} response headers still not complete after the DNSGEEO_DOWNLOAD_TOTAL_S budget; the connection was cut (connect, TLS handshake or headers)") from None
                if watchdog.sock is None and time.monotonic() > watchdog.deadline:   # no socket ever attached: the connect or the lookup outlived the budget (a late 403 is not that)
                    raise TimeoutError(f"no connection for {edition_id} within the DNSGEEO_DOWNLOAD_TOTAL_S budget: connect or name resolution") from None
                raise
            # chunked with a wall-clock cap (the socket timeout bounds each recv, not a trickle),
            # and the byte count checked against Content-Length: read1 returns b'' on a short
            # body where read() raised IncompleteRead
            total = 0
            with response:   # the length is judged INSIDE the with: a conflicting Content-Length raised before it and left the socket open (the twin closes it)
                declared = response.getheader("Content-Length")
                expected = declared_length(declared, url)
                try:
                    while True:
                        buf = response.read1(1 << 20) if hasattr(response, "read1") else response.read(1 << 20)
                        if not buf:
                            break
                        out_file.write(buf)
                        total += len(buf)
                        if time.monotonic() > deadline:
                            more = response.read1(1 << 20) if hasattr(response, "read1") else response.read(1 << 20)
                            if more:
                                raise TimeoutError(f"{edition_id} archive still arriving after the DNSGEEO_DOWNLOAD_TOTAL_S budget")
                            break
                except (OSError, http.client.HTTPException):   # the watchdog's shutdown surfaces as IncompleteRead / a closed socket
                    if watchdog.fired:
                        raise TimeoutError(f"{edition_id} archive still arriving after the DNSGEEO_DOWNLOAD_TOTAL_S budget; the connection was cut") from None
                    raise
                if watchdog.fired and (expected is None or total != expected):   # a close-delimited body reads the cut as a clean EOF; a Content-Length body that arrived whole is whole
                    raise TimeoutError(f"{edition_id} archive still arriving after the DNSGEEO_DOWNLOAD_TOTAL_S budget; the connection was cut before the body was complete") from None
            if expected is not None and total != expected:
                raise IOError(f"truncated {edition_id} archive: {total} of {expected} bytes")
        with tarfile.open(archive_path, "r:gz") as tar:
            tar.extractall(tmpdir, filter="data")   # never a member outside tmpdir (this runs as root beside the shared volume)
        mmdb_path = None
        for root, _, files in os.walk(tmpdir):
            for name in files:
                if name.endswith(".mmdb") and edition_id in name:
                    mmdb_path = os.path.join(root, name)
                    break
            if mmdb_path:
                break
        if not mmdb_path:
            raise RuntimeError(f"{edition_id} mmdb not found in archive")
        # a UNIQUE temp (mkstemp, O_EXCL) — replicas share /app/data, and a PID is no
        # distinguisher: each container's PID namespace hands out the same numbers
        os.makedirs(os.path.dirname(dest_path) or ".", exist_ok=True)   # a DNSGEEO_*_DB in a not-yet-created subdirectory
        fd, tmp_out = tempfile.mkstemp(prefix=os.path.basename(dest_path) + ".", suffix=".tmp",
                                       dir=os.path.dirname(dest_path) or ".")
        try:
            with os.fdopen(fd, "wb") as dst, open(mmdb_path, "rb") as src:   # own the fd before anything can raise
                dst.write(src.read())
            os.chmod(tmp_out, 0o644)   # mkstemp is 0600; keep the database world-readable like before
            os.replace(tmp_out, dest_path)
        finally:
            if os.path.exists(tmp_out):   # any failure, SIGTERM included: no temp left on the volume
                os.remove(tmp_out)
        log(f"Wrote {dest_path}")


def needs_refresh(path, refresh_hours):
    # ONE meaning for the sentinel, the same as data_refresh.needs_refresh: refresh_hours<=0
    # is FORCE (the documented DNSGEEO_STARTUP_FORCE_REFRESH / DATA_REFRESH_HOURS=0 paths),
    # a missing database is always fetched, a present one ages out after refresh_hours. The
    # startup refresh is not forced by default, so a present, fresh database is kept there.
    if refresh_hours <= 0 or not os.path.exists(path):
        return True
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return True
    age_hours = (time.time() - mtime) / 3600.0
    if age_hours < 0:   # a FUTURE mtime (a seed stamped by a skewed build host, kept by seed_db's touch -r): not a fresh database, an unknown one
        return True
    return age_hours >= refresh_hours


def main():
    license_key = os.environ.get("MAXMIND_LICENSE_KEY", "").strip()
    if not license_key:
        log("MAXMIND_LICENSE_KEY not set; skipping GeoLite2 download.")
        return 0

    city_db = os.environ.get("DNSGEEO_CITY_DB", "/app/data/GeoLite2-City.mmdb")
    asn_db = os.environ.get("DNSGEEO_ASN_DB", "/app/data/GeoLite2-ASN.mmdb")
    raw = os.environ.get("DNSGEEO_GEOIP_REFRESH_HOURS", "").strip()
    try:
        refresh_hours = int(raw) if raw else 96
    except ValueError:   # tolerant like every other numeric knob here: an operator's typo must not freeze GeoIP forever
        print(f"warning: DNSGEEO_GEOIP_REFRESH_HOURS={raw!r} is not a whole number of hours; using 96", file=sys.stderr, flush=True)
        refresh_hours = 96
    raw_force = os.environ.get("DNSGEEO_GEOIP_FORCE_DOWNLOAD", "").strip().lower()
    if raw_force in ("1", "true", "yes", "on"):   # the composes spell their flags "true": every spelling the supervisor's bool_or takes
        force_refresh = True
    elif raw_force in ("", "0", "false", "no", "off"):
        force_refresh = False
    else:
        print(f"warning: DNSGEEO_GEOIP_FORCE_DOWNLOAD={raw_force!r} is not a boolean (1/true/yes/on or 0/false/no/off); treating as off", file=sys.stderr, flush=True)
        force_refresh = False

    needs_city = force_refresh or needs_refresh(city_db, refresh_hours)
    needs_asn = force_refresh or needs_refresh(asn_db, refresh_hours)
    if not needs_city and not needs_asn:
        log("GeoLite2 DBs are fresh; skipping download.")
        return 0

    failed = []
    for edition, dest, wanted in ((CITY_EDITION, city_db, needs_city), (ASN_EDITION, asn_db, needs_asn)):
        if not wanted:
            continue
        try:   # each edition on its own: one try around both meant a City failure skipped ASN every run, and ASN aged without bound
            download_and_extract(edition, license_key, dest)
        except Exception as exc:
            log(f"GeoLite2 download failed ({edition}): {exc}")
            failed.append(edition)
    if failed:
        log(f"GeoLite2 editions not refreshed: {', '.join(failed)}")
        return 1
    return 0


if __name__ == "__main__":
    import signal

    def _term(*_):   # SIGTERM as an exception so the finally blocks remove temporaries
        raise SystemExit(143)
    signal.signal(signal.SIGTERM, _term)
    raise SystemExit(main())
