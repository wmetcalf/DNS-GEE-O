import json
import logging
import os
import re
import subprocess
import unicodedata
import sys
import time
import threading
import signal
from typing import Any, Dict, FrozenSet, List, Optional, Tuple


_STR = r'(?:[^"\\]|\\.)*'   # inside a Go %q string: a quote in the password arrives as \", and does not end it
_QUOTED_URL = re.compile(rf'(parse )"{_STR}://{_STR}"')   # go-redis / net/url quote the WHOLE offending URL: `parse "redis://…"` — and it is offending precisely because the userinfo holds a '/', a space or a bad escape
_CRED = re.compile(r"://.*@")   # user:password@ anywhere else: greedy to the LAST @ on the line (a raw password may contain '/', '@' or spaces); over-redaction is the safe side


_QUOTED = re.compile(rf'"{_STR}"')


_log = logging.getLogger("dnsgeeo")


def _redact(text: str) -> str:
    """The binary's stderr is surfaced to callers and written to the log: strip URL credentials first.
    A line that carried a credentialed URL loses EVERY quoted token on it too: Go's URL parser repeats a
    fragment of the offending userinfo outside the URL (`invalid port ":pa" after host`)."""
    out = []
    for line in text.split("\n"):
        if _QUOTED_URL.search(line) or _CRED.search(line):
            line = _CRED.sub("://<redacted>@", _QUOTED_URL.sub(r'\1"<redacted>"', line))
            line = _QUOTED.sub('"<redacted>"', line)
        out.append(line)
    return "\n".join(out)


# The resolvers a REQUEST may name. The binary passes any https:// URL straight to its DoH transport
# and any host:port to its UDP/TCP resolver, so an unauthenticated caller of /resolve or the MCP tool
# could make this server POST to an attacker-chosen internal host, or port-scan through it.
# DNSGEEO_ALLOWED_DNS (comma-separated host:port or https:// URLs) REPLACES the built-in set — list the
# public ones too if callers may still name them; an unset or empty variable keeps the built-in set.
# A request that names NO resolver uses DNSGEEO_DEFAULT_DNS when set, else the `dns=` of the binary's
# own config file (default_dns), else the binary's built-in 8.8.8.8/8.8.4.4 — public egress a restricted
# allowlist alone does NOT stop: set DNSGEEO_DEFAULT_DNS too. The server default from EITHER source is
# validated against the same list, and a request that would use an off-list default is a 500 that names
# the misconfiguration in the server log (a bare-metal config naming an internal resolver needs that
# resolver on DNSGEEO_ALLOWED_DNS). The CLI/runner itself is not restricted.
_DEFAULT_ALLOWED_DNS = ("8.8.8.8:53", "8.8.4.4:53", "9.9.9.9:53",
                        "https://dns.google/dns-query", "https://dns.quad9.net/dns-query")


def _norm_dns(entry: str) -> str:
    e = entry.strip()
    if e.startswith("https://") or ":" in e or not e:
        return e
    return e + ":53"   # a bare IPv4/hostname means port 53, as the binary reads it


def allowed_dns() -> set:
    raw = os.environ.get("DNSGEEO_ALLOWED_DNS", "").strip()
    return {_norm_dns(x) for x in (raw.split(",") if raw else _DEFAULT_ALLOWED_DNS) if x.strip()}


def default_dns() -> Optional[str]:
    """The resolver(s) a request that names none is sent to: DNSGEEO_DEFAULT_DNS, else the `dns=` of the
    binary's own config file (what the binary would use when no --dns is passed — install.sh writes one),
    else None = the binary's built-in 8.8.8.8/8.8.4.4."""
    # read as the binary reads a --dns (normalize_dns): a default of "," or " , " is a list of NOTHING, not a
    # resolver that passes the allowlist vacuously and lets the binary fall back to its built-in 8.8.8.8
    return normalize_dns(os.environ.get("DNSGEEO_DEFAULT_DNS")) or normalize_dns(_binary_config("dns")) or None


def effective_dns(requested: Optional[str]) -> Optional[str]:
    """What run_dnsgeeo will pass: the request's value, else the server default, else nothing."""
    return requested or default_dns()


DOH_MAPPED = {"8.8.8.8:53", "8.8.4.4:53", "9.9.9.9:53"}   # the only host:port entries the binary can turn into a DoH endpoint (transport.go dohServerMap)
MAX_DOMAINS = 5000            # the whole list is ONE argv element: Linux caps a single argv string at 128 KiB
MAX_DOMAINS_BYTES = 100_000   # counted in UTF-8 BYTES, which is what execve counts (an IDN costs up to 4 per character)


class BinaryConfigError(RuntimeError):
    """The binary's own config file is one it refuses to start on (a line without '=', an unreadable
    file): config_loader.go exits 1. The guards must not read past it as if it were fine — every
    request would be a generic 500 while /health stayed green — so this is 'server misconfigured'."""


class EmptyBatch(ValueError):
    """The list carries no name at all: the caller's error (400 on REST), never the binary's."""


class BadDomain(ValueError):
    """An entry that is not a domain name: the caller's error (400 on REST), never the binary's."""


_DOMAIN_RE = re.compile(r"[^\s\x00-\x1f\x7f/\ud800-\udfff]+")   # argv-safe shape only (no NUL/control/DEL/space/slash, no lone surrogate — unencodable, it made the byte bound a 413 naming a codec); a leading '-' is refused below; IDN U-labels and odd labels pass, the size bounds are check_batch's and the WHOIS helper answers a non-hostname by name


def _is_invisible(c: str) -> bool:
    """A non-ASCII separator, control or format character (U+202E RIGHT-TO-LEFT OVERRIDE first among them) has no
    place in a name and is REFLECTED: the binary echoes the domain verbatim into its JSON and a bidi override
    renders '‮moc.live' as 'evil.com' in any bidi-aware terminal or log viewer. The joiners IDNA admits in context
    (U+200C/U+200D, category Cf) are the exception: the WHOIS helper rules on their context."""
    return not c.isascii() and c not in "\u200c\u200d" and unicodedata.category(c).startswith(("Z", "C"))


def _joiner_out_of_place(t: str) -> bool:
    """Every context IDNA gives a joiner (RFC 5892 A.1/A.2: a virama BEFORE a ZWNJ or ZWJ, or joining letters on
    both sides of a ZWNJ) has a non-ASCII character before it — and only that is certain: after a virama the
    joiner may end the label or precede an ASCII letter (idna's valid_contextj admits many such shapes: every virama times both joiners). A joiner
    with an ASCII character before it, or leading, is never a name, and the binary would resolve and echo it. The
    helper rules on the full context; this refuses the cheap certainty."""
    return any(c in "\u200c\u200d" and (i == 0 or t[i - 1].isascii()) for i, c in enumerate(t))


def split_names(domains) -> tuple:
    """(names, refused): the names AS THE BINARY WILL READ THEM, and the entries that are not names. The list
    becomes one comma-joined --list argument that the binary splits on commas, trims and drops blanks — so
    judge the split names, not the entries. `[","]` and `[" , "]` are empty (EmptyBatch); one entry holding
    12,000 comma-separated names is 12,000 names against MAX_DOMAINS; a token that is not argv-safe (a leading
    '-' aborts the WHOIS helper's argparse for the whole batch; a NUL or control byte, a lone surrogate, a space
    or a '/' — what Popen or the joined --list cannot carry) is refused. ONLY THAT TOKEN: a sandbox's batch holds
    names malware chose, and one of them must not cost the others their answers. Hostname GRAMMAR is not judged
    here: '*', odd labels and IDN pass to the binary, and the WHOIS helper answers a non-hostname by name."""
    if not domains:
        raise EmptyBatch("domains list is empty")
    names, refused = [], []
    for entry in domains:
        for token in str(entry).split(","):
            t = token.strip()
            if not t:
                continue
            odd = not _DOMAIN_RE.fullmatch(t) or t.startswith("-") or any(_is_invisible(c) for c in t) or _joiner_out_of_place(t)
            (refused if odd else names).append(t)
    if not names and not refused:
        raise EmptyBatch("domains list has no names: every entry is blank")
    return names, refused


def _visible(t: str) -> str:
    """`t` with what cannot be seen or encoded written as an escape: it goes back to the caller (see _is_invisible)."""
    return "".join(c.encode("unicode_escape").decode() if c < " " or c == "\x7f" or _is_invisible(c) or c in "\u200c\u200d" else c for c in t)


def refused_rows(refused) -> List[Dict[str, Any]]:
    """A row for each entry that is not a name, so that the caller reads which one got no answer and why."""
    return [{"domain": _visible(t), "resolved": False, "error": "not a domain name"} for t in refused]


def accept_batch(domains) -> tuple:
    """split_names within the bounds, refused entries counted too: (names, refused). A batch with no name at all
    is the caller's error."""
    names, refused = split_names(domains)
    check_batch(names + [_visible(t) for t in refused])
    if not names:
        raise BadDomain(f"not a domain name: {refused[0][:80]!r}")
    return names, refused


def check_batch(domains) -> None:
    """Raise ValueError when the domains list could not become one argv element — or EmptyBatch when it
    carries no name: empty, or every entry blank (the binary trims and drops blank tokens, then exits 2
    with its usage banner — a 500 and two error lines per request from an unauthenticated port). The MCP
    tool has no pydantic min_length: this is the caller's error, named to the caller."""
    if not domains:
        raise EmptyBatch("domains list is empty")
    if not any(str(d).strip() for d in domains):
        raise EmptyBatch("domains list has no names: every entry is blank")
    if len(domains) > MAX_DOMAINS:
        raise ValueError(f"domains list too large: at most {MAX_DOMAINS} names per request")
    if sum(len(str(d).encode("utf-8")) for d in domains) + len(domains) > MAX_DOMAINS_BYTES:
        raise ValueError(f"domains list too large: at most {MAX_DOMAINS_BYTES} bytes of names per request (the list is one argument to the binary)")


def normalize_dns(dns: Optional[str]) -> Optional[str]:
    """What a request's `dns` MEANS, as the binary reads it: split on commas, trimmed, blanks dropped and
    rejoined — so "", whitespace and "," (a list of nothing) are all "the server default", exactly the
    reading the binary's ParseServers gives them. The default-resolver guards key on this, or `"dns": ","`
    would pass the allowlist with no entry to check and reach the binary's built-in 8.8.8.8."""
    entries = [e.strip() for e in (dns or "").split(",") if e.strip()]
    return ",".join(entries) or None


def _config_paths() -> list:
    """The binary's own config files, in its order (cmd/dnsgeeo/config_loader.go defaultConfigPaths):
    the per-user file only when HOME is set, as Go's os.UserHomeDir() reads it — no passwd fallback,
    or a supervisor that exports no HOME would make the guards read a file the binary never reads."""
    home = os.environ.get("HOME", "")
    paths = ["/usr/local/etc/dnsgeeo.conf", "/etc/dnsgeeo.conf"]
    return ([os.path.join(home, ".config", "dnsgeeo", "dnsgeeo.conf")] if home else []) + paths


# applyConfigValues (config_loader.go) refuses a value it cannot parse with strconv.ParseBool / Atoi and the
# binary exits 1 ("Config parse error"): the walk below mirrors those refusals too, so a `whois=yes` (the
# spelling every OTHER knob in this project accepts) is "server misconfigured" and not a doomed spawn per request
_CONFIG_BOOL_KEYS = ("prefer-ipv6", "pretty", "check-malicious", "doh", "signals", "whois")
_CONFIG_INT_KEYS = ("timeout-ms", "parallel", "whois-timeout-ms", "whois-workers", "db-update-hours")
_GO_BOOLS = ("1", "t", "T", "TRUE", "true", "True", "0", "f", "F", "FALSE", "false", "False")   # strconv.ParseBool, exactly
_SCAN_TOKEN_MAX = 64 * 1024   # bufio.Scanner's default MaxScanTokenSize: a longer line is "token too long", exit 1


def _binary_config(key: str, flagged: Optional[FrozenSet[str]] = None) -> Optional[str]:
    """One key of the binary's own config file — the same files, order, first-found rule, key spelling
    and quote stripping as config_loader.go. install.sh writes such a file (dns=..., no doh key) and
    run_dnsgeeo passes no flag for a knob neither the request nor the environment speaks to, so the
    binary's file is what decides then: the guards must read it the same way. With ``flagged`` (the
    keys this request passes as flags) the file is also checked for the values the binary would refuse
    to parse — and only those: applyConfigValues never parses a key a flag names."""
    for path in _config_paths():
        try:
            with open(path, encoding="utf-8", errors="replace", newline="") as fh:
                raw_lines = fh.read().split("\n")   # bufio.ScanLines: '\n' only (splitlines() would also break on \r, \v, \f, U+2028…)
        except FileNotFoundError:
            continue
        except OSError as exc:   # exists but unreadable: the binary exits 1 on it, so the guards must not read past it
            raise BinaryConfigError(f"the binary's config file {path} cannot be read ({exc.strerror}); the binary refuses to start on it") from exc
        last: dict = {}   # canonical key -> (line number, value): parseConfig is a MAP, so only the LAST occurrence of a key is ever parsed
        for n, raw in enumerate(raw_lines, 1):   # the first file that exists is the ONLY one read, as the binary does
            if len(raw.encode("utf-8", "surrogateescape")) >= _SCAN_TOKEN_MAX:   # the scanner's buffer fills at 65536 bytes with no '\n' in it, '\r' included
                raise BinaryConfigError(f"the binary's config file {path} line {n} is longer than bufio.Scanner's 64 KiB token; the binary refuses to start on it")
            line = raw[:-1] if raw.endswith("\r") else raw   # one trailing '\r' dropped, as ScanLines does
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            if "=" not in line:   # config_loader.go: "invalid config line N" -> exit 1
                raise BinaryConfigError(f"the binary's config file {path} line {n} has no '='; the binary refuses to start on it")
            k, value = line.split("=", 1)
            if not k.strip():   # config_loader.go: "invalid config key on line N" -> exit 1 (the loader's OTHER refusal)
                raise BinaryConfigError(f"the binary's config file {path} line {n} has an empty key; the binary refuses to start on it")
            ck = k.strip().lower().replace("_", "-")
            v = value.strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            last[ck] = (n, v)   # LAST occurrence wins (an appended override line corrects an earlier one — and is the only one validated);
            # VERBATIM inside the quotes, as the loader stores it: strconv refuses " 5 " and "true " — a second strip hid that
        for ck, (n, v) in last.items():   # applyConfigValues' refusals, on the value the binary will actually parse
            if flagged is None or ck in flagged:
                # a key a flag names is dead text to the binary (applyConfigValues gates every key on setFlags): whois=yes
                # under a request's whois=false, doh=yes under the composes' DNSGEEO_DOH — refusing those took a working
                # stack down. The set comes from the request's own command line (flagged_keys), never from a second mirror
                continue
            if ck in _CONFIG_BOOL_KEYS and v not in _GO_BOOLS:
                raise BinaryConfigError(f"the binary's config file {path} line {n}: {ck} must be a boolean (true/false, as strconv.ParseBool reads it — not yes/on); the binary refuses to start on it")
            if ck in _CONFIG_INT_KEYS:
                if not re.fullmatch(r"[+-]?[0-9]+", v) or not (-(1 << 63) <= int(v) < (1 << 63)):   # strconv.Atoi: ASCII digits, int64 range
                    raise BinaryConfigError(f"the binary's config file {path} line {n}: {ck} must be a whole number; the binary refuses to start on it")
        return last.get(key, (None, None))[1]
    return None


def check_binary_config(flagged: FrozenSet[str] = frozenset()) -> None:
    """Refuse a request up front when the binary's config file is one it will exit on: _binary_config
    walks the whole file (the loader's refusals, and applyConfigValues' type refusals for every key not in
    ``flagged``) whatever key is asked, so one read is the check. Called at the top of both surfaces with
    flagged_keys(<this request's command line>) — the guards read the file only incidentally (a request
    naming dns AND doh consulted it nowhere and got the generic 500 from a doomed binary). Then the three
    databases a resolve opens (never the PSL list): whichever value the binary will use — the server's own
    (passed as a flag), else the file's, else the GEOLITE2_*/DNSGEEO_LOLFSAAS_DB defaults main.go reads."""
    _binary_config("dns", flagged=flagged)
    if "psl-private-list" in flagged:
        return
    for key, env, own in (("city-db", "GEOLITE2_CITY_DB", _default_city_db),
                          ("asn-db", "GEOLITE2_ASN_DB", _default_asn_db),
                          ("lolfsaas-db", "DNSGEEO_LOLFSAAS_DB", _default_lolfsaas_db)):
        if key in flagged:
            v, src = _existing_path(own()), f"the server's {key} (DNSGEEO_{key.upper().replace('-', '_')})"
        else:
            v, src = _binary_config(key, flagged=flagged), f"the binary's config file ({key}=)"
            if v is None:
                v, src = os.environ.get(env, ""), env   # main.go:46-48: the flag DEFAULTS, read by the binary alone
        if v:
            _check_db(key, v, src)


_DB_FLAG = {"city-db": "--city-db", "asn-db": "--asn-db", "lolfsaas-db": "--lolfsaas-db"}
_DB_VERDICT: Dict[tuple, Tuple[Optional[str], float]] = {}   # (key, path, mtime_ns, size) -> None (the binary opened it) or why it exits; one probe per file version
_DB_UNAVAILABLE: Dict[tuple, tuple] = {}   # ident -> (monotonic, why): a probe that could not RUN, remembered for _DB_UNAVAILABLE_S so a wedged
_DB_UNAVAILABLE_S = 10.0                   # binary costs ONE probe per window, not one per queued request (40 workers x 30 s serialised behind the lock)
_DB_REFUSAL_RETRY_S = 300.0                # a REFUSAL is re-probed after this long: the Go runtime exits 2 on a transient fault too (memory, a pid limit), and a
                                           # verdict cached by file identity would have rejected a valid database forever; a pass is kept for the file version
_DB_PROBE_LOCK = threading.Lock()


class _ProbeUnavailable(Exception):
    """The probe could not judge the database: not a verdict on it, never cached as one. ``memo``: True when a
    retry would repeat the same cost or the same death (a hang costs the full probe cap under the lock; a signal
    kill — a reader that segfaults on a truncated MMDB, the OOM killer — persists): remembered for
    _DB_UNAVAILABLE_S. False for a spawn failure (a retry costs microseconds: the very next request probes again)."""

    def __init__(self, msg: str, memo: bool) -> None:
        super().__init__(msg)
        self.memo = memo


def _probe_db(key: str, path: str) -> Optional[str]:
    """Ask the BINARY whether it can open this database: one resolve of an IP literal (no lookup), everything
    that could fail for another reason flagged off, with the database as the only variable. A mirror of the
    Go side (MMDB metadata, json.Unmarshal's case-folding, duplicate keys, int64, BOM, invalid UTF-8 ...) was
    a divergence a round; the binary's own verdict cannot diverge. ~10 ms, once per (path, mtime, size)."""
    # --config /dev/null: the probe must not read the config file at all — a key the REQUEST flags (parallel=abc under a
    # request naming parallel) is dead text to the request's command line but was parsed by the probe, which then blamed
    # the database and cached that under the database's identity, a verdict no config repair could clear
    args = [_default_dnsgeeo_bin(), "--config", "/dev/null", "--list", "127.0.0.1", "--dns", "127.0.0.1:53", "--doh=false", "--timeout-ms", "1",
            "--whois=false", "--signals=false", "--check-malicious=false", "--output=", "--db-update-hours", "0"]
    for k, flag in _DB_FLAG.items():   # the OTHER two databases explicitly empty (the flag names the key, so neither the file's nor
        args.append(f"{flag}={path}" if k == key else f"{flag}=")   # the environment's value is opened): this database is the only variable
    try:   # the resolve path's own runner: in-flight for /health/deep, its own process group, killed on the timeout, stderr in the log
        _exec_binary(args, os.environ.copy(), timeout=min(30.0, float(resolve_timeout())))
    except ResolveTimeout as exc:   # the resolve message's remedies (fewer domains, DNSGEEO_RESOLVE_TIMEOUT_S) do not apply to a one-address probe
        raise _ProbeUnavailable(f"the binary hung for {min(30.0, float(resolve_timeout()))}s opening it (probe killed): the database, or the binary, is wedged", memo=True) from exc
    except OSError as exc:
        raise _ProbeUnavailable(f"the binary could not be probed with it ({exc})", memo=False) from exc
    except subprocess.CalledProcessError as exc:
        if exc.returncode < 0:   # killed by a signal: not the binary's verdict on the file, never cached as one — but the causes (a
            # reader that SIGSEGVs on a truncated MMDB, the OOM killer under cgroup pressure) persist: remembered like a hang,
            # or the unauthenticated /resolve became one fork-and-die per request
            raise _ProbeUnavailable(f"the probe was killed by signal {-exc.returncode} before it could judge it", memo=True) from exc
        err = _redact((exc.stderr or b"").decode("utf-8", "replace")).strip().splitlines()
        return f"the binary exits on it (rc={exc.returncode}: {err[-1][:300] if err else 'no diagnostic'})"
    return None


def _check_db(key: str, path: str, src: str) -> None:
    """Refuse a database the binary exits on. A missing LOLFSaaS file is nil to it (fine); a missing MMDB, or a
    file it cannot open or parse, is exit 1 on every resolve. The cheap refusals are named here (not a file,
    unreadable); everything else is the binary's own verdict (_probe_db), cached by the file's identity."""
    if key == "lolfsaas-db" and not os.path.exists(path):
        return   # os.IsNotExist -> nil, nil: the binary runs without the list
    if not os.path.isfile(path):
        raise BinaryConfigError(f"{src}={path} is not a file; the binary exits on it")
    try:
        with open(path, "rb"):
            pass
        st = os.stat(path)
    except OSError as exc:
        raise BinaryConfigError(f"{src}={path} cannot be read ({exc.strerror}); the binary exits on it") from exc
    ident = (key, path, st.st_mtime_ns, st.st_size)
    with _DB_PROBE_LOCK:   # one probe per new file version, not one per concurrent request
        cached = _DB_VERDICT.get(ident)
        if cached is not None and cached[0] and time.monotonic() - cached[1] >= _DB_REFUSAL_RETRY_S:
            del _DB_VERDICT[ident]   # a refusal old enough to be a transient fault: one ~11 ms probe per window says whether it still stands
        if ident not in _DB_VERDICT:
            recent = _DB_UNAVAILABLE.get(ident)
            if recent and time.monotonic() - recent[0] < _DB_UNAVAILABLE_S:   # a probe just hung or was killed: refuse without repeating it
                raise BinaryConfigError(f"{src}={path}: {recent[1]} — that probe was {time.monotonic() - recent[0]:.0f}s ago; not probed again for {_DB_UNAVAILABLE_S:.0f}s "
                                        "(this request spawned nothing)")
            if len(_DB_VERDICT) >= 64:
                _DB_VERDICT.clear()
            try:
                _DB_VERDICT[ident] = (_probe_db(key, path), time.monotonic())   # the binary's verdict, either way, is what gets cached (a refusal with its time)
                _DB_UNAVAILABLE.pop(ident, None)
            except _ProbeUnavailable as exc:   # a probe that judged nothing says nothing about the file: refuse THIS request; remember a hang or a kill briefly
                if exc.memo:
                    if len(_DB_UNAVAILABLE) >= 64:
                        _DB_UNAVAILABLE.clear()
                    _DB_UNAVAILABLE[ident] = (time.monotonic(), str(exc))
                raise BinaryConfigError(f"{src}={path}: {exc}") from exc
        verdict = _DB_VERDICT[ident][0]
    if verdict:
        raise BinaryConfigError(f"{src}={path}: {verdict}")


def _binary_config_doh() -> Optional[bool]:
    v = _binary_config("doh")
    return None if v is None else v.lower() in ("1", "t", "true")   # strconv.ParseBool's true spellings


def doh_effective(doh: Optional[bool]) -> bool:
    """Whether the binary will run with DoH for this request: the request's doh, else DNSGEEO_DOH when
    set, else the binary's own config file (run_dnsgeeo emits no --doh then, so that is what decides)."""
    if doh is not None:
        return doh
    if os.environ.get("DNSGEEO_DOH", "").strip():
        return env_bool("DNSGEEO_DOH")
    return bool(_binary_config_doh())


def check_doh_compatible(dns: Optional[str], doh: Optional[bool]) -> None:
    """Under DoH the binary accepts only https:// endpoints or the three IPs it can map; anything
    else makes it exit 2 on EVERY run (the composes set DNSGEEO_DOH=true, so a plain internal
    resolver as DNSGEEO_DEFAULT_DNS would fail every request while /health stayed green)."""
    if not dns:
        return
    if not doh_effective(doh):   # the binary's OTHER exit-2 rule: without --doh an https:// server is refused
        for entry in dns.split(","):
            if _norm_dns(entry).startswith("https://"):
                raise ValueError(f"dns server {entry.strip()!r} is a DoH URL: set doh=true (or DNSGEEO_DOH) to use it, or name a host:port resolver")
        return
    for entry in dns.split(","):
        e = _norm_dns(entry)
        if e and not e.startswith("https://") and e not in DOH_MAPPED:
            raise ValueError(f"dns server {entry.strip()!r} cannot be used with DoH: give an https:// DoH URL, or 8.8.8.8/8.8.4.4/9.9.9.9, or turn DoH off")


def check_dns_allowed(dns: Optional[str]) -> None:
    """Raise ValueError naming the first resolver a request asked for that is not on the allowlist."""
    if not dns:
        return
    allowed = allowed_dns()
    for entry in dns.split(","):
        if not entry.strip():   # a trailing comma: the binary's ParseServers skips empty entries too
            continue
        if _norm_dns(entry) not in allowed:
            raise ValueError(f"dns server {entry.strip()!r} is not allowed here (DNSGEEO_ALLOWED_DNS lists the resolvers a request may name)")


def env_bool(name: str, default: bool = False) -> bool:
    """ONE reading of a boolean knob for every consumer (the composes spell their flags "true", the
    supervisor's bool_or takes 1/true/yes/on): a spelling that turns the supervisor's gate on must
    turn the feature on too, or a replica waits for a signal load that can never come."""
    raw = os.environ.get(name, "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _default_city_db() -> str:
    return os.getenv("DNSGEEO_CITY_DB", "")


def _default_asn_db() -> str:
    return os.getenv("DNSGEEO_ASN_DB", "")


def _default_lolfsaas_db() -> str:
    return os.getenv("DNSGEEO_LOLFSAAS_DB", "")


def _existing_path(path: Optional[str]) -> str:
    """The server's own database path, or "" when nothing usable is there (geo enrichment is optional): a
    directory is dropped like a missing file — passed as a flag it exited the binary on every request."""
    if not path:
        return ""
    return path if os.path.isfile(path) else ""


def _default_dnsgeeo_bin() -> str:
    return os.getenv("DNSGEEO_BIN", "./bin/dnsgeeo")


def _default_whois_tool() -> str:
    return os.getenv("DNSGEEO_WHOIS_TOOL", "./tools/whois_rdap.py")


def _default_whois_python() -> str:
    return os.getenv("DNSGEEO_WHOIS_PYTHON", "python3")


class ResolveTimeout(RuntimeError):
    """The dnsgeeo binary exceeded DNSGEEO_RESOLVE_TIMEOUT_S; its whole process group was killed."""


_INFLIGHT: Dict[int, float] = {}
_INFLIGHT_LOCK = threading.Lock()


def oldest_inflight_age() -> float:
    """Seconds the longest-running binary invocation has been in flight (0 when idle). The
    liveness probe judges a WEDGE by this — a job still running well past resolve_timeout()
    means the timeout mechanism itself failed — never by whether a pool thread is free, which
    a merely saturated pool cannot offer either."""
    now = time.monotonic()
    with _INFLIGHT_LOCK:
        return max((now - t for t in _INFLIGHT.values()), default=0.0)


def _exec_binary(args: List[str], env: Dict[str, str], timeout: Optional[float] = None) -> bytes:
    """Run the dnsgeeo binary in its OWN process group with the resolve timeout: on expiry the
    whole group is killed — the binary's whois/RDAP helper children included, which a plain
    check_output timeout left orphaned and still working — and ResolveTimeout is raised."""
    key = threading.get_ident()
    with _INFLIGHT_LOCK:
        _INFLIGHT[key] = time.monotonic()
    try:
        proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            out, err = proc.communicate(timeout=timeout if timeout is not None else resolve_timeout())
            if err:   # the binary's (and its whois helper's) diagnostics used to reach the server log via an inherited stderr: keep that
                sys.stderr.write("[dnsgeeo] " + _redact(err.decode("utf-8", "replace").rstrip()[-4000:]).replace("\n", "\n[dnsgeeo] ") + "\n")
                sys.stderr.flush()
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                _, err = proc.communicate(timeout=10)   # drain what the binary said before it wedged: that is the diagnostic
            except subprocess.TimeoutExpired:   # a child in uninterruptible sleep (D state) survives SIGKILL: free THIS thread anyway
                err = b""
                sys.stderr.write(f"[dnsgeeo] pid {proc.pid} did not exit after SIGKILL (uninterruptible?); abandoning it\n"); sys.stderr.flush()
            if err:
                sys.stderr.write("[dnsgeeo] " + _redact(err.decode("utf-8", "replace").rstrip()[-4000:]).replace("\n", "\n[dnsgeeo] ") + "\n")
                sys.stderr.flush()
            raise ResolveTimeout(f"dnsgeeo did not finish within {timeout if timeout is not None else resolve_timeout()}s (try fewer domains, or raise DNSGEEO_RESOLVE_TIMEOUT_S)")
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, args, output=out, stderr=err)
        return out
    finally:
        with _INFLIGHT_LOCK:
            _INFLIGHT.pop(key, None)



_run_binary = _exec_binary   # the resolve path's name (tests stub it to keep the resolver off the network; the probe keeps the real one)

def resolve_timeout() -> int:
    """DNSGEEO_RESOLVE_TIMEOUT_S (default 120): the wall-clock cap on one dnsgeeo binary run.
    Without it a child wedged on a resolver or a whois server held its worker thread forever,
    and 40 of those left every sync endpoint hanging while /health still said ok."""
    raw = os.environ.get("DNSGEEO_RESOLVE_TIMEOUT_S", "").strip()
    try:
        return max(1, int(raw)) if raw else 120
    except ValueError:
        return 120


def dnsgeeo_args(
    domains: List[str],
    dns: Optional[str] = None,
    timeout_ms: Optional[int] = None,
    parallel: Optional[int] = None,
    prefer_ipv6: Optional[bool] = None,
    check_malicious: Optional[bool] = None,
    city_db: Optional[str] = None,
    asn_db: Optional[str] = None,
    whois: Optional[bool] = None,
    whois_tool: Optional[str] = None,
    whois_python: Optional[str] = None,
    whois_timeout_ms: Optional[int] = None,
    whois_cache_path: Optional[str] = None,
    whois_cache_ttl_hours: Optional[int] = None,
    whois_redis_url: Optional[str] = None,
    doh: Optional[bool] = None,
    signals: Optional[bool] = None,
) -> List[str]:
    """The binary's command line for one request — the ONE place a request option becomes a flag. Everything
    the config-file guard needs to know about the request is which keys arrive as flags (flagged_keys): the
    binary parses a config key only when no flag names it (applyConfigValues gates every key on setFlags),
    so a value it would never read must not be refused on its behalf."""
    args = [_default_dnsgeeo_bin(), "--list", ",".join(domains)]

    dns = effective_dns(dns)   # a request naming no resolver goes to DNSGEEO_DEFAULT_DNS when set
    if dns:
        args += ["--dns", dns]
    if timeout_ms is not None:
        args += ["--timeout-ms", str(timeout_ms)]
    if parallel is not None:
        args += ["--parallel", str(parallel)]
    if prefer_ipv6 is True:
        args += ["--prefer-ipv6=true"]
    elif prefer_ipv6 is False:
        args += ["--prefer-ipv6=false"]
    if check_malicious is True:
        args += ["--check-malicious"]
    elif check_malicious is False:
        args += ["--check-malicious=false"]
    # ALWAYS explicit: the binary takes its own default for these two from DNSGEEO_DOH/DNSGEEO_SIGNALS
    # (the literal "true"), so an omitted flag was the container-wide setting and a request's
    # explicit false could never win — under DoH, a caller's own --dns without a DoH mapping made
    # the binary exit 2 and the API answer 500. The env is read here with the one boolean rule.
    # ... but when NEITHER the request nor the environment says anything, no flag: the binary then
    # takes its own default, including one from its config file, which an explicit false would override.
    if doh is None and os.environ.get("DNSGEEO_DOH", "").strip():
        doh = env_bool("DNSGEEO_DOH")
    if doh is not None:
        args += ["--doh=true" if doh else "--doh=false"]

    if signals is None and os.environ.get("DNSGEEO_SIGNALS", "").strip():
        signals = env_bool("DNSGEEO_SIGNALS")
    if signals is not None:
        args += ["--signals=true" if signals else "--signals=false"]

    city_db = _existing_path(city_db or _default_city_db())
    asn_db = _existing_path(asn_db or _default_asn_db())
    if city_db:
        args += ["--city-db", city_db]
    if asn_db:
        args += ["--asn-db", asn_db]

    lolfsaas_db = _existing_path(_default_lolfsaas_db())
    if lolfsaas_db:
        args += ["--lolfsaas-db", lolfsaas_db]

    if whois is True:
        args += ["--whois"]
    elif whois is False:
        args += ["--whois=false"]
    if whois is not False:   # the binary's own default is whois ON: the helper's CONFIGURED paths must reach it on the default path too —
        # but only when something configured them (a request value or DNSGEEO_WHOIS_TOOL/PYTHON): an unconditional
        # default would override the path and interpreter the binary's own config file (written by install.sh) provides
        tool = whois_tool or os.environ.get("DNSGEEO_WHOIS_TOOL", "").strip()
        if tool:
            args += ["--whois-tool", tool]
        py = whois_python or os.environ.get("DNSGEEO_WHOIS_PYTHON", "").strip()
        if py:
            args += ["--whois-python", py]
        if whois_timeout_ms is not None:
            args += ["--whois-timeout-ms", str(whois_timeout_ms)]
    # ALWAYS the server's: an output= line in the config file sent the JSON to that file and nothing to stdout (a
    # permanent 500), and a db-update-hours= line ran the binary's own GeoLite2 auto-update inside a REQUEST (and exited
    # 1 without a MaxMind key) — the server's data refresh owns the databases. Both flags name the key, so the file's
    # value is never parsed for either
    args += ["--output=", "--db-update-hours", "0"]
    return args


def flagged_keys(args: List[str]) -> FrozenSet[str]:
    """The config keys the binary will NOT read for this command line: every --key or --key=value in it.
    The same spelling as config_loader.go's setFlags (the flag name IS the config key)."""
    return frozenset(a[2:].split("=", 1)[0] for a in args[1:] if a.startswith("--"))


#: What the binary puts in front of its WHOIS helper's own failure (internal/dnsgeeo/whois_tool.go,
#: dnsgeo.go): the helper's whole stderr, a path or a parse error. Any other `whois_error` is the
#: helper's word about one name, for the caller.
_HELPER_FAILURES = ("whois tool ", "invalid tool path", "invalid python path")


def _hide_helper_failure(results):
    """It can name the server's files and quote its settings, and it arrives inside a SUCCESSFUL
    reply: logged here, and the caller reads that the lookup failed."""
    seen = set()
    for row in results if isinstance(results, list) else ():
        text = row.get("whois_error") if isinstance(row, dict) else None
        if isinstance(text, str) and text.startswith(_HELPER_FAILURES):
            if text not in seen:
                seen.add(text)
                _log.error("%s", _redact(text))
            row["whois_error"] = "whois lookup failed; see the server log"
    return results


def run_dnsgeeo(
    domains: List[str],
    dns: Optional[str] = None,
    timeout_ms: Optional[int] = None,
    parallel: Optional[int] = None,
    prefer_ipv6: Optional[bool] = None,
    check_malicious: Optional[bool] = None,
    city_db: Optional[str] = None,
    asn_db: Optional[str] = None,
    whois: Optional[bool] = None,
    whois_tool: Optional[str] = None,
    whois_python: Optional[str] = None,
    whois_timeout_ms: Optional[int] = None,
    whois_cache_path: Optional[str] = None,
    whois_cache_ttl_hours: Optional[int] = None,
    whois_redis_url: Optional[str] = None,
    whois_refresh: Optional[bool] = None,
    doh: Optional[bool] = None,
    signals: Optional[bool] = None,
) -> List[Dict[str, Any]]:
    if not domains:
        raise ValueError("domains list is empty")

    args = dnsgeeo_args(domains, dns=dns, timeout_ms=timeout_ms, parallel=parallel, prefer_ipv6=prefer_ipv6, check_malicious=check_malicious, city_db=city_db, asn_db=asn_db, whois=whois, whois_tool=whois_tool, whois_python=whois_python, whois_timeout_ms=whois_timeout_ms, whois_cache_path=whois_cache_path, whois_cache_ttl_hours=whois_cache_ttl_hours, whois_redis_url=whois_redis_url, doh=doh, signals=signals)

    env = os.environ.copy()
    # Read by whois_rdap.py. Set either way: only a caller who asks forces a lookup.
    env["DNSGEEO_WHOIS_REFRESH"] = "1" if whois_refresh is True else "0"
    if whois_cache_path:
        env["DNSGEEO_WHOIS_CACHE_PATH"] = whois_cache_path
    if whois_cache_ttl_hours is not None:
        env["DNSGEEO_WHOIS_CACHE_TTL_HOURS"] = str(whois_cache_ttl_hours)
    if whois_redis_url:
        env["DNSGEEO_WHOIS_REDIS_URL"] = whois_redis_url

    try:
        output = _run_binary(args, env)
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="replace") if exc.stderr else ""
        raise RuntimeError(f"dnsgeeo failed: {_redact(stderr.strip() or str(exc))}") from exc

    try:
        results = json.loads(output.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError("dnsgeeo returned invalid JSON") from exc
    return _hide_helper_failure(results)


def psl_args(
    pretty: bool = False,
    whois_tool: Optional[str] = None,
    whois_python: Optional[str] = None,
    whois_timeout_ms: Optional[int] = None,
) -> List[str]:
    args = [_default_dnsgeeo_bin(), "--psl-private-list", "--output="]   # --output=: stdout, whatever the config file says (see dnsgeeo_args)
    if pretty:
        args.append("--pretty")
    tool = whois_tool or os.environ.get("DNSGEEO_WHOIS_TOOL", "").strip()   # the same configured helper as run_dnsgeeo: without it the binary auto-detects ./tools/whois_rdap.py relative to its cwd, or exits 2
    if tool:
        args += ["--whois-tool", tool]
    py = whois_python or os.environ.get("DNSGEEO_WHOIS_PYTHON", "").strip()
    if py:
        args += ["--whois-python", py]
    if whois_timeout_ms is not None:
        args += ["--whois-timeout-ms", str(whois_timeout_ms)]
    return args


def run_dnsgeeo_psl_private_list(
    pretty: bool = False,
    whois_tool: Optional[str] = None,
    whois_python: Optional[str] = None,
    whois_timeout_ms: Optional[int] = None,
) -> List[Dict[str, Any]]:
    args = psl_args(pretty=pretty, whois_tool=whois_tool, whois_python=whois_python, whois_timeout_ms=whois_timeout_ms)
    try:
        output = _run_binary(args, os.environ.copy())
    except ResolveTimeout as exc:   # the resolve message's 'try fewer domains' is caller-fault vocabulary; this call takes no domains — a stall here is the server's
        sys.stderr.write(f"[dnsgeeo] psl-private-list: {exc}\n"); sys.stderr.flush()
        raise ResolveTimeout(f"dnsgeeo --psl-private-list did not finish within {resolve_timeout()}s (a server-side stall, logged; raise DNSGEEO_RESOLVE_TIMEOUT_S if the list is that slow to build)") from None
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="replace") if exc.stderr else ""
        raise RuntimeError(f"dnsgeeo failed: {_redact(stderr.strip() or str(exc))}") from exc

    try:
        return json.loads(output.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise RuntimeError("dnsgeeo returned invalid JSON") from exc


MAX_BODY_BYTES = 1 << 20      # a request body is buffered and parsed BEFORE any bound can run: cap it first


class BodyCap:
    """ASGI wrapper for BOTH unauthenticated ports (the REST app and the MCP app): refuse a body over
    `cap` before it is buffered — by Content-Length when declared, else by counting the chunks as they
    arrive. An overflow mid-stream is answered 413 by this wrapper: the framework's own answer to the
    aborted read (FastAPI's 400 'error parsing the body') would send a client splitting on 413 into an
    endless retry of the same body."""

    def __init__(self, inner, cap: int = MAX_BODY_BYTES) -> None:
        self.inner, self.cap = inner, cap

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        for k, v in scope.get("headers") or []:
            if k == b"content-length" and v.isdigit() and int(v) > self.cap:
                return await self._reject(send)
        state = {"seen": 0, "over": False, "done": False, "inner_started": False, "answered": False}

        async def counting_receive():
            if state["over"]:
                return {"type": "http.disconnect"}
            if state["done"]:
                # the body has been handed over: from here the app is LISTENING for the client going away
                # (Starlette's streaming responses await receive() beside the response task and cancel it on a
                # disconnect), and a real server blocks that call until the client really leaves. Answering it
                # with an immediate disconnect cancelled every MCP response after its headers (an SSE body of
                # zero bytes): the real receive is what must answer it
                return await receive()
            # the body is ASSEMBLED here (at most `cap` bytes) and handed to the app in ONE message once complete:
            # forwarding chunks as they arrived let the app parse a prefix that happened to be complete JSON (or,
            # with a trailing sentinel, a UTF-16 body whose last code unit the sentinel completed) and run the
            # resolver before the 413. An overflowed body is replaced by a single NUL byte — valid UTF-8 (FastMCP
            # decodes before it parses; a 0xFF crashed its session) but half a UTF-16 unit and no JSON in any
            # encoding — so the handler never runs and the app's parse error is replaced by the 413 below. Not an
            # exception: one raised here unwound through FastMCP's task groups as ~54 lines of traceback per request
            parts = []
            while True:
                msg = await receive()
                if msg["type"] != "http.request":
                    return msg
                parts.append(msg.get("body", b""))
                state["seen"] += len(parts[-1])
                if state["seen"] > self.cap:
                    state["over"] = True
                    return {"type": "http.request", "body": b"\x00", "more_body": False}
                if not msg.get("more_body", False):
                    state["done"] = True
                    return {"type": "http.request", "body": b"".join(parts), "more_body": False}

        async def guarded_send(msg):
            if state["over"] and not state["inner_started"]:
                if not state["answered"]:   # the app's own answer to the aborted read is replaced by the 413
                    state["answered"] = True
                    await self._reject(send)
                return
            if msg["type"] == "http.response.start":
                state["inner_started"] = True
            await send(msg)
        try:
            await self.inner(scope, counting_receive, guarded_send)
        except Exception:
            if not (state["over"] and not state["inner_started"]):
                raise
            # the app raised on the sentinel instead of answering: the refusal is still ours to send, once
        if state["over"] and not state["inner_started"] and not state["answered"]:   # the app answered nothing at all
            state["answered"] = True
            await self._reject(send)

    async def _reject(self, send):
        body = b'{"detail":"request body too large"}'
        await send({"type": "http.response.start", "status": 413, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


_BodyCap = BodyCap
