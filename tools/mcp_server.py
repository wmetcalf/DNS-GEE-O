import functools
import logging
import os
from typing import Any, Dict, List, Optional

import anyio.to_thread
from fastmcp import FastMCP

try:
    from tools.server_common import (
    BinaryConfigError,
    BodyCap,
    MAX_BODY_BYTES,
    ResolveTimeout,
    accept_batch,
    check_binary_config,
    check_dns_allowed,
    check_doh_compatible,
    dnsgeeo_args,
    effective_dns,
    flagged_keys,
    normalize_dns,
    refused_rows,
    psl_args,
    run_dnsgeeo,
    run_dnsgeeo_psl_private_list,
)
except ImportError:
    from server_common import (
        BinaryConfigError,
        BodyCap,
        MAX_BODY_BYTES,
        ResolveTimeout,
        accept_batch,
        check_binary_config,
        check_dns_allowed,
        check_doh_compatible,
        dnsgeeo_args,
        effective_dns,
        flagged_keys,
        normalize_dns,
        refused_rows,
        psl_args,
        run_dnsgeeo,
        run_dnsgeeo_psl_private_list,
    )


# STATELESS streamable HTTP: a session bound to one replica cannot be balanced (the lb's ip_hash
# collapsed every client behind one NAT onto one replica; least_conn broke every second request
# with 404). A tool server needs no server-initiated traffic, so every request stands alone and
# any replica can answer it. Clients that send an mcp-session-id are accepted; none is issued.
_log = logging.getLogger("dnsgeeo.mcp")


class _RefusalIsNotATraceback(logging.Filter):
    """fastmcp logs every exception a tool raises with a full traceback. A ValueError here is this server's
    refusal of the CALLER's input, answered to the caller by name — the same input on /resolve is a 400 and
    zero log lines (measured: 37 lines per refused call on the unauthenticated MCP port, naming this file's
    paths). Anything that is not a ValueError keeps its traceback."""

    def filter(self, record: logging.LogRecord) -> bool:
        return not (record.exc_info and isinstance(record.exc_info[1], ValueError))


logging.getLogger("fastmcp.tools.tool_manager").addFilter(_RefusalIsNotATraceback())


def _failed(exc: Exception) -> str:
    """The binary's stderr (or its argv, when it wrote nothing) stays in the server log — it can name
    internal hosts, resolver IPs and paths — exactly as /resolve hides it; the caller on this
    unauthenticated port gets the same generic text."""
    _log.error("dnsgeeo failed: %s", exc)
    return "dnsgeeo failed; see the server log"


app = FastMCP("DNS-GEE-O MCP")   # stateless_http is passed to run() below: the constructor form is deprecated in fastmcp 2.14


def _tool(fn):
    """Register `fn`, which waits for the binary, to run on a worker thread: fastmcp runs a plain
    function on the event loop, where one resolve held up every other client of this port."""
    @functools.wraps(fn)
    async def on_a_thread(*args, **kwargs):
        return await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs))
    app.tool()(on_a_thread)
    return fn


@_tool
def dnsgeeo_resolve(
    domains: List[str],
    dns: Optional[str] = None,
    timeout_ms: Optional[int] = None,
    parallel: Optional[int] = None,
    prefer_ipv6: Optional[bool] = None,
    check_malicious: Optional[bool] = None,
    city_db: Optional[str] = None,
    asn_db: Optional[str] = None,
    whois: Optional[bool] = None,
    whois_timeout_ms: Optional[int] = None,
    whois_refresh: Optional[bool] = None,
    doh: Optional[bool] = None,
    signals: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Resolve domains to IPs with GeoIP and WHOIS enrichment.

    Returns results with IPs, GeoIP data, ASN info, and WHOIS details including:
    - psl_is_private: True if domain uses a private PSL suffix (e.g., github.io, herokuapp.com)
    - psl_private_owner: Owner of the private suffix (e.g., "GitHub Inc.")
    - psl_private_suffix: The private suffix itself (e.g., "github.io")
    - psl_public_suffix: Public TLD suffix (e.g., "com", "org", "io")
    - is_afraid_hosted: True if hosted on afraid.org free DNS
    - is_afraid_public_reg: True if domain is under an afraid.org public registration domain
    - ddns_providers: List of detected dynamic DNS providers
    - ddns_provider_by_suffix: Provider detected by domain suffix
    - ddns_providers_by_ns: Providers detected by nameservers

    Args:
        domains: List of domain names or IP addresses to resolve
        dns: Comma-separated DNS servers (default: the server's DNSGEEO_DEFAULT_DNS, else the resolver the server's own config file names, else "8.8.8.8:53,8.8.4.4:53"); only resolvers on the server's allowlist are accepted — 8.8.8.8, 8.8.4.4, 9.9.9.9 and their DoH endpoints, or exactly what DNSGEEO_ALLOWED_DNS lists in their place
        timeout_ms: Per-host lookup timeout in milliseconds, retry included (default: 2000)
        parallel: Max concurrent lookups (default: 64)
        prefer_ipv6: Include AAAA records (default: true)
        check_malicious: Check against Quad9 threat intel (default: the binary's default, true)
        city_db: not settable per call (server-configured via DNSGEEO_CITY_DB; a value is rejected)
        asn_db: not settable per call (server-configured via DNSGEEO_ASN_DB; a value is rejected)
        whois: Enable WHOIS/RDAP lookup (default: the binary's default, true; DNSGEEO_WHOIS_TOOL/DNSGEEO_WHOIS_PYTHON are honoured either way)
        whois_timeout_ms: WHOIS timeout in milliseconds (default: the binary's default, 20000)
        whois_refresh: Look WHOIS/RDAP up again although an answer is saved (default: false).
            Limited; whois_fetched_at dates the answer, and whois_refresh_error says why
            it is still the saved one
        doh: Use DNS over HTTPS for all queries (default: DNSGEEO_DOH when set, else the binary's own default)
        signals: Enable Redis-backed domain signal lookups (default: DNSGEEO_SIGNALS when set, else the binary's own default)

    Returns:
        Dictionary with "results" key containing list of enriched domain data
    """
    if city_db or asn_db:   # a caller-supplied path was a filesystem-existence oracle (see api_server)
        raise ValueError("city_db/asn_db are server-configured; they cannot be set per call")
    domains, refused = accept_batch(domains)   # the names as the binary splits them, judged one by one; a batch with no name is the caller's error
    dns = normalize_dns(dns)   # "" and whitespace mean the default, exactly as run_dnsgeeo reads them
    opts = dict(dns=dns, timeout_ms=timeout_ms, parallel=parallel, prefer_ipv6=prefer_ipv6, check_malicious=check_malicious, city_db=city_db,
                asn_db=asn_db, whois=whois, whois_timeout_ms=whois_timeout_ms, doh=doh, signals=signals)
    try:
        # ALWAYS: a config file the binary refuses is the server's fault, said generically, before any guard or spawn —
        # judged for THIS call's command line (a key its flags name is one the binary never parses)
        check_binary_config(flagged_keys(dnsgeeo_args(domains, **opts)))
        check_dns_allowed(dns)   # an https:// URL or host:port is an outbound request FROM this server: allowlisted only
        check_doh_compatible(dns, doh)
    except BinaryConfigError as exc:   # the binary's config file is one it refuses: the server's fault, said generically to the caller
        _log.error("%s", exc)
        raise ValueError("server misconfigured: the binary's configuration is invalid (see the server log)") from None
    if dns is None:   # the same guarantee as the REST path: the server default must be allowed and usable under the doh this call runs with
        try:
            check_dns_allowed(effective_dns(None))
        except BinaryConfigError as exc:
            _log.error("%s", exc)
            raise ValueError("server misconfigured: the binary's configuration is invalid (see the server log)") from None
        except ValueError as exc:   # an OFF-ALLOWLIST default is the server's fault whatever doh the caller chose: logged by name, never blamed on the caller's doh
            _log.error("DNSGEEO_DEFAULT_DNS is unusable: %s", exc)
            raise ValueError("server misconfigured: the default resolver is not usable (see the server log)") from None
        try:
            check_doh_compatible(effective_dns(None), doh)
        except BinaryConfigError as exc:
            _log.error("%s", exc)
            raise ValueError("server misconfigured: the binary's configuration is invalid (see the server log)") from None
        except ValueError as exc:
            if doh is None:
                # the detail names the SERVER's own resolver (DNSGEEO_DEFAULT_DNS or the config file's dns=): it stays in the log, as /resolve keeps it
                _log.error("DNSGEEO_DEFAULT_DNS is unusable: %s", exc)
                raise ValueError("server misconfigured: the default resolver is not usable (see the server log)") from None
            # the CALLER's doh against the server default: the caller's error, named to the caller (the resolver itself is not)
            raise ValueError(f"doh={str(doh).lower()} cannot be used with the server's default resolver: turn it {'off' if doh else 'on'} or name an allowed resolver in dns") from None
    try:
        results = run_dnsgeeo(domains=domains, whois_refresh=whois_refresh, **opts)
    except ResolveTimeout as exc:   # the cap and its remedies are the caller's to read, as the REST 504 gives them
        raise ValueError(str(exc)) from None
    except Exception as exc:  # noqa: BLE001 — an OSError from spawning the binary (a missing DNSGEEO_BIN) named the server's path to the caller
        raise ValueError(_failed(exc)) from None
    return {"results": (results or []) + refused_rows(refused)}


@_tool
def dnsgeeo_psl_private_list() -> Dict[str, Any]:
    """
    Get the list of all private Public Suffix List (PSL) entries.

    Returns all private suffixes from the PSL with their owners. Private suffixes
    are used by hosting providers, dynamic DNS services, and platforms to delegate
    subdomains (e.g., github.io, herokuapp.com, duckdns.org).

    Returns:
        Dictionary with "results" key containing list of {suffix, owner} entries
    """
    try:
        check_binary_config(flagged_keys(psl_args()))   # the same up-front refusal as the resolve tool, for this command line
    except BinaryConfigError as exc:
        _log.error("%s", exc)
        raise ValueError("server misconfigured: the binary's configuration is invalid (see the server log)") from None
    try:
        entries = run_dnsgeeo_psl_private_list()
    except ResolveTimeout as exc:   # the cap and its remedies, as the REST 504 gives them
        raise ValueError(str(exc)) from None
    except Exception as exc:  # noqa: BLE001 — an OSError from spawning the binary (a missing DNSGEEO_BIN) named the server's path to the caller
        raise ValueError(_failed(exc)) from None
    return {"results": entries}


class PostOnly:
    """405 for anything but a POST, as the MCP transport allows. A GET opened a stream this stateless
    server never sends anything on, and uvicorn waits for it: one idle client held every stop for
    the whole of DNSGEEO_STOP_GRACE_S."""

    def __init__(self, inner) -> None:
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] == "POST":
            return await self.inner(scope, receive, send)
        await send({"type": "http.response.start", "status": 405,
                    "headers": [(b"allow", b"POST"), (b"content-length", b"0")]})
        await send({"type": "http.response.body", "body": b""})


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=os.getenv("DNSGEEO_MCP_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.getenv("DNSGEEO_MCP_PORT", "9090")))
    args = parser.parse_args()
    # STATELESS is what lets the -lb stack balance the MCP upstream by load (tools/nginx-lb.conf):
    # keep this argument with the transport, the supported spelling (fastmcp >= 2.14 deprecates it on
    # the constructor, where a silent drop would make the server stateful again and 404 every second request)
    # The same body cap as the REST port: FastMCP buffers and json-parses the whole JSON-RPC body before
    # any tool guard runs, and the stock compose publishes this port with nothing in front of it
    import uvicorn
    uvicorn.run(BodyCap(PostOnly(app.http_app(stateless_http=True)), MAX_BODY_BYTES), host=args.host, port=args.port)
