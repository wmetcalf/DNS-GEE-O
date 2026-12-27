import os
from typing import Any, Dict, List, Optional

import logging

from fastapi import FastAPI, HTTPException, Response

_log = logging.getLogger("dnsgeeo.api")
from pydantic import BaseModel, Field

try:
    from tools import server_common
    from tools.server_common import (
    BadDomain,
    BinaryConfigError,
    BodyCap,
    EmptyBatch,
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
    import server_common
    from server_common import (
        BadDomain,
        BinaryConfigError,
        BodyCap,
        EmptyBatch,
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


MAX_DOMAINS = 5000            # (server_common.accept_batch holds the byte bound: the list is one --list argument)
_BodyCap = BodyCap            # the cap lives in server_common (the MCP port wears the same one)


class ResolveRequest(BaseModel):
    domains: List[str] = Field(..., min_length=1, max_length=MAX_DOMAINS)   # the list becomes ONE argv element (see MAX_DOMAINS_BYTES)
    dns: Optional[str] = None
    timeout_ms: Optional[int] = None
    parallel: Optional[int] = None
    prefer_ipv6: Optional[bool] = None
    check_malicious: Optional[bool] = None
    city_db: Optional[str] = None
    asn_db: Optional[str] = None
    whois: Optional[bool] = None
    whois_timeout_ms: Optional[int] = None
    whois_refresh: Optional[bool] = None
    doh: Optional[bool] = None
    signals: Optional[bool] = None


app = FastAPI(title="DNS-GEE-O API", version="1.0.0")


@app.get("/health")
async def health() -> Dict[str, Any]:
    # async on purpose: a sync `def` runs in the shared worker-thread pool that /resolve
    # occupies while it blocks in the dnsgeeo binary, so under a burst of resolves the
    # probe would time out and measure LOAD, not liveness — and serve_all.sh restarts the
    # container on three failed probes. On the event loop it answers whatever the pool is doing.
    return {"status": "ok"}


@app.get("/health/deep")
async def health_deep(response: Response) -> Dict[str, Any]:
    """Liveness that tells a WEDGE from mere load. Every binary run is capped at
    DNSGEEO_RESOLVE_TIMEOUT_S and killed as a process group on expiry, so a job still in flight
    DNSGEEO_HEALTH_WEDGE_GRACE_S (default 30) beyond that cap means the mechanism that frees
    worker threads has failed — that, and only that, is 503. A saturated pool whose jobs are
    all younger than the cap is healthy and answers 200 with the counts. (Waiting for a free
    pool thread here could not make that distinction: anyio's limiter is FIFO and a legal job
    holds a slot for the whole cap.)"""
    raw = os.environ.get("DNSGEEO_HEALTH_WEDGE_GRACE_S", "").strip()
    try:
        grace = max(0, int(raw)) if raw else 30
    except ValueError:
        grace = 30
    age = server_common.oldest_inflight_age()
    limit = server_common.resolve_timeout() + grace
    body: Dict[str, Any] = {"status": "ok", "oldest_inflight_s": round(age, 1), "wedge_after_s": limit}
    if age > limit:
        response.status_code = 503
        body["status"] = "wedged"
        body["detail"] = f"a resolve has been in flight {age:.0f}s, past its {server_common.resolve_timeout()}s timeout"
    return body


@app.post("/resolve")
def resolve(req: ResolveRequest) -> Dict[str, Any]:
    if req.city_db or req.asn_db:
        # server-configured only (DNSGEEO_CITY_DB / DNSGEEO_ASN_DB): a caller-supplied path was a
        # filesystem-existence oracle (an existing file -> the binary's DB error -> 500; a missing one -> 200)
        raise HTTPException(status_code=400, detail="city_db/asn_db are server-configured; they cannot be set per request")
    try:
        domains, refused = accept_batch(req.domains)   # the names as the binary splits them, judged one by one; the bounds in BYTES, as execve counts them
    except (EmptyBatch, BadDomain) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    dns = normalize_dns(req.dns)   # "" and whitespace mean the default, exactly as run_dnsgeeo reads them
    opts = dict(dns=dns, timeout_ms=req.timeout_ms, parallel=req.parallel, prefer_ipv6=req.prefer_ipv6, check_malicious=req.check_malicious,
                city_db=req.city_db, asn_db=req.asn_db, whois=req.whois, whois_timeout_ms=req.whois_timeout_ms, doh=req.doh, signals=req.signals)
    try:
        # ALWAYS, not only when a guard happens to read the file: a config the binary refuses is the server's fault, said so —
        # judged for THIS request's command line (a key its flags name is one the binary never parses)
        check_binary_config(flagged_keys(dnsgeeo_args(domains, **opts)))
        check_dns_allowed(dns)   # an https:// URL or host:port here is an outbound request FROM this server: allowlisted only
        check_doh_compatible(dns, req.doh)
    except BinaryConfigError as exc:   # the guards read the binary's config file: one it refuses is the SERVER's fault, never the caller's
        _log.error("%s", exc)
        raise HTTPException(status_code=500, detail="server misconfigured: the binary's configuration is invalid (see the server log)") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if dns is None:
        try:
            check_dns_allowed(effective_dns(None))   # the SERVER default must pass the same list, or the operator's restriction is only nominal
        except BinaryConfigError as exc:
            _log.error("%s", exc)
            raise HTTPException(status_code=500, detail="server misconfigured: the binary's configuration is invalid (see the server log)") from exc
        except ValueError as exc:   # an OFF-ALLOWLIST default is the server's fault whatever doh the caller chose: logged by name, never blamed on the caller's doh
            _log.error("DNSGEEO_DEFAULT_DNS is unusable: %s", exc)
            raise HTTPException(status_code=500, detail="server misconfigured: the default resolver is not usable (see the server log)") from exc
        try:
            check_doh_compatible(effective_dns(None), req.doh)   # ... and be usable under the doh THIS request runs with (the caller's, else the server's)
        except BinaryConfigError as exc:
            _log.error("%s", exc)
            raise HTTPException(status_code=500, detail="server misconfigured: the binary's configuration is invalid (see the server log)") from exc
        except ValueError as exc:
            if req.doh is None:   # the server's own setting cannot use the server's own default: a misconfiguration, logged by name
                _log.error("DNSGEEO_DEFAULT_DNS is unusable: %s", exc)
                raise HTTPException(status_code=500, detail="server misconfigured: the default resolver is not usable (see the server log)") from exc
            # the CALLER's doh against the server default: a client-side choice, answered 400 — not a misconfiguration and not an error log
            # per request; and a default the server's setting could not use IS usable under a doh the caller chose (an https:// default with doh=true)
            raise HTTPException(status_code=400, detail=f"doh={str(req.doh).lower()} cannot be used with the server's default resolver: turn it {'off' if req.doh else 'on'} or name an allowed resolver in dns") from exc
    try:
        results = run_dnsgeeo(domains=domains, whois_refresh=req.whois_refresh, **opts)
    except ResolveTimeout as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    except Exception as exc:
        _log.error("resolve failed: %s", exc)   # the detail (the binary's stderr) stays in the server log: it can name internal hosts
        raise HTTPException(status_code=500, detail="dnsgeeo failed; see the server log") from exc

    return {"results": (results or []) + refused_rows(refused)}


@app.get("/psl-private-list")
def psl_private_list() -> Dict[str, Any]:
    try:
        check_binary_config(flagged_keys(psl_args()))   # the same up-front refusal as /resolve, for this command line
    except BinaryConfigError as exc:
        _log.error("%s", exc)
        raise HTTPException(status_code=500, detail="server misconfigured: the binary's configuration is invalid (see the server log)") from exc
    try:
        entries = run_dnsgeeo_psl_private_list()
    except ResolveTimeout as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    except Exception as exc:
        _log.error("psl-private-list failed: %s", exc)
        raise HTTPException(status_code=500, detail="dnsgeeo failed; see the server log") from exc
    return {"results": entries}


_inner_app = app
app = _BodyCap(_inner_app, MAX_BODY_BYTES)   # what uvicorn serves; the routes above were registered on _inner_app


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("DNSGEEO_API_HOST", "0.0.0.0")
    port = int(os.getenv("DNSGEEO_API_PORT", "8080"))
    uvicorn.run(app, host=host, port=port)   # the object: an import string breaks `python -m tools.api_server` (README's local run), where api_server is not top-level
