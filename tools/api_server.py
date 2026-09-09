import os
from typing import Any, Dict, List, Optional

import logging

from fastapi import FastAPI, HTTPException, Response

_log = logging.getLogger("dnsgeeo.api")
from pydantic import BaseModel, Field

try:
    from tools import server_common
    from tools.server_common import ResolveTimeout, check_dns_allowed, effective_dns, run_dnsgeeo, run_dnsgeeo_psl_private_list
except ImportError:
    import server_common
    from server_common import ResolveTimeout, check_dns_allowed, effective_dns, run_dnsgeeo, run_dnsgeeo_psl_private_list


MAX_DOMAINS = 5000            # the whole list is one --list argument: Linux caps a single argv string at 128 KiB
MAX_DOMAINS_CHARS = 100_000   # (a caller would otherwise get a bare 500 for an oversized batch)


class ResolveRequest(BaseModel):
    domains: List[str] = Field(..., min_length=1, max_length=MAX_DOMAINS)   # the list becomes ONE argv element (see MAX_DOMAINS_CHARS)
    dns: Optional[str] = None
    timeout_ms: Optional[int] = None
    parallel: Optional[int] = None
    prefer_ipv6: Optional[bool] = None
    check_malicious: Optional[bool] = None
    city_db: Optional[str] = None
    asn_db: Optional[str] = None
    whois: Optional[bool] = None
    whois_timeout_ms: Optional[int] = None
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
    if sum(len(d) for d in req.domains) + len(req.domains) > MAX_DOMAINS_CHARS:
        raise HTTPException(status_code=413, detail=f"domains list too large: at most {MAX_DOMAINS} names / {MAX_DOMAINS_CHARS} characters per request")
    try:
        check_dns_allowed(req.dns)   # an https:// URL or host:port here is an outbound request FROM this server: allowlisted only
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        check_dns_allowed(effective_dns(req.dns))   # the SERVER default must pass the same list, or the operator's restriction is only nominal
    except ValueError as exc:
        _log.error("DNSGEEO_DEFAULT_DNS is not on the allowlist: %s", exc)
        raise HTTPException(status_code=500, detail="server misconfigured: the default resolver is not on the allowlist (see the server log)") from exc
    try:
        results = run_dnsgeeo(
            domains=req.domains,
            dns=req.dns,
            timeout_ms=req.timeout_ms,
            parallel=req.parallel,
            prefer_ipv6=req.prefer_ipv6,
            check_malicious=req.check_malicious,
            city_db=req.city_db,
            asn_db=req.asn_db,
            whois=req.whois,
            whois_timeout_ms=req.whois_timeout_ms,
            doh=req.doh,
            signals=req.signals,
        )
    except ResolveTimeout as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    except Exception as exc:
        _log.error("resolve failed: %s", exc)   # the detail (the binary's stderr) stays in the server log: it can name internal hosts
        raise HTTPException(status_code=500, detail="dnsgeeo failed; see the server log") from exc

    return {"results": results}


@app.get("/psl-private-list")
def psl_private_list() -> Dict[str, Any]:
    try:
        entries = run_dnsgeeo_psl_private_list()
    except ResolveTimeout as exc:
        raise HTTPException(status_code=504, detail=str(exc)) from exc
    except Exception as exc:
        _log.error("psl-private-list failed: %s", exc)
        raise HTTPException(status_code=500, detail="dnsgeeo failed; see the server log") from exc
    return {"results": entries}


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("DNSGEEO_API_HOST", "0.0.0.0")
    port = int(os.getenv("DNSGEEO_API_PORT", "8080"))
    uvicorn.run("api_server:app", host=host, port=port, reload=False)
