import asyncio
import os
from typing import Any, Dict, List, Optional

import anyio
from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

try:
    from tools.server_common import run_dnsgeeo, run_dnsgeeo_psl_private_list
except ImportError:
    from server_common import run_dnsgeeo, run_dnsgeeo_psl_private_list


class ResolveRequest(BaseModel):
    domains: List[str] = Field(..., min_length=1)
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
    """Liveness that touches what actually serves users: the worker-thread pool the sync
    endpoints run on. A trivial job must get a thread within DNSGEEO_HEALTH_DEEP_WAIT_S
    (default 15; the resolve timeout frees a slot every few seconds under mere load), else
    the pool is wedged and this answers 503 — the signal serve_all.sh's probe restarts on."""
    raw = os.environ.get("DNSGEEO_HEALTH_DEEP_WAIT_S", "").strip()
    try:
        wait = max(1, int(raw)) if raw else 15
    except ValueError:
        wait = 15
    try:
        await asyncio.wait_for(anyio.to_thread.run_sync(lambda: True), timeout=wait)
    except asyncio.TimeoutError:
        response.status_code = 503
        return {"status": "wedged", "detail": f"no worker thread within {wait}s"}
    return {"status": "ok"}


@app.post("/resolve")
def resolve(req: ResolveRequest) -> Dict[str, Any]:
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
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    return {"results": results}


@app.get("/psl-private-list")
def psl_private_list() -> Dict[str, Any]:
    try:
        entries = run_dnsgeeo_psl_private_list()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"results": entries}


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("DNSGEEO_API_HOST", "0.0.0.0")
    port = int(os.getenv("DNSGEEO_API_PORT", "8080"))
    uvicorn.run("api_server:app", host=host, port=port, reload=False)
