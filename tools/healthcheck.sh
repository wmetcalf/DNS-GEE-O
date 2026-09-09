#!/bin/sh
# docker's healthcheck (both composes): the API at the address it bound, derived exactly as the
# supervisor's own probe derives it (probe_host.sh) — a fixed 127.0.0.1:8080 reported an API
# bound elsewhere as unhealthy forever.
. "$(dirname "$0")/probe_host.sh"
# ProxyHandler({}): never through HTTP_PROXY/http_proxy (set for the downloads in proxied deployments) —
# a loopback probe routed to a proxy that refuses it reported a healthy API as dead
PY="${DNSGEEO_PYTHON:-}"; [ -n "$PY" ] || { command -v python >/dev/null 2>&1 && PY=python || PY=python3; }   # the interpreter exactly as serve_all.sh picks it: a python3-only host was unhealthy forever (exit 127)
exec "$PY" -c "import urllib.request; urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://$(probe_host "${DNSGEEO_API_HOST:-0.0.0.0}"):${DNSGEEO_API_PORT:-8080}/health', timeout=3)"
