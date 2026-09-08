#!/bin/sh
set -eu

API_HOST="${DNSGEEO_API_HOST:-0.0.0.0}"
API_PORT="${DNSGEEO_API_PORT:-8080}"
MCP_HOST="${DNSGEEO_MCP_HOST:-0.0.0.0}"
MCP_PORT="${DNSGEEO_MCP_PORT:-9090}"
# DNSGEEO_MCP: 1/true/yes/on enable (the default); anything else disables — the compose uses
# "true" for its other flags, so "true" must mean on here too.
case "$(echo "${DNSGEEO_MCP:-1}" | tr 'A-Z' 'a-z')" in 1|true|yes|on) MCP_ENABLED=1 ;; *) MCP_ENABLED=0 ;; esac
DATA_REFRESH_HOURS="${DNSGEEO_DATA_REFRESH_HOURS:-24}"
GEOIP_SEED_DIR="${DNSGEEO_GEOIP_SEED_DIR:-/geoip}"

# The GeoIP databases are licensed (MaxMind) and never baked into the image. They arrive either
# by the read-only seed mount (docker-compose mounts ./data at /geoip:ro) — copied into /app/data
# here, so the container never writes into the host's checkout — or by the auto-download when
# MAXMIND_LICENSE_KEY is set (data_refresh.py runs it below).
seed_db() {
  # $1 = seed file name in the mount, $2 = the destination the API reads (DNSGEEO_*_DB).
  # The seed wins only when the destination is missing or OLDER than the seed: a database the
  # background refresh downloaded last night must not be replaced by a stale seed at restart.
  [ -n "$2" ] || return 0
  [ -f "$GEOIP_SEED_DIR/$1" ] || return 0
  if [ -f "$2" ] && [ ! "$GEOIP_SEED_DIR/$1" -nt "$2" ]; then
    return 0
  fi
  if cmp -s "$GEOIP_SEED_DIR/$1" "$2" 2>/dev/null; then
    return 0
  fi
  mkdir -p "$(dirname "$2")"
  if cp -p "$GEOIP_SEED_DIR/$1" "$2.tmp" && mv -f "$2.tmp" "$2"; then
    echo "seeded $2 from $GEOIP_SEED_DIR/$1" >&2
  else
    rm -f "$2.tmp"
    echo "warning: could not seed $2 from $GEOIP_SEED_DIR/$1 (is $(dirname "$2") writable?)" >&2
  fi
}
seed_db GeoLite2-City.mmdb "${DNSGEEO_CITY_DB:-}"
seed_db GeoLite2-ASN.mmdb "${DNSGEEO_ASN_DB:-}"

# Initial data fetch: the signal lists are refreshed, a MISSING GeoIP database is downloaded
# (MAXMIND_LICENSE_KEY); a present one is left alone until the background loop ages it out
if [ "${DNSGEEO_SKIP_DATA_REFRESH:-0}" != "1" ]; then
  DNSGEEO_DATA_FORCE_REFRESH=1 python /app/tools/data_refresh.py || echo "warning: initial data refresh failed; continuing" >&2
fi

for db in "${DNSGEEO_CITY_DB:-}" "${DNSGEEO_ASN_DB:-}"; do
  [ -n "$db" ] && [ ! -f "$db" ] && echo "warning: GeoIP database not found at $db — geo/ASN enrichment will be empty (put the .mmdb files in ./data, or set MAXMIND_LICENSE_KEY for the auto-download)" >&2
done

python -m uvicorn tools.api_server:app --host "$API_HOST" --port "$API_PORT" &
API_PID=$!

# The MCP server is optional (DNSGEEO_MCP=0 disables it). If it dies, the REST API stays up:
# the API is this container's liveness, the MCP is a convenience.
MCP_PID=""
if [ "$MCP_ENABLED" = "1" ]; then
  python /app/tools/mcp_server.py --host "$MCP_HOST" --port "$MCP_PORT" &
  MCP_PID=$!
fi

# Background data refresh loop
REFRESH_PID=""
if [ "$DATA_REFRESH_HOURS" -gt 0 ] 2>/dev/null; then
  REFRESH_SECONDS=$((DATA_REFRESH_HOURS * 3600))
  (
    while true; do
      sleep "$REFRESH_SECONDS"
      python /app/tools/data_refresh.py 2>&1 | while IFS= read -r line; do echo "[data-refresh] $line"; done >&2
    done
  ) &
  REFRESH_PID=$!
fi

CLEANED=""
cleanup() {
  [ -n "$CLEANED" ] && return 0
  CLEANED=1
  kill "$API_PID" 2>/dev/null || true
  [ -n "$MCP_PID" ] && kill "$MCP_PID" 2>/dev/null || true
  [ -n "$REFRESH_PID" ] && kill "$REFRESH_PID" 2>/dev/null || true
}

# A stop requested from outside (docker stop / compose down) is a CLEAN exit — 0 — so a
# restart policy or a CI runner does not read an operator's stop as a crash. The API ending on
# its own is a failure whatever its status: a non-zero status is propagated, and an API that
# exits 0 without being asked to still exits this container 1, so `restart: unless-stopped`
# brings it back instead of leaving a dead container that looks like a clean stop.
STOPPING=""
on_signal() { STOPPING=1; cleanup; }
trap on_signal INT TERM
trap cleanup EXIT

while kill -0 "$API_PID" 2>/dev/null; do
  if [ -n "$MCP_PID" ] && ! kill -0 "$MCP_PID" 2>/dev/null; then
    echo "warning: MCP server exited; REST API continues (set DNSGEEO_MCP=0 to not start it)" >&2
    MCP_PID=""
  fi
  sleep 1
done

set +e
wait "$API_PID"
API_RC=$?
set -e
cleanup
if [ -n "$STOPPING" ]; then
  exit 0
fi
echo "error: REST API exited with status $API_RC" >&2
[ "$API_RC" -ne 0 ] && exit "$API_RC"
exit 1
