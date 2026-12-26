#!/bin/sh
set -eu
START_TS="$(date +%s)"   # when THIS replica started: a forced refresh a sibling finished after this counts for this start wave

API_HOST="${DNSGEEO_API_HOST:-0.0.0.0}"
TOOLS="$(cd "$(dirname "$0")" && pwd)"
# the interpreter: `python` in the image (python:3.12-slim) and in a venv; stock Debian/Ubuntu has only `python3`,
# and the README's local run failed with exit 127 three times over before this — DNSGEEO_PYTHON overrides
PY="${DNSGEEO_PYTHON:-}"; [ -n "$PY" ] || { command -v python >/dev/null 2>&1 && PY=python || PY=python3; }
# and the working directory is the checkout root: `-m uvicorn tools.api_server:app` imports `tools` from the CWD,
# and server_common's defaults (./bin/dnsgeeo, ./tools/whois_rdap.py) are relative to it — run by absolute path from
# anywhere else (a systemd unit with no WorkingDirectory, a home directory) the MCP server came up and the API never bound
cd "$TOOLS/.." || exit 1   # the helpers live beside this script: /app/tools in the image, tools/ in a checkout (README's local run) — never a hardcoded /app
. "$TOOLS/probe_host.sh"   # shared with docker's healthcheck (tools/healthcheck.sh)
PROBE_HOST="$(probe_host "$API_HOST")"
API_PORT="${DNSGEEO_API_PORT:-8080}"
MCP_HOST="${DNSGEEO_MCP_HOST:-0.0.0.0}"
MCP_PORT="${DNSGEEO_MCP_PORT:-9090}"
# ONE boolean parser for every switch: 1/true/yes/on and 0/false/no/off (any case) — the
# compose spells its flags "true", so "true" must mean on everywhere; an unrecognised
# spelling is logged and takes the default rather than silently meaning off.
bool_or() {  # $1 value, $2 default (1/0), $3 name -> prints 1 or 0
  case "$(printf '%s' "$1" | tr 'A-Z' 'a-z' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')" in   # trimmed like server_common.env_bool: " true " armed the server's signals but not this gate
    1|true|yes|on) echo 1 ;;
    0|false|no|off) echo 0 ;;
    '') echo "$2" ;;
    *) echo "warning: $3=\"$1\" is not one of 1/true/yes/on or 0/false/no/off; using default $2" >&2; echo "$2" ;;
  esac
}
MCP_ENABLED="$(bool_or "${DNSGEEO_MCP:-}" 1 DNSGEEO_MCP)"
[ "$MCP_ENABLED" = 1 ] && echo "MCP server: enabled (DNSGEEO_MCP=${DNSGEEO_MCP:-unset})" >&2 || echo "MCP server: disabled (DNSGEEO_MCP=${DNSGEEO_MCP:-unset})" >&2
HEALTH_PROBE_ENABLED="$(bool_or "${DNSGEEO_HEALTH_PROBE:-}" 1 DNSGEEO_HEALTH_PROBE)"
# numbers: a non-numeric value in shell arithmetic is a FATAL expansion error that would end
# this shell — PID 1 — so each falls back to its default with a warning
num_or() {  # digits only, and leading zeros stripped: dash reads "08"/"010" in $((...)) as OCTAL (fatal, or silently wrong)
  case "$1" in ''|*[!0-9]*) echo "warning: $3=\"$1\" is not a whole number; using $2" >&2; echo "$2" ;;
    *) v="$(echo "$1" | sed 's/^0*//')"; v="${v:-0}"
       if [ "${#v}" -gt 9 ]; then echo "warning: $3=\"$1\" is too large; using $2" >&2; echo "$2"; else echo "$v"; fi ;; esac; }
DATA_REFRESH_HOURS="$(num_or "${DNSGEEO_DATA_REFRESH_HOURS:-24}" 24 DNSGEEO_DATA_REFRESH_HOURS)"
export DNSGEEO_DATA_REFRESH_HOURS="$DATA_REFRESH_HOURS"   # the python child reads the ENVIRONMENT: hand it the sanitised value
GEOIP_SEED_DIR="${DNSGEEO_GEOIP_SEED_DIR:-/geoip}"

# SIGNALS FIRST. This script is PID 1 in the container, and PID 1 IGNORES a signal it has no
# handler for: with the traps installed only after the startup work below (a forced refresh
# that downloads a dozen lists and, with a key, the GeoIP databases — minutes on a cold
# start), a `docker stop` during that window was dropped, docker waited out its stop timeout
# and SIGKILLed the container (exit 137). The traps go in before anything slow, and the slow
# work runs as a background child under `wait`, which a trapped signal interrupts.
API_PID=""; MCP_PID=""; REFRESH_PID=""; INIT_PID=""; INIT_BG_PID=""
CLEANED=""
# A recorded PID is often only the TOP of a tree — the refresh is subshell -> flock -> python —
# and a bare kill of the top would leave python to be SIGKILLed by the kernel with its
# half-written temp on the volume. kill_tree walks /proc for descendants (deepest first) so
# every process gets the TERM its handlers were written for.
descendants() {  # $1 pid -> prints every descendant pid, deepest first (same /proc walk as kill_tree)
  [ -n "$1" ] || return 0
  if [ -d /proc/1 ]; then
    for c in /proc/[0-9]*; do
      st=""; { IFS= read -r st < "$c/stat"; } 2>/dev/null || continue
      st="${st##*) }"; set -- "$1" $st; cp="$3"; set -- "$1"
      # the recursion runs in a SUBSHELL: POSIX sh has no `local`, and a recursive call in the
      # same shell would clobber this loop's c before the echo below
      [ "$cp" = "$1" ] && { ( descendants "${c#/proc/}" ); echo "${c#/proc/}"; }
    done
  fi
  return 0   # never the last AND-list's status: a pid with no children printed nothing and returned 1 (its one caller sits in a set +e window today)
}
kill_tree() {  # $1 pid
  [ -n "$1" ] || return 0
  if [ -d /proc/1 ]; then
    for c in /proc/[0-9]*; do
      # pure shell (no fork per entry): the ppid is the 2nd field AFTER the ")" that closes
      # the comm — a comm with spaces would break a naive field count
      st=""; { IFS= read -r st < "$c/stat"; } 2>/dev/null || continue   # (an entry may vanish mid-scan; the group redirect also silences the open error)
      st="${st##*) }"; set -- "$1" $st; cp="$3"; set -- "$1"
      [ "$cp" = "$1" ] && kill_tree "${c#/proc/}"
    done
  fi
  kill "$1" 2>/dev/null || true
  KILLED="$KILLED $1"   # every pid this walk signalled, for a bounded wait on the stop path
}
KILLED=""
wait_signalled() {  # $1 tenths of a second: wait for every pid kill_tree signalled to exit (bounded)
  i=0
  while [ "$i" -lt "$1" ]; do
    alive=""; for p in $KILLED; do kill -0 "$p" 2>/dev/null && alive=1; done
    [ -n "$alive" ] || break
    sleep 0.1; i=$((i + 1))
  done
}
cleanup() {
  [ -n "$CLEANED" ] && return 0
  CLEANED=1
  for p in "$API_PID" "$MCP_PID" "$REFRESH_PID" "$INIT_PID" "$INIT_BG_PID" "${PROBE_PID:-}"; do
    kill_tree "$p"
  done
}
# A stop requested from outside (docker stop / compose down) is a CLEAN exit — 0 — so a
# restart policy or a CI runner does not read an operator's stop as a crash. The API ending on
# its own is a failure whatever its status: a non-zero status is propagated, and an API that
# exits 0 without being asked to still exits this container 1, so `restart: unless-stopped`
# brings it back instead of leaving a dead container that looks like a clean stop.
STOPPING=""
# A stop must let uvicorn DRAIN: it finishes in-flight requests on TERM, and those requests are
# blocked in dnsgeeo binaries that are uvicorn's children — so the API gets a plain TERM (not a
# tree kill, which would shoot the binaries first and turn every in-flight resolve into a 500),
# the helpers get the tree kill, and the bounded drain below ends whatever is left.
on_signal() {
  [ -n "$STOPPING" ] && return 0   # a second INT/TERM must not re-enter: it would reset the wait list and exit mid-cleanup
  STOPPING=1
  if [ -n "$API_PID" ]; then
    kill "$API_PID" 2>/dev/null || true
    [ -n "$MCP_PID" ] && kill "$MCP_PID" 2>/dev/null || true   # plain TERM like the API: it drains its own children; cleanup tree-kills what remains
    for p in "$REFRESH_PID" "$INIT_PID" "$INIT_BG_PID" "${PROBE_PID:-}"; do kill_tree "$p"; done
  else
    # a stop during the startup work: the killed refresh child removes its temporaries in its
    # SIGTERM handler, but only if PID 1 is still here when it runs — give the tree a bounded
    # moment to exit instead of leaving the container's teardown to SIGKILL it mid-cleanup
    cleanup
    wait_signalled 30
    exit 0
  fi
}
trap on_signal INT TERM
trap cleanup EXIT

# The GeoIP databases are licensed (MaxMind) and never baked into the image. They arrive either
# by the read-only seed mount (docker-compose mounts ./data at /geoip:ro) — copied into /app/data
# here, so the container never writes into the host's checkout — or by the auto-download when
# MAXMIND_LICENSE_KEY is set (data_refresh.py runs it below).
seed_db() {
  # $1 = seed file name in the mount, $2 = the destination the API reads (DNSGEEO_*_DB).
  # Package-manager semantics, like the image->volume sync: a destination that is still the
  # seed we last copied (its hash matches the record) follows a CHANGED seed, whatever the two
  # mtimes say — a copy stamps the destination with the copy time, so a newer release carrying
  # its own (older) timestamp used to be refused as "older than the installed one"; a destination
  # the background refresh rewrote (hash differs from the record) is the volume's and follows the
  # seed only when the seed is newer, as before.
  [ -n "$2" ] || return 0
  [ -f "$GEOIP_SEED_DIR/$1" ] || return 0
  new="$(sha256sum < "$GEOIP_SEED_DIR/$1" | cut -d' ' -f1)"
  manifest="$DATA_DIR/.seed-manifest"; mkdir -p "$DATA_DIR" 2>/dev/null || true; touch "$manifest" 2>/dev/null || manifest=""   # || true: under set -e a data directory that cannot be made ended the whole startup work, unsaid
  n="$(basename "$2")"
  recorded=""; [ -n "$manifest" ] && recorded="$(awk -v n="$n" 'substr($0, index($0, " ") + 1) == n { h = $1 } END { print h }' "$manifest")"
  if [ -f "$2" ]; then
    have="$(sha256sum < "$2" | cut -d' ' -f1)"
    if [ "$have" = "$new" ]; then [ -n "$manifest" ] && [ "$recorded" != "$new" ] && record_image_hash "$n" "$new"; return 0; fi
    [ "$new" = "$recorded" ] && return 0   # this seed was applied once already and the refresh has replaced it since: never re-applied, whatever
    # the mtimes say (a seed stamped in the FUTURE by a skewed build host is "newer" for good: it re-seeded, and re-downloaded, every start)
    if [ "$have" != "$recorded" ] && [ ! "$GEOIP_SEED_DIR/$1" -nt "$2" ]; then
      return 0   # the volume's own copy (refreshed, or seeded before the record existed), and the seed is not newer
    fi
  fi
  mkdir -p "$(dirname "$2")" 2>/dev/null || true   # mktemp below says so
  # a unique temp (mktemp, O_EXCL), never a fixed or a PID-derived name: replicas share
  # /app/data and each container's PID namespace hands the same PIDs out
  tmp="$(mktemp --suffix=.tmp "$2.XXXXXX")" || { echo "warning: could not create a temp file next to $2" >&2; return 0; }
  # plain cp, NOT cp -p: -p would stamp the temp with the seed's (old) mtime and the startup
  # *.tmp sweep — "older than an hour" — would delete a sibling replica's copy in flight
  if cp "$GEOIP_SEED_DIR/$1" "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" "$2"; then   # mktemp made it 0600
    # the DESTINATION carries the seed's own mtime (the temp never did): geoip_fetch ages a database by its mtime, and a
    # copy stamped "now" made a week-old seed look fresh for DNSGEEO_GEOIP_REFRESH_HOURS — stale data served, download skipped
    touch -r "$GEOIP_SEED_DIR/$1" "$2" 2>/dev/null || true
    echo "seeded $2 from $GEOIP_SEED_DIR/$1" >&2
    [ -n "$manifest" ] && record_image_hash "$n" "$new"
  else
    rm -f "$tmp"
    echo "warning: could not seed $2 from $GEOIP_SEED_DIR/$1 (is $(dirname "$2") writable?)" >&2
  fi
  return 0   # never the status of the last AND-list: with no manifest a SUCCESSFUL copy returned 1, and set -e ended seed_dbs (ASN never seeded) and the startup refresh with it
}
seed_dbs() { seed_db GeoLite2-City.mmdb "${DNSGEEO_CITY_DB:-}"; seed_db GeoLite2-ASN.mmdb "${DNSGEEO_ASN_DB:-}"; }   # called under the refresh lock (startup_volume_work): a seed judged newer than the volume's copy must not land on top of a sibling's fresh download

# /app/data is a VOLUME, so it shadows the image's own /app/data forever after the first `up`:
# a hand-maintained file such as afraid_public_domains.txt, committed and rebuilt into the
# image, would never reach a running stack. The image keeps a second copy at /app/data-image
# and this syncs it the way a package manager treats a config file: a file the runtime never
# changed (its hash still matches what the image last provided) follows the new image; a file
# the refresh rewrote (lolfsaas.json, the PSL) is the volume's and is left alone.
# the SAME definition data_refresh.py uses — os.path.dirname(lolfsaas_path) or "/app/data" — so the lock,
# the sweep and the image sync cover the directory the refresh actually writes (a separate knob split
# them; a bare filename is /app/data there, while `dirname` alone would say "." and aim the sweep at the CWD)
case "${DNSGEEO_LOLFSAAS_DB:-}" in */*) DATA_DIR="$(dirname "$DNSGEEO_LOLFSAAS_DB")" ;; *) DATA_DIR=/app/data ;; esac
IMAGE_DATA="${DNSGEEO_IMAGE_DATA_DIR:-/app/data-image}"
sync_image_data() {
  [ -d "$IMAGE_DATA" ] || return 0
  mkdir -p "$DATA_DIR" 2>/dev/null || return 0
  manifest="$DATA_DIR/.image-manifest"; touch "$manifest" 2>/dev/null || return 0
  for src in "$IMAGE_DATA"/*; do
    [ -f "$src" ] || continue
    n="$(basename "$src")"; dst="$DATA_DIR/$n"
    new="$(sha256sum < "$src" | cut -d' ' -f1)"
    recorded="$(grep -F -- " $n" "$manifest" | awk -v n="$n" 'substr($0, index($0, " ") + 1) == n { h = $1 } END { print h }')"
    if [ -f "$dst" ]; then
      have="$(sha256sum < "$dst" | cut -d' ' -f1)"
      if [ "$have" = "$new" ]; then
        # already the image's version — RECORD it (a volume docker initialised from the
        # image's own /app/data matches on the first run; without the record every later
        # rebuild would look like unknown provenance and never sync)
        [ "$recorded" = "$new" ] || record_image_hash "$n" "$new"
        continue
      fi
      [ -n "$recorded" ] && [ "$have" != "$recorded" ] && continue   # the runtime changed it: volume wins
      if [ -z "$recorded" ] && [ "$(bool_or "${DNSGEEO_IMAGE_DATA_ADOPT:-}" 0 DNSGEEO_IMAGE_DATA_ADOPT)" != 1 ]; then
        # unknown provenance (a volume older than the manifest): never clobbered silently —
        # say so, and say how to let the image win once
        echo "notice: $dst differs from the image's copy and has no provenance record; keeping the volume's. Set DNSGEEO_IMAGE_DATA_ADOPT=1 for one start to take the image's version." >&2
        continue
      fi
    fi
    # atomic: another replica's API may be reading the file this replaces
    t="$(mktemp --suffix=.tmp "$dst.XXXXXX")" || continue
    if cp "$src" "$t" && chmod 0644 "$t" && mv -f "$t" "$dst"; then   # plain cp (mtime=now, see seed_db); 0644 (mktemp made it 0600)
      record_image_hash "$n" "$new"
      echo "synced $n from the image" >&2
    else
      rm -f "$t"
    fi
  done
}
record_image_hash() {  # $1 name, $2 sha256 — rewrite the manifest atomically (mktemp, never a fixed name)
  t="$(mktemp --suffix=.tmp "$manifest.XXXXXX")" || return 0
  { awk -v n="$1" 'substr($0, index($0, " ") + 1) != n' "$manifest"; echo "$2 $1"; } > "$t" && chmod 0644 "$t" && mv -f "$t" "$manifest" || rm -f "$t"
}
# under the refresh lock (defined below): four replicas start together on one volume
with_refresh_lock() {  # $1 max wait seconds, then the command
  w="$1"; shift
  if command -v flock >/dev/null 2>&1 && touch "$REFRESH_LOCK" 2>/dev/null; then flock -w "$w" -E "$LOCK_TIMEOUT_RC" "$REFRESH_LOCK" "$@"; else "$@"; fi
}
# temporaries a SIGKILLed writer left behind (a timeout, an abrupt stop) are random-named and
# on the persistent volume now; nothing else would ever reclaim them. EVERY writer — the python
# downloads and the shell copies above — names its temp <file>.<random>.tmp so one sweep covers all
# (13 of the 15 downloads land under $DATA_DIR/sublime, the two largest among them)
# ONLY those: the directory is wherever DNSGEEO_LOLFSAAS_DB lies and may hold other programs' files,
# so a temp is ours by the FILE it was made for (6 random characters from mktemp, 8 from python).
# It runs UNDER the refresh lock (below, with the image sync) so it can never race a sibling
# replica's writer on the shared volume.
swept_files() {  # every file written through a temp outside $DATA_DIR/sublime, one per line
  printf '%s\n' "${DNSGEEO_LOLFSAAS_DB:-$DATA_DIR/lolfsaas.json}" "${DNSGEEO_PSL_PATH:-$DATA_DIR/public_suffix_list.dat}" \
    "${DNSGEEO_CITY_DB:-$DATA_DIR/GeoLite2-City.mmdb}" "${DNSGEEO_ASN_DB:-$DATA_DIR/GeoLite2-ASN.mmdb}" \
    "${DNSGEEO_WHOIS_CACHE_PATH:-$DATA_DIR/dnsgeeo-whois-cache.json}" "$DATA_DIR/.image-manifest" "$DATA_DIR/.seed-manifest"
  for f in "$IMAGE_DATA"/*; do if [ -f "$f" ]; then printf '%s\n' "$DATA_DIR/$(basename "$f")"; fi; done
}
# shellcheck disable=SC2016  # a program for `sh -c`: $1 the list above, $2 the data directory
SWEEP='printf "%s\n" "$1" | while IFS= read -r f; do
  n="$(basename "$f")"
  find "$(dirname "$f")/" -maxdepth 1 -type f -mmin +60 \( -name "$n.??????.tmp" -o -name "$n.????????.tmp" \) -delete 2>/dev/null
done
find "$2/sublime/" -maxdepth 1 -type f -mmin +60 \( -name "*.txt.????????.tmp" -o -name "*.csv.????????.tmp" \) -delete 2>/dev/null
'
sweep_stale_temps() { sh -c "$SWEEP" sweep "$(swept_files)" "$DATA_DIR" || true; }

# ONE replica at a time on the shared /app/data (flock on the volume) for EVERY refresh, the
# startup one and the daily one alike: the others wait, then find fresh data present and skip,
# instead of four replicas each pulling both GeoLite2 editions on one MaxMind key. The wait
# is generous — a full refresh on a slow network is a dozen downloads at their own timeouts —
# and a replica that still times out serves with what the volume has and says so.
REFRESH_LOCK="${DNSGEEO_REFRESH_LOCK:-$DATA_DIR/.refresh.lock}"
mkdir -p "$(dirname "$REFRESH_LOCK")" 2>/dev/null || true   # BEFORE any touch of the lock: a data directory that does not exist yet (a relocated DNSGEEO_LOLFSAAS_DB) made the touch fail and every replica fall through to the UNLOCKED branch
LOCK_TIMEOUT_RC=75   # flock -E: EX_TEMPFAIL, never a status data_refresh.py itself exits with
LOCK_WAIT="$(num_or "${DNSGEEO_REFRESH_LOCK_WAIT_S:-3600}" 3600 DNSGEEO_REFRESH_LOCK_WAIT_S)"   # flock -w rejects a non-number and never runs the command
locked_refresh() {  # the stale-temp sweep and data_refresh.py under ONE acquisition of the lock; args pass through
  # the daily cycle NEVER forces GeoLite2 (DNSGEEO_GEOIP_FORCE_DOWNLOAD is a start-time knob, once per wave)
  if command -v flock >/dev/null 2>&1 && ! flock -n "$REFRESH_LOCK" true 2>/dev/null; then
    echo "waiting for the refresh lock (another replica is refreshing the shared volume; up to ${LOCK_WAIT}s)…" >&2
  fi
  with_refresh_lock "$LOCK_WAIT" env -u DNSGEEO_GEOIP_FORCE_DOWNLOAD sh -c "$SWEEP"'t="$3"; py="$4"; shift 4; exec "$py" "$t/data_refresh.py" "$@"' sweep-then-refresh "$(swept_files)" "$DATA_DIR" "$TOOLS" "$PY" "$@" || {
    rc=$?
    if [ "$rc" -eq "$LOCK_TIMEOUT_RC" ]; then echo "warning: another replica held the refresh lock for ${LOCK_WAIT}s; serving with the data the volume has" >&2
    else echo "warning: data refresh exited with status $rc (see the lines above)" >&2; fi
    return "$rc"; }
}
# STARTUP WORK ON THE SHARED VOLUME — the stale-temp sweep, the image->volume sync and the
# initial data fetch — done under ONE acquisition of the refresh lock (the refresh runs inside
# the locked subshell and inherits the lock fd, so no second acquisition can lose a race to a
# sibling in between). Try the lock WITHOUT waiting: the winner does the work in the foreground
# and binds the API once the data is in place; a replica that finds the lock held (another
# replica is producing the volume's data right now) does not sit unbound behind it for up to an
# hour (unhealthy to docker, invisible to nginx): it binds the API at once, serves what the
# volume has, and queues the same work in the background with a bounded wait — where it finds
# fresh data and skips.
FORCE="$(bool_or "${DNSGEEO_STARTUP_FORCE_REFRESH:-}" 0 DNSGEEO_STARTUP_FORCE_REFRESH)"
SKIP="$(bool_or "${DNSGEEO_SKIP_DATA_REFRESH:-}" 0 DNSGEEO_SKIP_DATA_REFRESH)"
startup_refresh() {  # the initial data_refresh.py run (under the lock); with DNSGEEO_SKIP_DATA_REFRESH it runs OFFLINE (no download; it still loads the volume's copies into Redis)
  # A FORCED startup refresh (DNSGEEO_STARTUP_FORCE_REFRESH, and DNSGEEO_GEOIP_FORCE_DOWNLOAD, which
  # only ever applies at start) is forced ONCE per volume per START WAVE, not once per replica: on
  # the -lb stack all four replicas carry the same flag, took the lock in turn and each re-downloaded
  # both GeoLite2 editions on one key — the very burst the shared lock exists to prevent. A forcing
  # run that SUCCEEDS leaves a marker; a replica whose start predates that marker (it was already
  # waiting while a sibling forced) runs an ordinary refresh. A later start — a restart, the next
  # `up`, the single-container compose — is newer than the marker and forces again, as documented.
  force="$FORCE"; geoip_force="$(bool_or "${DNSGEEO_GEOIP_FORCE_DOWNLOAD:-}" 0 DNSGEEO_GEOIP_FORCE_DOWNLOAD)"; [ "$geoip_force" = "1" ] || geoip_force=""   # a boolean, like geoip_fetch reads it: "false" must not count as forcing
  marker="$DATA_DIR/.forced-refresh"
  if { [ "$force" = "1" ] || [ -n "$geoip_force" ]; } && [ -f "$marker" ] && [ "$(stat -c %Y "$marker" 2>/dev/null || echo 0)" -ge "$START_TS" ]; then
    echo "a sibling replica's forced refresh finished after this replica started: running an ordinary refresh instead of forcing again" >&2
    force=0; geoip_force=""
  fi
  rc=0
  if [ -n "$geoip_force" ]; then DNSGEEO_DATA_FORCE_REFRESH="$force" DNSGEEO_GEOIP_FORCE_DOWNLOAD="$geoip_force" "$PY" "$TOOLS/data_refresh.py" || rc=$?
  else DNSGEEO_DATA_FORCE_REFRESH="$force" env -u DNSGEEO_GEOIP_FORCE_DOWNLOAD "$PY" "$TOOLS/data_refresh.py" || rc=$?; fi
  [ "$rc" -eq 0 ] || echo "warning: initial data refresh failed (status $rc); continuing" >&2
  # the marker exists to stop the GeoLite2 burst: a forced run that COMPLETED (0 = whole, 2 = lost lists, 3 = GeoLite2
  # not refreshed) counts for the wave. A GeoLite2 failure is usually deterministic (a bad or expired MaxMind key): forcing
  # again from every sibling would repeat it, and a MISSING database is fetched by the siblings' ordinary refresh anyway.
  # Only a run that did not complete (killed, crashed) leaves no marker.
  case "$rc" in 0|2|3) if [ "$force" = "1" ] || [ -n "$geoip_force" ]; then touch "$marker" 2>/dev/null; fi ;; esac
  return 0
}
startup_volume_work() {  # $1 = seconds to wait for the lock (0 = try once); runs under the lock; rc 75 = lock not obtained
  if command -v flock >/dev/null 2>&1 && touch "$REFRESH_LOCK" 2>/dev/null; then
    ( if [ "$1" -gt 0 ]; then
        if ! flock -n 9; then echo "waiting for the refresh lock (another replica is refreshing the shared volume; up to $1s)…" >&2; fi
        flock -w "$1" 9 || { echo "warning: another replica held the refresh lock for $1s: the startup sweep, image sync and initial refresh are still pending" >&2; exit "$LOCK_TIMEOUT_RC"; }
      else
        flock -n 9 || exit "$LOCK_TIMEOUT_RC"
      fi
      sweep_stale_temps; [ -d "$IMAGE_DATA" ] && sync_image_data; seed_dbs; startup_refresh
      exit 0 ) 9>>"$REFRESH_LOCK"
  else
    sweep_stale_temps; [ -d "$IMAGE_DATA" ] && sync_image_data; seed_dbs; startup_refresh
  fi
}
startup_volume_work 0 &
INIT_PID=$!
rc=0; wait "$INIT_PID" || rc=$?; INIT_PID=""   # (|| : a non-zero status must not trip set -e before the fallback below)
if [ "$rc" -eq "$LOCK_TIMEOUT_RC" ]; then
  echo "another replica holds the refresh lock: binding the API now, startup work queued in the background" >&2
  if [ "$LOCK_WAIT" -le 0 ]; then
    # 0 = "never queue behind a sibling": the work is left to the daily cycle, said once — a retry
    # loop over an instant non-blocking try would be a silent fork storm for as long as the lock is held
    echo "warning: DNSGEEO_REFRESH_LOCK_WAIT_S=0: startup work not queued — the daily cycle sweeps and refreshes; the image sync and GeoIP seeding wait for the next start" >&2
  else
    # QUEUED means it happens: keep waiting in LOCK_WAIT slices (each expiry announced above) until
    # the lock is won — the API is serving meanwhile, and on_signal tree-kills this subshell
    ( while :; do rc=0; startup_volume_work "$LOCK_WAIT" || rc=$?; [ "$rc" -eq "$LOCK_TIMEOUT_RC" ] || break; sleep 1; done 2>&1 \
        | while IFS= read -r line; do echo "[startup] $line"; done >&2 ) &
    INIT_BG_PID=$!
    # BIND AT ONCE is for restarts, where redis already holds the signal sets. On a FIRST-EVER start
    # redis is empty until the winner's load lands, and a replica answering meanwhile would report
    # every signal as a clean miss (the engine treats a missing key as "not listed"). So: when
    # signals are on and redis has never been loaded, wait for the first load — bounded by
    # LOCK_WAIT, and never when redis cannot be asked (then there is nothing to wait for).
    if [ "$(bool_or "${DNSGEEO_SIGNALS:-}" 0 DNSGEEO_SIGNALS)" = "1" ]; then   # the same spellings server_common.env_bool takes: a spelling that arms this gate turns signals on
      SIGNALS_URL="${DNSGEEO_SIGNALS_REDIS:-${DNSGEEO_WHOIS_REDIS_URL:-redis://localhost:6379/0}}"
      # 0 = loaded, 1 = reachable and empty, 2 = cannot ask (unreachable, no client) — an uncaught error would also be 1
      signals_loaded() { SIGNALS_URL="$SIGNALS_URL" "$PY" -c "
import os, sys
try:
    import redis
    r = redis.Redis.from_url(os.environ['SIGNALS_URL'], socket_timeout=3, socket_connect_timeout=3)   # via the environment: a password with a quote must not become a SyntaxError (which exits 1 = 'empty')
    loaded = r.exists('signals:last_refresh')
except Exception:
    sys.exit(2)
sys.exit(0 if loaded else 1)" 2>/dev/null; }
      UNREACHABLE_WAIT="$(num_or "${DNSGEEO_SIGNALS_WAIT_UNREACHABLE_S:-60}" 60 DNSGEEO_SIGNALS_WAIT_UNREACHABLE_S)"   # validated like every numeric knob: a typo must not turn the wait off
      # WALL-CLOCK budgets (a probe against a hung redis costs its 3 s timeout per turn, which a +5 counter
      # never saw: 60 s of budget ran ~93 s), and every blocking command BACKGROUNDED so the TERM trap runs
      # at once (a foreground probe deferred a stop by up to 3 s, a foreground sleep by 5)
      t_gate="$(date +%s)"; t_unreach=""; said=""
      while :; do
        signals_loaded & wait $! && rc=0 || rc=$?   # (set -e: the status must be captured in a list; wait's status is the probe's)
        [ "$rc" -eq 0 ] && break          # loaded
        now="$(date +%s)"
        if [ "$rc" -ne 1 ]; then          # cannot ask (unreachable, no client): redis is usually still starting on the same `up` — give it a bounded moment, then bind rather than guess
          [ -n "$t_unreach" ] || t_unreach="$now"
          [ $((now - t_unreach)) -lt "$UNREACHABLE_WAIT" ] || { echo "warning: redis could not be asked for $((now - t_unreach))s; binding the API without waiting for a signal load" >&2; break; }
        else t_unreach=""; fi
        [ -n "$said" ] || { echo "waiting for the first signal load (redis holds no signal sets yet; up to ${LOCK_WAIT}s) before binding the API" >&2; said=1; }
        kill -0 "$INIT_BG_PID" 2>/dev/null || break   # the queued work ended (or was killed): nothing more will load it now
        [ $((now - t_gate)) -lt "$LOCK_WAIT" ] || { echo "warning: no signal load after $((now - t_gate))s; binding the API with empty signal sets" >&2; break; }
        sleep 5 & wait $! || true
      done
    fi
  fi
fi

for db in "${DNSGEEO_CITY_DB:-}" "${DNSGEEO_ASN_DB:-}"; do
  [ -n "$db" ] && [ ! -f "$db" ] && echo "warning: GeoIP database not found at $db — geo/ASN enrichment will be empty (put the .mmdb files in ./data, or set MAXMIND_LICENSE_KEY for the auto-download)" >&2
done

"$PY" -m uvicorn tools.api_server:app --host "$API_HOST" --port "$API_PORT" &
API_PID=$!

# The MCP server is optional (DNSGEEO_MCP=0 disables it). If it dies, the REST API stays up:
# the API is this container's liveness, the MCP is a convenience.
if [ "$MCP_ENABLED" = "1" ]; then
  "$PY" "$TOOLS/mcp_server.py" --host "$MCP_HOST" --port "$MCP_PORT" &
  MCP_PID=$!
fi

# Background data refresh loop
[ "$SKIP" = "1" ] && echo "DNSGEEO_SKIP_DATA_REFRESH: no downloads at start or daily; the volume's copies are served as pinned and loaded into Redis each cycle" >&2
if [ "$DATA_REFRESH_HOURS" -gt 0 ] 2>/dev/null; then
  REFRESH_SECONDS="$(num_or "${DNSGEEO_DATA_REFRESH_SECONDS:-$((DATA_REFRESH_HOURS * 3600))}" $((DATA_REFRESH_HOURS * 3600)) DNSGEEO_DATA_REFRESH_SECONDS)"   # seconds override: tests
  [ "$REFRESH_SECONDS" -ge 1 ] || REFRESH_SECONDS=$((DATA_REFRESH_HOURS * 3600))
  (
    # a minute at a time when signals are on: a redis that restarts without its data is loaded again
    # now, not at the next refresh (every lookup is an error until then)
    step="$REFRESH_SECONDS"
    if [ "$(bool_or "${DNSGEEO_SIGNALS:-}" 0 DNSGEEO_SIGNALS)" = "1" ] && [ "$step" -gt 60 ]; then step=60; fi
    while true; do
      left="$REFRESH_SECONDS"
      while [ "$left" -gt "$step" ]; do
        sleep "$step"; left=$((left - step))
        if "$PY" "$TOOLS/data_refresh.py" --signals-lost 2>/dev/null; then
          locked_refresh --reload-lost 2>&1 | while IFS= read -r line; do echo "[data-refresh] $line"; done >&2
        fi
      done
      sleep "$left"
      locked_refresh 2>&1 | while IFS= read -r line; do echo "[data-refresh] $line"; done >&2
    done
  ) &
  REFRESH_PID=$!
fi

# LIVENESS IS ANSWERING, NOT EXISTING. A restart policy only reacts to the process exiting,
# and nothing restarts a container for a failing healthcheck (compose never did; nginx never
# reads it) — so a uvicorn that still holds the socket but no longer answers would sit there
# forever, "alive" to kill -0. This loop probes /health/deep itself: after the grace period, three
# consecutive failed probes (HEALTH_INTERVAL apart) end the API and exit non-zero, which IS
# what `restart: unless-stopped` acts on. DNSGEEO_HEALTH_PROBE=0 turns the probe off.
HEALTH_INTERVAL="$(num_or "${DNSGEEO_HEALTH_INTERVAL_S:-30}" 30 DNSGEEO_HEALTH_INTERVAL_S)"; [ "$HEALTH_INTERVAL" -ge 1 ] || HEALTH_INTERVAL=1
HEALTH_GRACE="$(num_or "${DNSGEEO_HEALTH_GRACE_S:-300}" 300 DNSGEEO_HEALTH_GRACE_S)"; [ "$HEALTH_GRACE" -ge 0 ] 2>/dev/null || HEALTH_GRACE=300
HEALTH_FAILS_MAX="$(num_or "${DNSGEEO_HEALTH_RETRIES:-3}" 3 DNSGEEO_HEALTH_RETRIES)"
[ "$HEALTH_FAILS_MAX" -ge 1 ] || HEALTH_FAILS_MAX=1
PROBE_TIMEOUT=5   # /health/deep answers from bookkeeping on the event loop; it never waits for a pool thread
# /health/deep, not /health: the shallow one says ok whatever the worker pool is doing; the deep
# one is 503 only when a resolve has been in flight past its own timeout (a real wedge), and
# 200 under mere saturation — so a load spike is never turned into a restart
# the probe runs as a BACKGROUND child under `wait`: a foreground command defers the TERM trap
# until it returns, and a probe that is timing out (5 s) plus the stop drain would overrun
# docker's 10 s stop timeout — the SIGKILL/137 this script exists to avoid
probe() {
  "$PY" -c "import urllib.request; urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://$PROBE_HOST:$API_PORT/health/deep', timeout=$PROBE_TIMEOUT)" 2>/dev/null &
  PROBE_PID=$!; wait "$PROBE_PID"; rc=$?; PROBE_PID=""; return "$rc"
}
PROBE_PID=""
UP_S=0; FAILS=0
while kill -0 "$API_PID" 2>/dev/null; do
  if [ -n "$MCP_PID" ] && ! kill -0 "$MCP_PID" 2>/dev/null; then
    echo "warning: MCP server exited; REST API continues (set DNSGEEO_MCP=0 to not start it)" >&2
    MCP_PID=""
  fi
  sleep 1
  [ -n "$STOPPING" ] && break   # an operator stop: the API is draining, not wedged — never the probe path
  UP_S=$((UP_S + 1))
  if [ "$HEALTH_PROBE_ENABLED" = "1" ] && [ "$UP_S" -ge "$HEALTH_GRACE" ] && [ $((UP_S % HEALTH_INTERVAL)) -eq 0 ]; then
    if probe; then
      FAILS=0
    elif [ -n "$STOPPING" ]; then
      break   # the stop landed INSIDE the probe: that is not a failed probe, it is the drain path
    else
      FAILS=$((FAILS + 1))
      echo "warning: /health/deep probe failed ($FAILS of $HEALTH_FAILS_MAX)" >&2
      if [ "$FAILS" -ge "$HEALTH_FAILS_MAX" ]; then
        echo "error: REST API is not answering /health/deep; ending it so the restart policy brings a fresh one" >&2
        kill_tree "$API_PID"   # the whole tree, deepest first — a bare kill of the parent orphans its children
        sleep 5 & wait $! || true   # BACKGROUND: a foreground sleep defers the TERM trap (the probe was moved off the foreground for the same reason)
        kill -9 "$API_PID" 2>/dev/null || true
        wait "$API_PID" 2>/dev/null || true
        cleanup
        wait_signalled 20   # the refresh tree was TERMed: the same bounded moment as the stop path for its temp removal, before PID 1 exits and the namespace is torn down
        [ -n "$STOPPING" ] && exit 0   # a stop that landed inside the teardown is a stop: it exits 0, as at any other point
        exit 1
      fi
    fi
  fi
done

set +e
if [ -n "$STOPPING" ]; then
  # uvicorn drains in-flight requests on TERM (a /resolve may hold a worker for up to
  # DNSGEEO_RESOLVE_TIMEOUT_S); docker's stop timeout is 10 s by default and expiring it is a
  # SIGKILL of this whole container, exit 137. Give the drain a bounded grace, then end it
  # ourselves so the stop is still the clean 0 it is documented to be.
  # 4 s by default: the drain loop (4) PLUS the post-kill second (1) PLUS the bounded wait for
  # the signalled helpers (2) PLUS the teardown must all fit inside docker's own 10 s stop
  # timeout, which is what a plain `docker run` gets (measured: a 6 s loop with a 3 s helper wait
  # landed at 10.3 s — SIGKILL). The composes set stop_grace_period 30s AND DNSGEEO_STOP_GRACE_S=20
  # together; raise both, never one, when running the image elsewhere.
  STOP_GRACE="$(num_or "${DNSGEEO_STOP_GRACE_S:-4}" 4 DNSGEEO_STOP_GRACE_S)"
  i=0
  # One grace for both servers: an MCP call in flight is a request like any other.
  while [ "$i" -lt "$STOP_GRACE" ] && { kill -0 "$API_PID" 2>/dev/null || { [ -n "$MCP_PID" ] && kill -0 "$MCP_PID" 2>/dev/null; }; }; do sleep 1; i=$((i + 1)); done
  # uvicorn FIRST (its connections drop, which nginx retries on another upstream; a binary
  # killed under a live request would be answered as a 500, or a failed tool call, that nobody
  # retries), then whatever the tree still holds
  kids=""
  for p in "$API_PID" "$MCP_PID"; do
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      [ "$p" = "$API_PID" ] && n=API || n=MCP
      echo "stop: $n still draining after ${STOP_GRACE}s; ending it" >&2
      kids="$kids $(descendants "$p")"   # collected FIRST: once uvicorn is gone its children are reparented to init and no walk finds them
      kill -9 "$p" 2>/dev/null || true
    fi
  done
  if [ -n "$kids" ]; then
    sleep 1
    for k in $kids; do kill "$k" 2>/dev/null || true; KILLED="$KILLED $k"; done   # they join the bounded wait below (a bare kill was never waited on: teardown SIGKILLed a binary mid-cleanup)
  fi
fi
wait "$API_PID"
API_RC=$?
set -e
cleanup
if [ -n "$STOPPING" ]; then
  # the queued background startup work (a replica that bound early) was tree-killed in
  # on_signal: give its refresh child the same bounded moment to remove its temporaries
  wait_signalled 20
  exit 0
fi
echo "error: REST API exited with status $API_RC" >&2
wait_signalled 20   # the refresh tree was TERMed by cleanup: the same bounded moment as the stop and wedge paths for its temp removal
[ "$API_RC" -ne 0 ] && exit "$API_RC"
exit 1
