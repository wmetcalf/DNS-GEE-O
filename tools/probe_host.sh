# Sourced by serve_all.sh (the supervisor's own liveness probe) and healthcheck.sh (docker's
# healthcheck in both composes): ONE derivation of where a probe reaches the API this
# container bound. A listener that excludes 127.0.0.1 is not a dead one.
probe_host() {  # $1 = DNSGEEO_API_HOST as bound; prints the host part of the probe URL
  case "$1" in
    ""|0.0.0.0) echo 127.0.0.1 ;;
    ::|"[::]") echo "[::1]" ;;
    \[*) echo "$1" ;;
    *:*) echo "[$1]" ;;   # an IPv6 literal, bracketed for the URL
    *) echo "$1" ;;
  esac
}
