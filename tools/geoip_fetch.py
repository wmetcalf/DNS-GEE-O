#!/usr/bin/env python3
import os
import sys
import tarfile
import tempfile
import time
import urllib.request


CITY_EDITION = "GeoLite2-City"
ASN_EDITION = "GeoLite2-ASN"


def log(msg):
    sys.stderr.write(msg + "\n")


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

        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=download_timeout()) as response, open(archive_path, "wb") as out_file:
            out_file.write(response.read())
        with tarfile.open(archive_path, "r:gz") as tar:
            tar.extractall(tmpdir)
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
        os.makedirs(os.path.dirname(dest_path), exist_ok=True)
        # a UNIQUE temp (mkstemp, O_EXCL) — replicas share /app/data, and a PID is no
        # distinguisher: each container's PID namespace hands out the same numbers
        fd, tmp_out = tempfile.mkstemp(prefix=os.path.basename(dest_path) + ".", suffix=".tmp",
                                       dir=os.path.dirname(dest_path) or ".")
        try:
            with open(mmdb_path, "rb") as src, os.fdopen(fd, "wb") as dst:
                dst.write(src.read())
            os.chmod(tmp_out, 0o644)   # mkstemp is 0600; keep the database world-readable like before
            os.replace(tmp_out, dest_path)
        finally:
            if os.path.exists(tmp_out):   # any failure, SIGTERM included: no temp left on the volume
                os.remove(tmp_out)
        log(f"Wrote {dest_path}")


def needs_refresh(path, refresh_hours):
    # A MISSING database is always fetched — that is what the startup force path
    # (data_refresh passes refresh_hours=0) is for, and reading 0 as "never" made it a
    # no-op at the one moment it mattered. A PRESENT database is not re-downloaded on
    # every start: these are 68 MB, licensed and rate-limited, and the seed mount may have
    # just supplied them. refresh_hours>0 (the background loop) ages it out.
    if not os.path.exists(path):
        return True
    if refresh_hours <= 0:
        return False
    if not os.path.exists(path):
        return True
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return True
    age_hours = (time.time() - mtime) / 3600.0
    return age_hours >= refresh_hours


def main():
    license_key = os.environ.get("MAXMIND_LICENSE_KEY", "").strip()
    if not license_key:
        log("MAXMIND_LICENSE_KEY not set; skipping GeoLite2 download.")
        return 0

    city_db = os.environ.get("DNSGEEO_CITY_DB", "/app/data/GeoLite2-City.mmdb")
    asn_db = os.environ.get("DNSGEEO_ASN_DB", "/app/data/GeoLite2-ASN.mmdb")
    refresh_hours = int(os.environ.get("DNSGEEO_GEOIP_REFRESH_HOURS", "96") or "96")
    force_refresh = os.environ.get("DNSGEEO_GEOIP_FORCE_DOWNLOAD", "0") == "1"

    needs_city = force_refresh or needs_refresh(city_db, refresh_hours)
    needs_asn = force_refresh or needs_refresh(asn_db, refresh_hours)
    if not needs_city and not needs_asn:
        log("GeoLite2 DBs are fresh; skipping download.")
        return 0

    try:
        if needs_city:
            download_and_extract(CITY_EDITION, license_key, city_db)
        if needs_asn:
            download_and_extract(ASN_EDITION, license_key, asn_db)
    except Exception as exc:
        log(f"GeoLite2 download failed: {exc}")
        return 1

    return 0


if __name__ == "__main__":
    import signal

    def _term(*_):   # SIGTERM as an exception so the finally blocks remove temporaries
        raise SystemExit(143)
    signal.signal(signal.SIGTERM, _term)
    raise SystemExit(main())
