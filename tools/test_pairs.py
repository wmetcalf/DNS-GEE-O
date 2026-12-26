"""Every fix on this branch with TWO surfaces, pinned on BOTH: the round-87 mutation audit found 9 of 15 REST<->MCP pairs
with an unpinned MCP half (the MCP tool converts every exception to ValueError, so assertRaises(ValueError) with no
message proved nothing), the psl stderr redaction unpinned on both, the probe host and proxy bypass unpinned in both
shell twins, and no test reading either compose file."""
import http.server
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools import server_common  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def setUpModule():
    # HERMETIC, as test_server_common: the host's own dnsgeeo.conf (HOME, /usr/local/etc, /etc) and its DNSGEEO_*/GEOLITE2_*
    # environment must not decide a test — with the developer's ~/.config/dnsgeeo/dnsgeeo.conf this module went 4 failed / 2 errors
    global _NO_HOST_CONFIG, _NO_HOST_ENV
    _NO_HOST_CONFIG = patch("tools.server_common._config_paths", lambda: []); _NO_HOST_CONFIG.start()
    _NO_HOST_ENV = patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith(("DNSGEEO_", "GEOLITE2_"))}, clear=True); _NO_HOST_ENV.start()


def tearDownModule():
    _NO_HOST_ENV.stop(); _NO_HOST_CONFIG.stop()


def _mcp():
    try:
        from tools import mcp_server
    except Exception as exc:  # noqa: BLE001 — fastmcp may be absent
        raise unittest.SkipTest(f"mcp_server unavailable: {exc}")
    resolve = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
    psl = getattr(mcp_server.dnsgeeo_psl_private_list, "fn", mcp_server.dnsgeeo_psl_private_list)
    return mcp_server, resolve, psl


def _rest():
    try:
        from fastapi.testclient import TestClient
        from tools.api_server import app
        return TestClient(app, raise_server_exceptions=False)
    except (ImportError, RuntimeError) as exc:
        raise unittest.SkipTest(f"fastapi test client unavailable: {exc}")


class McpHalfTests(unittest.TestCase):
    """The MCP tool's refusals, named to the caller and NEVER reaching the binary (a stub that raises AssertionError)."""

    def setUp(self):
        self.mcp, self.resolve, self.psl = _mcp()
        self.env = patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "9.9.9.9:53", "DNSGEEO_DEFAULT_DNS": "9.9.9.9:53"}); self.env.start()
        server_common._DB_VERDICT.clear()

    def tearDown(self):
        self.env.stop()

    def _refused(self, **kw):
        with patch.object(self.mcp, "run_dnsgeeo", side_effect=AssertionError("the binary must not be reached")):
            with self.assertRaises(ValueError) as cm:
                self.resolve(domains=kw.pop("domains", ["example.com"]), **kw)
        return str(cm.exception)

    def test_city_db_and_asn_db_are_server_configured(self):
        self.assertIn("server-configured", self._refused(city_db="/etc/hostname"))
        self.assertIn("server-configured", self._refused(asn_db="/etc/hostname"))

    def test_an_off_allowlist_dns_is_refused_by_name_before_any_spawn(self):
        msg = self._refused(dns="10.0.0.1:53")   # a plain host:port off the list: the outbound request the allowlist exists to stop
        self.assertIn("not allowed", msg); self.assertIn("DNSGEEO_ALLOWED_DNS", msg)
        self.assertIn("not allowed", self._refused(dns="https://10.0.0.7:8500/x", doh=True))

    def test_the_batch_bounds_are_the_callers_error(self):
        self.assertIn("at most", self._refused(domains=[f"d{i}.com" for i in range(server_common.MAX_DOMAINS + 1)]))
        self.assertIn("bytes", self._refused(domains=["a" * 200 + ".com"] * ((server_common.MAX_DOMAINS_BYTES // 205) + 1)))
        self.assertIn("empty", self._refused(domains=[]))

    def test_doh_incompatibility_is_named(self):
        with patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "9.9.9.9:53,https://dns.example/dns-query"}):
            msg = self._refused(dns="https://dns.example/dns-query", doh=False)   # an https:// resolver needs doh on: allowlisted, so only the doh check can refuse it
        self.assertIn("doh", msg.lower())

    def test_dns_is_normalized_into_the_argv(self):
        seen = {}
        with patch.object(server_common, "_run_binary", lambda args, env, **k: seen.setdefault("args", list(args)) and b"[]"):
            self.resolve(domains=["example.com"], dns="  9.9.9.9:53 ")
        self.assertIn("--dns", seen["args"]); self.assertEqual(seen["args"][seen["args"].index("--dns") + 1], "9.9.9.9:53")   # trimmed: what the binary reads

    def test_prefer_ipv6_reaches_the_argv_in_both_spellings(self):
        for value, flag in ((True, "--prefer-ipv6=true"), (False, "--prefer-ipv6=false")):
            seen = {}
            with patch.object(server_common, "_run_binary", lambda args, env, **k: seen.setdefault("args", list(args)) and b"[]"):
                self.resolve(domains=["example.com"], prefer_ipv6=value)
            self.assertIn(flag, seen["args"])
        seen = {}
        with patch.object(server_common, "_run_binary", lambda args, env, **k: seen.setdefault("args", list(args)) and b"[]"):
            self.resolve(domains=["example.com"])
        self.assertFalse([a for a in seen["args"] if a.startswith("--prefer-ipv6")])   # unset: the binary's own default

    def test_psl_list_refuses_a_bad_config_file_generically(self):
        with patch.object(self.mcp, "check_binary_config", side_effect=server_common.BinaryConfigError("dns=... refused")), self.assertRaises(ValueError) as cm:
            self.psl()
        self.assertIn("server misconfigured", str(cm.exception)); self.assertNotIn("dns=", str(cm.exception))

    def test_the_mcp_app_is_served_stateless_behind_the_body_cap(self):
        # the SERVED object, not the text: run the module's own __main__ with uvicorn.run and FastMCP.http_app instrumented
        probe = (
            "import runpy, sys, uvicorn, fastmcp\n"
            "seen = {}\n"
            "orig = fastmcp.FastMCP.http_app\n"
            "def http_app(self, *a, **k):\n    seen['stateless_http'] = k.get('stateless_http'); return orig(self, *a, **k)\n"
            "fastmcp.FastMCP.http_app = http_app\n"
            "def run(app, **k):\n    print('served', type(app).__name__, app.cap if hasattr(app, 'cap') else None, seen.get('stateless_http'))\n"
            "uvicorn.run = run\n"
            "sys.argv = ['mcp_server', '--host', '127.0.0.1', '--port', '19999']\n"
            "runpy.run_path(sys.argv[0] if False else %r, run_name='__main__')\n" % os.path.join(REPO, "tools", "mcp_server.py"))
        out = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True, cwd=REPO, timeout=120).stdout
        self.assertIn(f"served BodyCap {server_common.MAX_BODY_BYTES} True", out, out[-300:])   # a BodyCap with the REST cap, over an http_app built stateless


class BothSurfacesTests(unittest.TestCase):
    """What the two ports must answer ALIKE, driven through both."""

    def setUp(self):
        self.env = patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "9.9.9.9:53", "DNSGEEO_DEFAULT_DNS": "9.9.9.9:53"}); self.env.start()

    def tearDown(self):
        self.env.stop()

    def test_psl_stderr_is_redacted_on_both_ports(self):
        secret = "redis://u:s3cr3t@internal-host/0"
        boom = subprocess.CalledProcessError(1, ["dnsgeeo"], output=b"", stderr=f"dial {secret}: refused".encode())
        c = _rest()
        with patch.object(server_common, "_run_binary", side_effect=boom):
            r = c.get("/psl-private-list")
        self.assertEqual(r.status_code, 500); self.assertNotIn("s3cr3t", r.text); self.assertNotIn("internal-host", r.text)
        mcp, resolve, psl = _mcp()
        with patch.object(server_common, "_run_binary", side_effect=boom), self.assertRaises(ValueError) as cm:
            psl()
        self.assertNotIn("s3cr3t", str(cm.exception)); self.assertNotIn("internal-host", str(cm.exception))

    def test_a_plain_off_allowlist_resolver_is_400_on_rest(self):
        c = _rest()
        with patch.object(server_common, "_run_binary", return_value=b"[]"):
            r = c.post("/resolve", json={"domains": ["example.com"], "dns": "10.0.0.1:53", "doh": False})   # doh=False: only the allowlist can refuse this
        self.assertEqual(r.status_code, 400); self.assertIn("not allowed", r.json()["detail"])

    def test_a_timeout_is_504_on_both_rest_endpoints(self):
        c = _rest(); boom = server_common.ResolveTimeout("dnsgeeo did not finish within 2s (raise DNSGEEO_RESOLVE_TIMEOUT_S)")
        with patch("tools.api_server.run_dnsgeeo", side_effect=boom):
            r = c.post("/resolve", json={"domains": ["example.com"]})
        self.assertEqual(r.status_code, 504); self.assertIn("DNSGEEO_RESOLVE_TIMEOUT_S", r.json()["detail"])
        with patch("tools.api_server.run_dnsgeeo_psl_private_list", side_effect=boom):
            r = c.get("/psl-private-list")
        self.assertEqual(r.status_code, 504)

    def test_the_separator_bytes_count_toward_the_argv_bound(self):
        n = 1000; each = server_common.MAX_DOMAINS_BYTES // n   # names alone fit exactly; with one separator per name they do not
        names = [("a" * (each - 4)) + ".com" for _ in range(n)]
        self.assertLessEqual(sum(len(x) for x in names), server_common.MAX_DOMAINS_BYTES)
        with self.assertRaises(ValueError) as cm:
            server_common.check_batch(names)
        self.assertIn("bytes", str(cm.exception))   # the BYTE bound, not the count bound (1000 names are well under MAX_DOMAINS)

    def test_a_refreshed_database_file_is_reprobed(self):
        # identity is (path, mtime, size), EACH half alone: geoip_fetch extracts with the archive's own mtimes (a MaxMind build
        # timestamp), so a replacement of the same size may carry a new mtime only, and a same-mtime rewrite a new size only
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "city.mmdb"); open(db, "wb").write(b"old"); os.utime(db, (100, 100))
            server_common._DB_VERDICT.clear(); probes = []
            with patch.object(server_common, "_probe_db", lambda key, path: probes.append(1) and None):
                server_common._check_db("city-db", db, "GEOLITE2_CITY_DB"); server_common._check_db("city-db", db, "GEOLITE2_CITY_DB")
                self.assertEqual(len(probes), 1)
                open(db, "wb").write(b"new-content"); os.utime(db, (100, 100))   # size changed, mtime restored: re-probed
                server_common._check_db("city-db", db, "GEOLITE2_CITY_DB"); self.assertEqual(len(probes), 2)
                os.utime(db, (200, 200))   # mtime changed, size the same: re-probed
                server_common._check_db("city-db", db, "GEOLITE2_CITY_DB"); self.assertEqual(len(probes), 3)
                server_common._check_db("city-db", db, "GEOLITE2_CITY_DB"); self.assertEqual(len(probes), 3)   # unchanged: cached
            server_common._DB_VERDICT.clear()


class ShellTwinsTests(unittest.TestCase):
    """probe_host and the proxy bypass, in the shell both supervisor and healthcheck share."""

    @staticmethod
    def _serve(host="127.0.0.1"):
        import socket
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
            def log_message(self, *a): pass
        if ":" in host and not getattr(socket, "has_ipv6", False):   # a python built without IPv6: the OSError the live arm skips on, not an AttributeError on AF_INET6
            import errno; raise OSError(errno.EAFNOSUPPORT, "this python was built without IPv6")
        class S6(http.server.HTTPServer):
            address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        srv = (S6 if ":" in host else http.server.HTTPServer)((host, 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start(); return srv

    def test_probe_host_maps_the_wildcards_and_brackets_ipv6(self):
        out = subprocess.run(["sh", "-c", f'. {REPO}/tools/probe_host.sh; probe_host 0.0.0.0; probe_host ""; probe_host ::; probe_host "[::]"; probe_host fd00::1; probe_host 10.1.2.3'], capture_output=True, text=True).stdout.split()
        self.assertEqual(out, ["127.0.0.1", "127.0.0.1", "[::1]", "[::1]", "[fd00::1]", "10.1.2.3"])

    def test_healthcheck_bypasses_a_proxy_and_probes_where_the_api_bound(self):
        srv = self._serve()
        env = dict(os.environ, DNSGEEO_API_HOST="0.0.0.0", DNSGEEO_API_PORT=str(srv.server_port), http_proxy="http://127.0.0.1:1", HTTP_PROXY="http://127.0.0.1:1")
        p = subprocess.run(["sh", os.path.join(REPO, "tools", "healthcheck.sh")], env=env, capture_output=True, timeout=30)
        srv.shutdown(); self.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))   # a black-hole proxy in the environment must not reach a loopback probe
        # the IPv6 wildcard arm, on EVERY runner: the interpreter is swapped for one that prints the URL the script built, so the
        # probe host is asserted without an IPv6 listener (a silent skip on a runner without ::1 let a fixed-127.0.0.1 probe pass)
        with tempfile.TemporaryDirectory() as d:
            echo = os.path.join(d, "echo-url.py"); open(echo, "w").write("import sys, re\nprint(re.search(r\"open\\('([^']*)'\", sys.argv[-1]).group(1))\n")
            wrapper = os.path.join(d, "py"); open(wrapper, "w").write(f"#!/bin/sh\nexec {sys.executable} {echo} \"$@\"\n"); os.chmod(wrapper, 0o755)
            for bound, want in (("::", "http://[::1]:8080/health"), ("0.0.0.0", "http://127.0.0.1:8080/health"), ("fd00::7", "http://[fd00::7]:8080/health")):
                url = subprocess.run(["sh", os.path.join(REPO, "tools", "healthcheck.sh")], env=dict(os.environ, DNSGEEO_API_HOST=bound, DNSGEEO_API_PORT="8080", DNSGEEO_PYTHON=wrapper), capture_output=True, text=True, timeout=30).stdout.strip()
                self.assertEqual(url, want, bound)

    def test_healthcheck_reaches_a_live_ipv6_listener(self):
        """The live twin of the URL arm above: sh healthcheck.sh exits 0 against a real ::1 listener. A runner WITHOUT an IPv6
        loopback skips visibly (a skip is in the run record); any other bind failure (EADDRINUSE, EACCES) is an error, not a
        silent drop of the only end-to-end IPv6 check."""
        import errno
        try:
            srv6 = self._serve("::1")
        except OSError as exc:
            if exc.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                self.skipTest(f"no IPv6 loopback: {exc}")
            raise
        env = dict(os.environ, DNSGEEO_API_HOST="::", DNSGEEO_API_PORT=str(srv6.server_port))
        p = subprocess.run(["sh", os.path.join(REPO, "tools", "healthcheck.sh")], env=env, capture_output=True, timeout=30)
        srv6.shutdown(); self.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))   # the record names the cause (a probe that could not reach ::1 though python bound it)

    def test_healthcheck_defaults_are_the_supervisors_defaults(self):
        """Neither compose nor the Dockerfile sets DNSGEEO_API_HOST/PORT, so the two scripts' own defaults ARE the deployed
        values; every other test overrides both. Drifting either default (10.9.9.9, 9090) left the suite green and the
        container unhealthy forever."""
        clean = {k: v for k, v in os.environ.items() if k not in ("DNSGEEO_API_HOST", "DNSGEEO_API_PORT")}
        src = open(os.path.join(REPO, "tools", "serve_all.sh"), encoding="utf-8").read().splitlines()
        api = [l for l in src if l.startswith("API_HOST=")]; port = [l for l in src if l.startswith("API_PORT=")]
        self.assertEqual((len(api), len(port)), (1, 1))
        bound = subprocess.run(["sh", "-c", f'{api[0]}\n{port[0]}\necho "$API_HOST:$API_PORT"'], env=clean, capture_output=True, text=True).stdout.strip()
        self.assertEqual(bound, "0.0.0.0:8080")   # the port both composes publish ("8080:8080")
        with tempfile.TemporaryDirectory() as d:
            echo = os.path.join(d, "echo-url.py"); open(echo, "w").write("import sys, re\nprint(re.search(r\"open\\('([^']*)'\", sys.argv[-1]).group(1))\n")
            wrapper = os.path.join(d, "py"); open(wrapper, "w").write(f"#!/bin/sh\nexec {sys.executable} {echo} \"$@\"\n"); os.chmod(wrapper, 0o755)
            url = subprocess.run(["sh", os.path.join(REPO, "tools", "healthcheck.sh")], env=dict(clean, DNSGEEO_PYTHON=wrapper), capture_output=True, text=True, timeout=30).stdout.strip()
        self.assertEqual(url, "http://127.0.0.1:8080/health")   # the wildcard's probe host, the supervisor's port

    def test_the_supervisor_derives_its_probe_host_from_the_bound_host(self):
        src = open(os.path.join(REPO, "tools", "serve_all.sh"), encoding="utf-8").read().splitlines()
        api = [l for l in src if l.startswith("API_HOST=")]; probe = [l for l in src if l.startswith("PROBE_HOST=")]
        self.assertEqual((len(api), len(probe)), (1, 1))
        for bound, want in (("::", "[::1]"), ("0.0.0.0", "127.0.0.1"), ("10.1.2.3", "10.1.2.3")):
            out = subprocess.run(["sh", "-c", f'. {REPO}/tools/probe_host.sh\n{api[0]}\n{probe[0]}\necho "$PROBE_HOST"'], env={"PATH": "/usr/bin:/bin", "DNSGEEO_API_HOST": bound}, capture_output=True, text=True).stdout.strip()
            self.assertEqual(out, want, bound)

    def test_the_supervisors_wedge_messages_name_the_probe_they_run(self):
        # the supervisor probes /health/deep (which 503s on a wedge) and used to log '/health' (which answers 200 in exactly that state)
        src = open(os.path.join(REPO, "tools", "serve_all.sh"), encoding="utf-8").read()
        self.assertIn("/health/deep probe failed", src); self.assertIn("not answering /health/deep", src)
        self.assertNotRegex(src, r"probe failed[^\n]*\n[^\n]*not answering /health;"); self.assertNotIn("/health probe failed", src)

    def test_the_supervisors_deep_probe_bypasses_a_proxy_too(self):
        src = open(os.path.join(REPO, "tools", "serve_all.sh"), encoding="utf-8").read()
        line = [l for l in src.splitlines() if "/health/deep" in l and "ProxyHandler({})" in l]
        self.assertEqual(len(line), 1, "the supervisor's deep probe must use ProxyHandler({})")
        srv = self._serve(); cmd = line[0].strip().rstrip("&").strip().replace("/health/deep", "/")
        env = dict(os.environ, PY=sys.executable, PROBE_HOST="127.0.0.1", API_PORT=str(srv.server_port), PROBE_TIMEOUT="3", http_proxy="http://127.0.0.1:1", HTTP_PROXY="http://127.0.0.1:1")
        rc = subprocess.run(["sh", "-c", cmd], env=env, capture_output=True, timeout=30).returncode
        srv.shutdown(); self.assertEqual(rc, 0)

    def test_serve_all_picks_the_interpreter_like_healthcheck(self):
        for script in ("serve_all.sh", "healthcheck.sh"):
            src = open(os.path.join(REPO, "tools", script), encoding="utf-8").read()
            line = [l for l in src.splitlines() if l.startswith('PY="${DNSGEEO_PYTHON:-}"')]
            self.assertEqual(len(line), 1, script)
            with tempfile.TemporaryDirectory() as d:
                os.symlink(sys.executable, os.path.join(d, "python"))
                out = subprocess.run(["sh", "-c", line[0] + '\necho "$PY"'], env={"PATH": d + ":/usr/bin:/bin"}, capture_output=True, text=True).stdout.strip()   # a newline, not ';': the line carries a trailing comment
                self.assertEqual(out, "python", script)   # a `python` on PATH wins
                out = subprocess.run(["sh", "-c", line[0] + '\necho "$PY"'], env={"PATH": "/usr/bin:/bin", "DNSGEEO_PYTHON": "/opt/x/bin/python3"}, capture_output=True, text=True).stdout.strip()
                self.assertEqual(out, "/opt/x/bin/python3", script)   # DNSGEEO_PYTHON overrides
            with tempfile.TemporaryDirectory() as d:   # a python3-only host (the image, most distros): the fallback, not exit 127
                os.symlink(sys.executable, os.path.join(d, "python3"))
                out = subprocess.run(["/bin/sh", "-c", line[0] + '\necho "$PY"'], env={"PATH": d}, capture_output=True, text=True).stdout.strip()
                self.assertEqual(out, "python3", script)


class ComposeTests(unittest.TestCase):
    """The two stacks must not drift: nothing read either file until now."""

    def _load(self, name):
        try:
            import yaml
        except ImportError:
            self.skipTest("pyyaml unavailable")
        return yaml.safe_load(open(os.path.join(REPO, name), encoding="utf-8"))

    def test_both_composes_share_the_volume_name_and_the_api_settings(self):
        single, lb = self._load("docker-compose.yml"), self._load("docker-compose.lb.yml")
        for c in (single, lb):
            self.assertEqual(c["volumes"]["dnsgeeo-data"]["name"], "dnsgeeo-data")   # the real docker name the README's commands use
        s_env = single["services"]["dnsgeeo"]["environment"]
        lb_services = {k: v for k, v in lb["services"].items() if k.startswith("dnsgeeo")}
        self.assertGreaterEqual(len(lb_services), 2)
        for name, svc in lb_services.items():
            self.assertEqual(svc["environment"].get("DNSGEEO_DOH"), s_env.get("DNSGEEO_DOH"), name)
            self.assertEqual(svc["environment"].get("DNSGEEO_STOP_GRACE_S"), s_env.get("DNSGEEO_STOP_GRACE_S"), name)
            self.assertIn("dnsgeeo-data:/app/data", svc["volumes"], name)
            self.assertEqual(svc.get("stop_grace_period"), single["services"]["dnsgeeo"].get("stop_grace_period"), name)
            self.assertEqual(svc.get("healthcheck", {}).get("test"), ["CMD", "sh", "/app/tools/healthcheck.sh"], name)   # docker's healthcheck is the shared probe, in both stacks
        self.assertEqual(single["services"]["dnsgeeo"]["healthcheck"]["test"], ["CMD", "sh", "/app/tools/healthcheck.sh"])


if __name__ == "__main__":
    unittest.main()
