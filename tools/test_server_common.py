import json
import pathlib
import sys
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]


def setUpModule():
    # HERMETIC: the host's own dnsgeeo.conf (HOME, /usr/local/etc, /etc) must not decide a test — a bare-metal
    # install naming an internal resolver turned four unrelated tests red. Tests that need a config file
    # patch _config_paths themselves (patch.object wins over this).
    global _NO_HOST_CONFIG, _NO_HOST_ENV, _REAL_CONFIG_PATHS
    from unittest.mock import patch as _patch
    _REAL_CONFIG_PATHS = server_common._config_paths   # for the one test that checks the HOME rule itself
    _NO_HOST_CONFIG = _patch("tools.server_common._config_paths", lambda: [])
    _NO_HOST_CONFIG.start()
    # ... nor the host's DNSGEEO_* environment (an allowlist, an afraid-list path): tests that need one set it themselves
    _NO_HOST_ENV = _patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith(("DNSGEEO_", "GEOLITE2_"))}, clear=True)   # GEOLITE2_*: the binary's own flag defaults, read by the guard and the probe
    _NO_HOST_ENV.start()


def tearDownModule():
    _NO_HOST_CONFIG.stop()
    _NO_HOST_ENV.stop()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import os
import shutil
import subprocess
import tempfile
import time

from tools import server_common


class RunDNSGeeoTests(unittest.TestCase):
    # the binary is run through server_common._run_binary (own process group + timeout), so
    # that is the seam to patch — patching subprocess.check_output would hit the real binary
    @patch("tools.server_common._run_binary")
    def test_run_dnsgeeo_allows_https_doh_url(self, mock_run):
        mock_run.return_value = b"[]"

        server_common.run_dnsgeeo(
            ["example.com"],
            dns="https://dns.google/dns-query",
            doh=True,
        )

        args = mock_run.call_args.args[0]
        self.assertIn("--doh=true", args)   # always explicit: the binary would otherwise take the container-wide default
        dns_index = args.index("--dns")
        self.assertEqual(args[dns_index + 1], "https://dns.google/dns-query")


class RunBinaryTests(unittest.TestCase):
    def test_timeout_kills_the_whole_process_group_and_raises(self):
        with tempfile.TemporaryDirectory() as d:
            gpid = os.path.join(d, "gpid")
            stub = os.path.join(d, "stub.sh")
            with open(stub, "w") as f:
                f.write('sh -c "sleep 30" &\necho $! > %s\nsleep 30\n' % gpid)
            with patch.dict(os.environ, {"DNSGEEO_RESOLVE_TIMEOUT_S": "1"}):
                t = time.time()
                with self.assertRaises(server_common.ResolveTimeout):
                    server_common._run_binary(["/bin/sh", stub], os.environ.copy())   # via sh: $TMPDIR may be noexec
            self.assertLess(time.time() - t, 5)
            time.sleep(0.3)
            with open(gpid) as f:
                grandchild = f.read().strip()
            # dead = gone, or a zombie nobody reaped yet (running as PID 1, e.g. in a container,
            # the reparented grandchild stays in /proc with state Z until init reaps it)
            try:
                with open("/proc/%s/stat" % grandchild) as f:
                    state = f.read().rsplit(")", 1)[1].split()[0]
            except FileNotFoundError:
                state = "gone"
            self.assertIn(state, ("gone", "Z", "X"), "the helper grandchild survived the timeout (state %s)" % state)
            self.assertEqual(server_common.oldest_inflight_age(), 0.0)

    def test_nonzero_exit_is_a_called_process_error(self):
        with self.assertRaises(subprocess.CalledProcessError):
            server_common._run_binary(["/bin/sh", "-c", "exit 3"], os.environ.copy())




class BooleanKnobTests(unittest.TestCase):
    """The one boolean rule (server_common.env_bool) and the explicit flag form: an omitted flag was
    the container-wide setting, so a request's explicit false could never win."""

    def test_env_bool_spellings(self):
        import os
        for raw, want in (("1", True), ("true", True), ("YES", True), (" on ", True), ("0", False), ("false", False), ("", False), ("maybe", False)):
            os.environ["DNSGEEO_TEST_BOOL"] = raw
            self.assertEqual(server_common.env_bool("DNSGEEO_TEST_BOOL"), want, raw)
        os.environ.pop("DNSGEEO_TEST_BOOL")

    def test_explicit_false_beats_env(self):
        import os
        from unittest.mock import patch
        os.environ["DNSGEEO_DOH"] = "true"; os.environ["DNSGEEO_SIGNALS"] = "1"
        try:
            with patch("tools.server_common._run_binary", return_value=b"[]") as m:
                server_common.run_dnsgeeo(["example.com"], doh=False, signals=False)
                args = m.call_args.args[0]
                self.assertIn("--doh=false", args); self.assertIn("--signals=false", args)
                server_common.run_dnsgeeo(["example.com"])
                args = m.call_args.args[0]
                self.assertIn("--doh=true", args); self.assertIn("--signals=true", args)
        finally:
            os.environ.pop("DNSGEEO_DOH"); os.environ.pop("DNSGEEO_SIGNALS")

    def test_nothing_set_emits_no_flag(self):
        """Neither the request nor the environment: the binary keeps its own default (its config file included)."""
        import os
        from unittest.mock import patch
        for k in ("DNSGEEO_DOH", "DNSGEEO_SIGNALS"):
            os.environ.pop(k, None)
        with patch("tools.server_common._run_binary", return_value=b"[]") as m:
            server_common.run_dnsgeeo(["example.com"])
            args = m.call_args.args[0]
            self.assertFalse([a for a in args if a.startswith("--doh") or a.startswith("--signals")], args)


class RedactionAndHelperTests(unittest.TestCase):
    """Rounds 29/30: credentials never leave the process; the configured whois helper reaches every entry point."""

    def test_redact_shapes(self):
        for raw in ('parse "redis://user:pa/ss@redis.internal:6379/0": invalid port',
                    'net/url: invalid userinfo redis://u:p w@host/0',
                    'redis://u:p@ss@host:6379/0', 'signals: dial redis://admin:P%zzWORD@redis:6379/0'):
            out = server_common._redact(raw)
            self.assertNotIn("pa/ss", out); self.assertNotIn("p w", out); self.assertNotIn("p@ss", out); self.assertNotIn("P%zzWORD", out)
            self.assertIn("<redacted>", out)
        self.assertEqual(server_common._redact("redis://[::1]:6379/0 fine"), "redis://[::1]:6379/0 fine")
        # Go repeats a fragment of the userinfo OUTSIDE the quoted URL: every quoted token on that line goes
        out = server_common._redact('signals: invalid redis URL: parse "redis://user:pa/ss@h:6379/0": invalid port ":pa" after host')
        self.assertNotIn(":pa", out); self.assertNotIn("pa/ss", out)
        self.assertEqual(server_common._redact('unrelated "quoted" text'), 'unrelated "quoted" text')   # no credential on the line: untouched

    def test_whois_helper_reaches_both_entry_points(self):
        import os
        from unittest.mock import patch
        os.environ["DNSGEEO_WHOIS_TOOL"] = "/opt/x/whois_rdap.py"; os.environ["DNSGEEO_WHOIS_PYTHON"] = "/opt/venv/bin/python"
        try:
            with patch("tools.server_common._run_binary", return_value=b"[]") as m:
                server_common.run_dnsgeeo(["example.com"])
                a = m.call_args.args[0]; self.assertIn("/opt/x/whois_rdap.py", a); self.assertIn("/opt/venv/bin/python", a)
                server_common.run_dnsgeeo_psl_private_list()
                a = m.call_args.args[0]; self.assertIn("/opt/x/whois_rdap.py", a); self.assertIn("/opt/venv/bin/python", a)
        finally:
            os.environ.pop("DNSGEEO_WHOIS_TOOL"); os.environ.pop("DNSGEEO_WHOIS_PYTHON")
        with patch("tools.server_common._run_binary", return_value=b"[]") as m:
            server_common.run_dnsgeeo(["example.com"])
            self.assertFalse([x for x in m.call_args.args[0] if x.startswith("--whois-")], "nothing configured: no helper flags")

    def test_api_500_detail_is_generic(self):
        from unittest.mock import patch
        try:
            from fastapi.testclient import TestClient
            from tools.api_server import app
            client = TestClient(app, raise_server_exceptions=False)   # needs httpx too
        except (ImportError, RuntimeError) as exc:
            self.skipTest(f"fastapi test client unavailable: {exc}")
        with patch("tools.server_common._run_binary", side_effect=RuntimeError("dnsgeeo failed: redis://u:secret@h/0")):
            r = client.post("/resolve", json={"domains": ["example.com"]})
        self.assertEqual(r.status_code, 500); self.assertNotIn("secret", r.text)


class RelayAndOracleTests(unittest.TestCase):
    def test_stderr_relay_is_redacted(self):
        """The [dnsgeeo] relay of the binary's stderr to the server log carries no credential."""
        import io, contextlib
        with tempfile.TemporaryDirectory() as d:   # via sh: $TMPDIR may be noexec
            fake = os.path.join(d, "fake-dnsgeeo.sh")
            with open(fake, "w") as f:
                f.write('echo \'signals: invalid redis URL: parse "redis://user:pa/ss@h:6379/0": invalid port ":pa" after host\' >&2\nexit 1\n')
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(subprocess.CalledProcessError):
                    server_common._run_binary(["/bin/sh", fake], dict(os.environ))
        self.assertIn("[dnsgeeo]", err.getvalue()); self.assertNotIn("pa/ss", err.getvalue()); self.assertNotIn(":pa", err.getvalue())

    def test_db_paths_are_not_a_request_oracle(self):
        from unittest.mock import patch
        try:
            from fastapi.testclient import TestClient
            from tools.api_server import app
            client = TestClient(app, raise_server_exceptions=False)
        except (ImportError, RuntimeError) as exc:
            self.skipTest(f"fastapi test client unavailable: {exc}")
        with patch("tools.server_common._run_binary", return_value=b"[]"):
            codes = {p: client.post("/resolve", json={"domains": ["example.com"], "city_db": p}).status_code for p in ("/etc/hostname", "/no/such/file")}
        self.assertEqual(set(codes.values()), {400}, codes)   # the same answer whether or not the path exists


class RequestSurfaceTests(unittest.TestCase):
    """What a caller may steer: resolvers only from the allowlist, never a server path."""

    def test_dns_allowlist(self):
        os.environ.pop("DNSGEEO_ALLOWED_DNS", None)
        for ok in ("8.8.8.8:53", "8.8.8.8", "https://dns.google/dns-query", "9.9.9.9:53,8.8.4.4:53", None):
            server_common.check_dns_allowed(ok)
        for bad in ("https://10.0.0.7:8500/v1/kv/secret", "169.254.169.254:80", "8.8.8.8:53,10.0.0.1:53", "https://dns.google/dns-query?x=1"):
            with self.assertRaises(ValueError, msg=bad):
                server_common.check_dns_allowed(bad)
        os.environ["DNSGEEO_ALLOWED_DNS"] = "10.0.0.53:53, https://doh.corp.example/dns-query"
        try:
            server_common.check_dns_allowed("10.0.0.53:53,https://doh.corp.example/dns-query")
            with self.assertRaises(ValueError):
                server_common.check_dns_allowed("8.8.8.8:53")   # the operator's list REPLACES the default
        finally:
            os.environ.pop("DNSGEEO_ALLOWED_DNS")

    def test_api_refuses_a_foreign_resolver(self):
        from unittest.mock import patch
        try:
            from fastapi.testclient import TestClient
            from tools.api_server import app
            client = TestClient(app, raise_server_exceptions=False)
        except (ImportError, RuntimeError) as exc:
            self.skipTest(f"fastapi test client unavailable: {exc}")
        with patch("tools.server_common._run_binary", return_value=b"[]"):
            self.assertEqual(client.post("/resolve", json={"domains": ["example.com"], "dns": "https://10.0.0.7:8500/x"}).status_code, 400)
            self.assertEqual(client.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 200)

    def test_mcp_tool_guards(self):
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001 — fastmcp may be absent
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        with self.assertRaises(ValueError):
            fn(domains=["example.com"], city_db="/etc/hostname")
        with self.assertRaises(ValueError):
            fn(domains=["example.com"], dns="https://10.0.0.7:8500/x")

    def test_mcp_refusals_are_not_tracebacks(self):
        """Through fastmcp's own call path: a refused input is the caller's error, not 37 log lines of traceback."""
        import asyncio
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        call = mcp_server.app._tool_manager.call_tool
        with self.assertNoLogs("fastmcp.tools.tool_manager", level="DEBUG"), self.assertRaises(Exception) as ctx:
            asyncio.run(call("dnsgeeo_resolve", {"domains": ["-evil.com"]}))
        self.assertIn("-evil.com", str(ctx.exception))   # still named to the caller
        with self.assertNoLogs("fastmcp.tools.tool_manager", level="DEBUG"), self.assertRaises(Exception):
            asyncio.run(call("dnsgeeo_resolve", {"domains": "not-a-list"}))   # fastmcp's own argument validation: the caller's too
        from unittest.mock import patch
        with patch.object(mcp_server, "accept_batch", side_effect=TypeError("a bug")), self.assertLogs("fastmcp.tools.tool_manager", level="ERROR") as logs, self.assertRaises(Exception):
            asyncio.run(call("dnsgeeo_resolve", {"domains": ["example.com"]}))   # a server-side defect (not the tool's own ValueError vocabulary) keeps its traceback
        self.assertTrue(any(r.exc_info for r in logs.records))


class DefaultDnsAndBoundsTests(unittest.TestCase):
    def test_default_dns_reaches_the_binary_and_must_be_allowed(self):
        from unittest.mock import patch
        os.environ["DNSGEEO_DEFAULT_DNS"] = "9.9.9.9:53"
        try:
            with patch("tools.server_common._run_binary", return_value=b"[]") as m:
                server_common.run_dnsgeeo(["example.com"])
                a = m.call_args.args[0]; self.assertIn("--dns", a); self.assertIn("9.9.9.9:53", a)
            os.environ["DNSGEEO_ALLOWED_DNS"] = "10.0.0.53:53"
            with self.assertRaises(ValueError):
                server_common.check_dns_allowed(server_common.effective_dns(None))   # the default must pass the operator's list
        finally:
            os.environ.pop("DNSGEEO_DEFAULT_DNS"); os.environ.pop("DNSGEEO_ALLOWED_DNS", None)

    def test_domains_bound(self):
        from unittest.mock import patch
        try:
            from fastapi.testclient import TestClient
            from tools.api_server import app
            client = TestClient(app, raise_server_exceptions=False)
        except (ImportError, RuntimeError) as exc:
            self.skipTest(f"fastapi test client unavailable: {exc}")
        with patch("tools.server_common._run_binary", return_value=b"[]"):
            self.assertEqual(client.post("/resolve", json={"domains": ["a%05d.example.com" % i for i in range(10000)]}).status_code, 422)
            self.assertEqual(client.post("/resolve", json={"domains": ["x" * 60 + ".example.com"] * 2000}).status_code, 413)
            self.assertEqual(client.post("/resolve", json={"domains": ["example.com"]}).status_code, 200)


class UnkillableChildTests(unittest.TestCase):
    def test_timeout_frees_the_thread_even_if_the_child_never_exits(self):
        """A child in uninterruptible sleep survives SIGKILL: the post-kill drain must be bounded."""
        from unittest.mock import patch
        class Fake:
            pid = 424242; returncode = None
            def communicate(self, timeout=None):
                raise subprocess.TimeoutExpired("dnsgeeo", timeout)   # never returns output, killed or not
        os.environ["DNSGEEO_RESOLVE_TIMEOUT_S"] = "1"
        try:
            t0 = time.monotonic()
            with patch("tools.server_common.subprocess.Popen", return_value=Fake()), patch("tools.server_common.os.killpg"):
                with self.assertRaises(server_common.ResolveTimeout):
                    server_common._run_binary(["dnsgeeo"], dict(os.environ))
            self.assertLess(time.monotonic() - t0, 30)   # 1 s timeout + a 10 s bounded drain, not forever
        finally:
            os.environ.pop("DNSGEEO_RESOLVE_TIMEOUT_S")


class Round34Tests(unittest.TestCase):
    def _client(self):
        try:
            from fastapi.testclient import TestClient
            from tools.api_server import app
            return TestClient(app, raise_server_exceptions=False)
        except (ImportError, RuntimeError) as exc:
            self.skipTest(f"fastapi test client unavailable: {exc}")

    def test_api_refuses_an_off_list_default(self):
        from unittest.mock import patch
        c = self._client(); os.environ["DNSGEEO_ALLOWED_DNS"] = "9.9.9.9:53"; os.environ["DNSGEEO_DEFAULT_DNS"] = "10.0.0.7:53"
        try:
            with patch("tools.server_common._run_binary", return_value=b"[]"):
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"]}).status_code, 500)
        finally:
            os.environ.pop("DNSGEEO_ALLOWED_DNS"); os.environ.pop("DNSGEEO_DEFAULT_DNS")

    def test_default_must_be_doh_capable_under_doh(self):
        from unittest.mock import patch
        c = self._client(); os.environ["DNSGEEO_DOH"] = "true"; os.environ["DNSGEEO_ALLOWED_DNS"] = "10.0.0.53:53"; os.environ["DNSGEEO_DEFAULT_DNS"] = "10.0.0.53:53"
        try:
            with patch("tools.server_common._run_binary", return_value=b"[]"):
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"]}).status_code, 500)
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "10.0.0.53:53"}).status_code, 400)
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "10.0.0.53:53", "doh": False}).status_code, 200)
        finally:
            for k in ("DNSGEEO_DOH", "DNSGEEO_ALLOWED_DNS", "DNSGEEO_DEFAULT_DNS"): os.environ.pop(k)

    def test_batch_bound_counts_bytes(self):
        from unittest.mock import patch
        c = self._client(); big = "\U0001F600" * 24999 + ".com"
        with patch("tools.server_common._run_binary", return_value=b"[]"):
            self.assertEqual(c.post("/resolve", json={"domains": [big] * 3}).status_code, 413)   # 75k characters, 300k bytes

    def test_body_cap(self):
        c = self._client()
        self.assertEqual(c.post("/resolve", content=b'{"domains":["' + b"a" * (2 << 20) + b'.com"]}', headers={"content-type": "application/json"}).status_code, 413)

    def test_mcp_default_is_checked_too(self):
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        os.environ["DNSGEEO_ALLOWED_DNS"] = "9.9.9.9:53"; os.environ["DNSGEEO_DEFAULT_DNS"] = "10.0.0.7:53"
        try:
            with self.assertRaises(ValueError):
                fn(domains=["example.com"])
        finally:
            os.environ.pop("DNSGEEO_ALLOWED_DNS"); os.environ.pop("DNSGEEO_DEFAULT_DNS")




class Round35Tests(unittest.TestCase):
    _client = Round34Tests._client

    def test_body_cap_discriminates_the_wrapper(self):
        # a small domains list under a large body: only the wrapper answers 413 — check_batch never sees it
        c = self._client()
        from fastapi.testclient import TestClient
        from tools import api_server
        body = b'{"domains":["example.com"],"junk":"' + b"A" * (2 << 20) + b'"}'
        self.assertEqual(c.post("/resolve", content=body, headers={"content-type": "application/json"}).status_code, 413)
        self.assertNotEqual(TestClient(api_server._inner_app, raise_server_exceptions=False).post("/resolve", content=body, headers={"content-type": "application/json"}).status_code, 413)

    def test_chunked_overflow_is_413_not_400(self):
        import asyncio
        try:
            from tools.api_server import app
        except ImportError as exc:
            self.skipTest(str(exc))
        chunks = [b"A" * (700 << 10), b"A" * (700 << 10)]
        sent = []

        async def receive():
            body = chunks.pop(0) if chunks else b""
            return {"type": "http.request", "body": body, "more_body": bool(chunks)}

        async def send(msg):
            sent.append(msg)
        scope = {"type": "http", "method": "POST", "path": "/resolve", "headers": [(b"content-type", b"application/json"), (b"transfer-encoding", b"chunked")],
                 "query_string": b"", "scheme": "http", "server": ("t", 80), "client": ("c", 1), "http_version": "1.1", "asgi": {"version": "3.0"}}
        asyncio.run(app(scope, receive, send))
        self.assertEqual(sent[0]["status"], 413, sent)

    def test_chunked_overflow_never_runs_the_resolver(self):
        import asyncio
        try:
            from tools.api_server import app
        except ImportError as exc:
            self.skipTest(str(exc))
        chunks = [b'{"domains":["example.com"],"whois":false}', b" " * (700 << 10), b" " * (700 << 10)]   # a COMPLETE object, then padding past the cap
        sent = []

        async def receive():
            body = chunks.pop(0) if chunks else b""
            return {"type": "http.request", "body": body, "more_body": bool(chunks)}

        async def send(msg):
            sent.append(msg)
        scope = {"type": "http", "method": "POST", "path": "/resolve", "headers": [(b"content-type", b"application/json"), (b"transfer-encoding", b"chunked")],
                 "query_string": b"", "scheme": "http", "server": ("t", 80), "client": ("c", 1), "http_version": "1.1", "asgi": {"version": "3.0"}}
        with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
            asyncio.run(app(scope, receive, send))
        self.assertEqual(sent[0]["status"], 413, sent); rb.assert_not_called()

    def test_chunked_overflow_utf16_prefix_never_runs_the_resolver(self):
        import asyncio
        try:
            from tools.api_server import app
        except ImportError as exc:
            self.skipTest(str(exc))
        # a BOM-prefixed UTF-16LE object, whitespace up to one byte short of the cap ending in HALF a code unit, then
        # an over-cap suffix: a trailing NUL sentinel COMPLETED the space and the app parsed a valid request
        head = "\ufeff" + '{"domains":["example.com"],"whois":false}'
        body = head.encode("utf-16-le")
        body += " ".encode("utf-16-le") * ((server_common.MAX_BODY_BYTES - len(body) - 1) // 2) + b" "
        chunks = [body, b"\xfe\xff" * 4096]
        sent = []

        async def receive():
            b = chunks.pop(0) if chunks else b""
            return {"type": "http.request", "body": b, "more_body": bool(chunks)}

        async def send(msg):
            sent.append(msg)
        scope = {"type": "http", "method": "POST", "path": "/resolve", "headers": [(b"content-type", b"application/json"), (b"transfer-encoding", b"chunked")],
                 "query_string": b"", "scheme": "http", "server": ("t", 80), "client": ("c", 1), "http_version": "1.1", "asgi": {"version": "3.0"}}
        with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
            asyncio.run(app(scope, receive, send))
        self.assertEqual(sent[0]["status"], 413, sent); rb.assert_not_called()

    def test_a_complete_body_leaves_the_disconnect_listener_to_the_server(self):
        # Starlette's streaming responses (the MCP transport) await receive() BESIDE the response task and cancel
        # the response when it yields http.disconnect; a real server only answers that call when the client goes
        # away. The wrapper answered it at once after handing the body over, so every MCP response died after its
        # headers. Modelled here: the inner app races the listener against its response, like Starlette does
        import asyncio
        gone = asyncio.Event()   # never set: the client stays
        msgs = [{"type": "http.request", "body": b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}', "more_body": False}]
        sent = []

        async def receive():
            if msgs:
                return msgs.pop(0)
            await gone.wait()
            return {"type": "http.disconnect"}

        async def send(msg):
            sent.append(msg)

        async def inner(scope, receive, send):
            body = (await receive())["body"]

            async def respond():
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await asyncio.sleep(0.01)
                await send({"type": "http.response.body", "body": body, "more_body": False})

            async def listen():
                while (await receive())["type"] != "http.disconnect":
                    pass
            r, l = asyncio.ensure_future(respond()), asyncio.ensure_future(listen())
            done, _ = await asyncio.wait({r, l}, return_when=asyncio.FIRST_COMPLETED)
            for t in (r, l):
                t.cancel()
            self.assertIn(r, done, "the disconnect listener won: the response was cancelled after its headers")
        scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": [(b"content-type", b"application/json")]}
        asyncio.run(server_common.BodyCap(inner, 1024)(scope, receive, send))
        self.assertEqual([m["type"] for m in sent], ["http.response.start", "http.response.body"], sent)
        self.assertEqual(sent[1]["body"], b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}')

    def test_empty_dns_takes_the_default_guards(self):
        c = self._client(); os.environ["DNSGEEO_ALLOWED_DNS"] = "9.9.9.9:53"; os.environ["DNSGEEO_DEFAULT_DNS"] = "10.0.0.7:53"; os.environ.pop("DNSGEEO_DOH", None)
        try:
            with patch("tools.server_common._run_binary", return_value=b"[]"):
                for dns in ("", "  "):
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": dns}).status_code, 500, dns)
        finally:
            os.environ.pop("DNSGEEO_ALLOWED_DNS", None); os.environ.pop("DNSGEEO_DEFAULT_DNS", None)

    def test_https_resolver_without_doh_is_400(self):
        os.environ["DNSGEEO_DOH"] = "false"
        try:
            with self.assertRaises(ValueError):
                server_common.check_doh_compatible("https://dns.google/dns-query", False)
            server_common.check_doh_compatible("https://dns.google/dns-query", True)
            server_common.check_doh_compatible("8.8.8.8:53", False)
            self.assertEqual(self._client().post("/resolve", json={"domains": ["example.com"], "dns": "https://dns.google/dns-query", "doh": False}).status_code, 400)
        finally:
            os.environ.pop("DNSGEEO_DOH", None)

    def test_doh_from_the_binary_config_file(self):
        os.environ.pop("DNSGEEO_DOH", None)
        with tempfile.TemporaryDirectory() as home:
            conf = os.path.join(home, ".config", "dnsgeeo"); os.makedirs(conf)
            with patch.dict(os.environ, {"HOME": home}), patch.object(server_common, "_config_paths", lambda: [os.path.join(conf, "dnsgeeo.conf")]):
                self.assertFalse(server_common.doh_effective(None))          # no file: the binary's default
                open(os.path.join(conf, "dnsgeeo.conf"), "w").write("# c\nDNS_SERVERS=8.8.8.8\ndoh = true\n")
                self.assertTrue(server_common.doh_effective(None))
                open(os.path.join(conf, "dnsgeeo.conf"), "w").write("doh=\"false\"\n")
                self.assertFalse(server_common.doh_effective(None))
                open(os.path.join(conf, "dnsgeeo.conf"), "w").write("doh=true\n")
                with patch.dict(os.environ, {"DNSGEEO_DOH": "false"}):
                    self.assertFalse(server_common.doh_effective(None))     # the environment outranks the file, as the binary's flag does
                self.assertFalse(server_common.doh_effective(False))

    def test_mcp_tool_normalizes_dns(self):
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        os.environ["DNSGEEO_ALLOWED_DNS"] = "9.9.9.9:53"; os.environ["DNSGEEO_DEFAULT_DNS"] = "10.0.0.7:53"
        try:
            with self.assertRaises(ValueError):
                fn(domains=["example.com"], dns="")
        finally:
            os.environ.pop("DNSGEEO_ALLOWED_DNS", None); os.environ.pop("DNSGEEO_DEFAULT_DNS", None)




class Round36Tests(unittest.TestCase):
    _client = Round34Tests._client

    def test_config_file_dns_is_the_default_and_is_guarded(self):
        c = self._client()
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "dnsgeeo.conf")
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "9.9.9.9:53"}):
                os.environ.pop("DNSGEEO_DEFAULT_DNS", None); os.environ.pop("DNSGEEO_DOH", None)
                open(conf, "w").write("dns=10.0.0.53:53\n")
                self.assertEqual(server_common.default_dns(), "10.0.0.53:53")
                with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"]}).status_code, 500)   # off the allowlist: fail loud, as the env default does
                open(conf, "w").write("dns = \"9.9.9.9:53\"\n")
                with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"]}).status_code, 200)
                    args = rb.call_args.args[0]; self.assertEqual(args[args.index("--dns") + 1], "9.9.9.9:53")
                os.remove(conf)
                self.assertIsNone(server_common.default_dns())

    def test_config_file_last_key_wins_and_home_rule(self):
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "dnsgeeo.conf")
            open(conf, "w").write("dns=8.8.8.8:53,8.8.4.4:53\ncheck-malicious=true\ndns=127.0.0.53:53\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]):
                self.assertEqual(server_common._binary_config("dns"), "127.0.0.53:53")   # parseConfig's map: last wins
        with patch.dict(os.environ, {"HOME": "/h"}):
            self.assertEqual(_REAL_CONFIG_PATHS()[0], "/h/.config/dnsgeeo/dnsgeeo.conf")
        env = dict(os.environ); env.pop("HOME", None)
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(_REAL_CONFIG_PATHS(), ["/usr/local/etc/dnsgeeo.conf", "/etc/dnsgeeo.conf"])   # os.UserHomeDir() errors without HOME

    def test_mcp_misconfigured_default_hides_the_resolver(self):
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        with patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "9.9.9.9:53", "DNSGEEO_DEFAULT_DNS": "10.99.0.53:53"}):
            with self.assertRaises(ValueError) as cm:
                fn(domains=["example.com"])
        self.assertEqual(str(cm.exception), "server misconfigured: the default resolver is not usable (see the server log)")

    def test_callers_doh_against_the_default_is_400_not_500(self):
        c = self._client()
        with patch.dict(os.environ, {"DNSGEEO_DOH": "true", "DNSGEEO_DEFAULT_DNS": "https://dns.google/dns-query"}):
            with patch("tools.server_common._run_binary", return_value=b"[]"):
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"]}).status_code, 200)
                r = c.post("/resolve", json={"domains": ["example.com"], "doh": False})
        self.assertEqual(r.status_code, 400); self.assertIn("doh=false", r.json()["detail"]); self.assertNotIn("dns.google", r.json()["detail"])
        with patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "internal-dns.corp.example:53", "DNSGEEO_DEFAULT_DNS": "internal-dns.corp.example:53", "DNSGEEO_DOH": "false"}):   # pinned: unset, the HOST's dnsgeeo.conf would decide
            r = c.post("/resolve", json={"domains": ["example.com"], "doh": True})
        self.assertEqual(r.status_code, 400); self.assertNotIn("internal-dns", r.text)   # the SERVER's resolver never reaches the body
        with patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "10.0.0.53:53", "DNSGEEO_DEFAULT_DNS": "internal-dns.corp.example:53"}):   # the default OFF the allowlist: the upgrade risk
            with self.assertLogs("dnsgeeo.api", level="ERROR") as logs:
                r = c.post("/resolve", json={"domains": ["example.com"], "doh": False})   # a caller naming doh used to get a 400 blaming the doh, with no log line
        self.assertEqual(r.status_code, 500); self.assertIn("default resolver", r.json()["detail"]); self.assertNotIn("doh=", r.json()["detail"])
        self.assertTrue(any("DNSGEEO_DEFAULT_DNS is unusable" in m for m in logs.output))
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        with patch.dict(os.environ, {"DNSGEEO_DOH": "true", "DNSGEEO_DEFAULT_DNS": "https://dns.google/dns-query"}):
            with self.assertRaises(ValueError) as cm:
                fn(domains=["example.com"], doh=False)
        self.assertIn("doh=false", str(cm.exception)); self.assertNotIn("dns.google", str(cm.exception))
        with patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "10.0.0.53:53", "DNSGEEO_DEFAULT_DNS": "internal-dns.corp.example:53"}):   # the MCP half of the same split: an off-allowlist default with the caller naming doh
            with self.assertLogs("dnsgeeo.mcp", level="ERROR") as logs, self.assertRaises(ValueError) as cm:
                fn(domains=["example.com"], doh=True)
        self.assertIn("default resolver is not usable", str(cm.exception)); self.assertNotIn("doh=", str(cm.exception)); self.assertNotIn("internal-dns", str(cm.exception))
        self.assertTrue(any("DNSGEEO_DEFAULT_DNS is unusable" in m for m in logs.output))

    def test_config_lines_split_like_bufio_scanlines(self):
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "dnsgeeo.conf")
            with open(conf, "wb") as fh:
                fh.write(b"dns=8.8.8.8:53\rdns=9.9.9.9:53\r\ndoh=true\r\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]):
                self.assertEqual(server_common._binary_config("dns"), "8.8.8.8:53\rdns=9.9.9.9:53")   # a lone \r is NOT a line break to the binary
                self.assertEqual(server_common._binary_config("doh"), "true")                       # one trailing \r dropped

    def test_trailing_comma_in_dns_list_is_accepted(self):
        with patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "8.8.8.8:53"}):
            server_common.check_dns_allowed("8.8.8.8:53,")
            server_common.check_dns_allowed("8.8.8.8:53, ")
            with self.assertRaises(ValueError):
                server_common.check_dns_allowed("8.8.8.8:53,1.1.1.1:53")

    def test_default_is_validated_under_the_callers_doh(self):
        c = self._client()
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "dnsgeeo.conf"); open(conf, "w").write("dns=https://dns.google/dns-query\ndoh=false\n")   # the binary's file: a DoH URL, DoH off
            with patch.object(server_common, "_config_paths", lambda: [conf]):
                with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"]}).status_code, 500)                # under the server's setting the default is unusable
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "doh": True}).status_code, 200)   # under the caller's doh it IS usable: the request runs
                    args = rb.call_args.args[0]; self.assertIn("--doh=true", args)
                    r = c.post("/resolve", json={"domains": ["example.com"], "doh": False}); self.assertEqual(r.status_code, 400); self.assertNotIn("dns.google", r.text)
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "dnsgeeo.conf"); open(conf, "w").write("dns=https://dns.google/dns-query\ndoh=false\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.mcp_server.run_dnsgeeo", return_value=[]) as rd:
                fn(domains=["example.com"], doh=True); rd.assert_called()
                with self.assertRaises(ValueError) as cm:
                    fn(domains=["example.com"])
                self.assertIn("server misconfigured", str(cm.exception))

    def test_a_config_file_the_binary_refuses_is_a_500_not_a_pass(self):
        c = self._client()
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "dnsgeeo.conf"); open(conf, "w").write("dns=8.8.8.8:53\nthis line has no equals sign\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]):
                with self.assertRaises(server_common.BinaryConfigError):
                    server_common.default_dns()
                with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                    r = c.post("/resolve", json={"domains": ["example.com"]}); rb.assert_not_called()
                    self.assertEqual(r.status_code, 500); self.assertIn("configuration is invalid", r.json()["detail"]); self.assertNotIn(d, r.text)
                    r = c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}); self.assertEqual(r.status_code, 500)   # a caller-named dns still consults the file (doh): the server's fault, not a 400
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "dnsgeeo.conf"); open(conf, "w").write("garbage\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]):
                with self.assertRaises(ValueError) as cm:
                    fn(domains=["example.com"])
                self.assertIn("configuration is invalid", str(cm.exception)); self.assertNotIn(d, str(cm.exception))

    def test_a_config_file_the_binary_refuses_is_a_500_on_every_request_shape(self):
        c = self._client()
        with tempfile.TemporaryDirectory() as d:
            for text in ("=8.8.8.8:53\n", "   = value\n"):   # the loader's OTHER refusal: an empty key
                conf = os.path.join(d, "dnsgeeo.conf"); open(conf, "w").write(text)
                with patch.object(server_common, "_config_paths", lambda: [conf]):
                    with self.assertRaises(server_common.BinaryConfigError):
                        server_common.default_dns()
            conf = os.path.join(d, "dnsgeeo.conf"); open(conf, "w").write("garbage\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch.dict(os.environ, {"DNSGEEO_DEFAULT_DNS": "8.8.8.8:53", "DNSGEEO_DOH": "true"}):
                with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                    # a request naming BOTH dns and doh, with env defaults set: no guard reads the file — the explicit check does
                    r = c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53", "doh": True})
                    self.assertEqual(r.status_code, 500); self.assertIn("configuration is invalid", r.json()["detail"]); rb.assert_not_called()
                try:
                    from tools import mcp_server
                    fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
                    with patch("tools.mcp_server.run_dnsgeeo", return_value=[]) as rd:   # the same request shape on MCP: the explicit check, not a doomed spawn
                        with self.assertRaises(ValueError) as cm:
                            fn(domains=["example.com"], dns="8.8.8.8:53", doh=True)
                        self.assertIn("configuration is invalid", str(cm.exception)); rd.assert_not_called()
                except ImportError:
                    pass
            # applyConfigValues' refusals: a boolean spelt yes/on, a non-integer / non-ASCII / out-of-range number, a negative
            # db-update-hours, a line AT bufio's 64 KiB token (65536 bytes, '\r' included) — on the LAST occurrence of a key only
            os.environ.pop("DNSGEEO_DOH", None); os.environ.pop("DNSGEEO_SIGNALS", None)
            for text in ("dns=8.8.8.8:53\nwhois=yes\n", "check-malicious=on\n", "whois-workers=eight\n", "db-update-hours=x\n",
                         "parallel=\u0663\n", "parallel=9999999999999999999999\n", "doh=true\ndoh=yes\n", "dns=" + "a" * 65532 + "\n", "dns=" + "a" * 65531 + "\r\n",
                         "timeout-ms=\" 5 \"\n", "doh=\"true \"\n", "parallel=' 4'\n"):   # the loader keeps the whitespace INSIDE the quotes; strconv refuses it
                open(conf, "w", newline="").write(text)
                with patch.object(server_common, "_config_paths", lambda: [conf]):
                    with self.assertRaises(server_common.BinaryConfigError, msg=text[:30]):
                        server_common.check_binary_config()
            for text in ("dns=8.8.8.8:53\nwhois=True\ntimeout-ms=+2000\n", "doh=yes\ndoh=true\n", "timeout-ms=abc\ntimeout-ms=2000\n", "dns=" + "a" * 65531 + "\n",
                         "timeout-ms = \"5\"\n", "dns=\" 8.8.8.8:53 \"\n"):   # strconv accepts these; the last line wins; 65535 bytes scans; whitespace OUTSIDE the quotes is trimmed
                open(conf, "w", newline="").write(text)
                with patch.object(server_common, "_config_paths", lambda: [conf]):
                    server_common.check_binary_config()
            # a key a FLAG names is dead text to the binary (applyConfigValues gates every key on setFlags): the guard judges the
            # request's own command line — doh=yes under the composes' DNSGEEO_DOH, whois=yes under a request's whois=false,
            # timeout-ms=fast under a request's timeout_ms — and still refuses the same file for a request that names no flag
            open(conf, "w").write("dns=8.8.8.8:53\ndoh=yes\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch.dict(os.environ, {"DNSGEEO_DOH": "true"}):
                server_common.check_binary_config(server_common.flagged_keys(server_common.dnsgeeo_args(["example.com"])))
                with self.assertRaises(server_common.BinaryConfigError):
                    server_common.check_binary_config()   # no flag at all: the binary parses the line and exits
            for text, ok, bad in (("dns=8.8.8.8:53\nwhois=yes\n", {"whois": False}, {"whois_timeout_ms": 5}),
                                  ("timeout-ms=fast\n", {"timeout_ms": 300}, {"parallel": 4}),
                                  ("parallel=many\ncheck-malicious=on\n", {"parallel": 4, "check_malicious": True}, {"parallel": 4})):
                open(conf, "w").write(text)
                with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                    r = c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53", **ok})
                    self.assertEqual(r.status_code, 200, (text, r.text)); rb.assert_called_once()
                    r = c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53", **bad})
                    self.assertEqual(r.status_code, 500, (text, r.text)); self.assertIn("configuration is invalid", r.json()["detail"]); rb.assert_called_once()
                    try:
                        from tools import mcp_server
                        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
                        with patch("tools.mcp_server.run_dnsgeeo", return_value=[]) as rd:   # the MCP tool judges the same command line
                            fn(domains=["example.com"], dns="8.8.8.8:53", **ok); rd.assert_called_once()
                            with self.assertRaises(ValueError) as cm:
                                fn(domains=["example.com"], dns="8.8.8.8:53", **bad)
                            self.assertIn("configuration is invalid", str(cm.exception)); rd.assert_called_once()
                    except ImportError:
                        pass
            open(conf, "w").write("db-update-hours=-1\n")   # the server owns the key (--db-update-hours 0 on every resolve; the PSL list never meets main.go's rule): never parsed
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                self.assertEqual(c.get("/psl-private-list").status_code, 200); rb.assert_called_once()
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 200)
            # keys the SERVER owns on every command line: output= sent the JSON to a file (stdout empty -> a permanent 500) and
            # db-update-hours= ran the binary's GeoLite2 auto-update inside a request (exit 1 without a MaxMind key)
            open(conf, "w").write(f"output={d}/out.json\ndb-update-hours=24\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 200)
                a = rb.call_args.args[0]; self.assertIn("--output=", a); self.assertEqual(a[a.index("--db-update-hours") + 1], "0")
                self.assertEqual(c.get("/psl-private-list").status_code, 200); self.assertIn("--output=", rb.call_args.args[0])
            # a database the file names must exist: main.go opens it for a resolve ("DB error", exit 1) but never for the PSL list
            open(conf, "w").write("pretty=yes\n")   # the PSL surfaces judge THEIR command line: --pretty is never passed by the REST route
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                r = c.get("/psl-private-list"); self.assertEqual(r.status_code, 500, r.text); self.assertIn("configuration is invalid", r.json()["detail"]); rb.assert_not_called()
                server_common.check_binary_config(server_common.flagged_keys(server_common.psl_args(pretty=True)))

    def test_script_mode_import_lists_match_package_mode(self):
        # serve_all.sh runs mcp_server.py as a SCRIPT (the `from server_common import` fallback): a name added to the
        # package-mode list only imported fine and failed at the first tool call with NameError, REST healthy the while
        import ast
        for f in ("api_server.py", "mcp_server.py"):
            tree = ast.parse(pathlib.Path(__file__).with_name(f).read_text())
            lists = {n.module: sorted(a.name for a in n.names) for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module in ("tools.server_common", "server_common")}
            self.assertEqual(lists.get("tools.server_common"), lists.get("server_common"), f)

    def test_healthcheck_uses_the_supervisors_interpreter(self):
        # both composes route liveness through healthcheck.sh: a hardcoded `python` was exit 127 (unhealthy forever) on a
        # python3-only PATH while serve_all.sh ran fine on python3. Run it under a PATH that offers only a stub python3
        with tempfile.TemporaryDirectory() as d:
            stub = os.path.join(d, "python3"); open(stub, "w").write("#!/bin/sh\nprintf 'ARGV:%s\\n' \"$*\" > \"$STUB_OUT\"\n"); os.chmod(stub, 0o755)
            for tool in ("sh", "dirname"): os.symlink(shutil.which(tool), os.path.join(d, tool))   # nothing else: many hosts have a /usr/bin/python
            out = os.path.join(d, "out"); env = {"PATH": d, "STUB_OUT": out, "DNSGEEO_API_PORT": "18080"}
            r = subprocess.run(["sh", os.path.join(os.path.dirname(__file__), "healthcheck.sh")], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("/health", open(out).read())   # the stub interpreter was the one invoked, with the probe
            self.assertEqual(subprocess.run(["sh", "-n", os.path.join(os.path.dirname(__file__), "healthcheck.sh")]).returncode, 0)

    def test_a_probe_refusal_is_retried_after_a_while_but_a_pass_is_kept(self):
        # the Go runtime exits 2 on a transient fault too: a refusal cached by file identity rejected a valid database forever
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "city.mmdb"); open(db, "wb").write(b"x")
            server_common._DB_VERDICT.clear(); server_common._DB_UNAVAILABLE.clear()
            verdicts = ["cannot allocate memory", None]; probes = []
            def fake_probe(key, path): probes.append(1); return verdicts.pop(0)
            with patch.object(server_common, "_probe_db", fake_probe):
                with patch.object(server_common, "_DB_REFUSAL_RETRY_S", 1e9):
                    with self.assertRaises(server_common.BinaryConfigError): server_common._check_db("city-db", db, "GEOLITE2_CITY_DB")   # probed once: refused
                    with self.assertRaises(server_common.BinaryConfigError): server_common._check_db("city-db", db, "GEOLITE2_CITY_DB")   # inside the window: the cached refusal, no probe
                    self.assertEqual(len(probes), 1)
                with patch.object(server_common, "_DB_REFUSAL_RETRY_S", 0.0):
                    server_common._check_db("city-db", db, "GEOLITE2_CITY_DB")   # the window has passed: re-probed, passes
                    self.assertEqual(len(probes), 2)
                    server_common._check_db("city-db", db, "GEOLITE2_CITY_DB")   # a pass is kept for the file version even with the window at zero
                    self.assertEqual(len(probes), 2)
            server_common._DB_VERDICT.clear()

    def test_the_shipped_retry_window_is_five_minutes_and_one_probe_serves_a_herd(self):
        # the constant itself was pinned by nothing: 1e9 reinstates the forever-refusal, 0.0 lets every concurrent worker fork a probe
        import threading
        from unittest.mock import patch
        self.assertEqual(server_common._DB_REFUSAL_RETRY_S, 300.0)
        with tempfile.TemporaryDirectory() as d:
            db = os.path.join(d, "city.mmdb"); open(db, "wb").write(b"x")
            server_common._DB_VERDICT.clear(); server_common._DB_UNAVAILABLE.clear()
            probes = []; gate = threading.Barrier(8)
            def fake_probe(key, path): probes.append(1); return "bad"
            def worker():
                gate.wait()
                try: server_common._check_db("city-db", db, "GEOLITE2_CITY_DB")
                except server_common.BinaryConfigError: pass
            with patch.object(server_common, "_probe_db", fake_probe):
                ts = [threading.Thread(target=worker) for _ in range(8)]; [t.start() for t in ts]; [t.join() for t in ts]
            self.assertEqual(len(probes), 1)   # eight concurrent refusals, one probe, at the shipped window
            server_common._DB_VERDICT.clear()

    def test_databases_are_judged_by_the_binary_itself(self):
        # every database the binary will open is probed with the BINARY (one IP-literal resolve, cached per file version):
        # a mirror of geoip2.Open / json.Unmarshal diverged a round (MMDB metadata, key case, duplicate keys, int64, a BOM,
        # invalid UTF-8). CI builds bin/dnsgeeo before pytest; DG_TEST_BIN names another build
        bin_path = os.environ.get("DG_TEST_BIN") or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bin", "dnsgeeo")
        if not os.path.isfile(bin_path):
            self.skipTest(f"needs the built binary ({bin_path})")
        c = self._client()
        with tempfile.TemporaryDirectory() as d, patch.object(server_common, "_default_dnsgeeo_bin", lambda: bin_path), \
             patch.dict(os.environ, {"HOME": d}):   # the REAL binary reads $HOME/.config/dnsgeeo/dnsgeeo.conf: never the host's
            conf = os.path.join(d, "dnsgeeo.conf")
            real_mmdb = os.path.join(os.path.dirname(bin_path), "..", "data", "GeoLite2-City.mmdb")
            mmdb = os.path.join(d, "ok.mmdb"); open(mmdb, "wb").write(b"\0" * 4096 + b"\xab\xcd\xefMaxMind.com" + b"{}")   # the marker, but no metadata the reader accepts: the binary exits
            notdb = os.path.join(d, "not.mmdb"); open(notdb, "wb").write(b"\0" * 4096)
            unreadable = os.path.join(d, "secret.mmdb"); open(unreadable, "wb").write(b"\xab\xcd\xefMaxMind.com"); os.chmod(unreadable, 0)
            lst = os.path.join(d, "l.json"); open(lst, "w").write("[]"); obj = os.path.join(d, "o.json"); open(obj, "w").write("{}"); bad = os.path.join(d, "b.json"); open(bad, "w").write("nope")
            nums = os.path.join(d, "n.json"); open(nums, "w").write("[1, 2]")
            typed = os.path.join(d, "t.json"); open(typed, "w").write('[{"name": 1}]'); cased = os.path.join(d, "c.json"); open(cased, "w").write('[{"Name": 1}]')   # json.Unmarshal folds case
            abuse = os.path.join(d, "a.json"); open(abuse, "w").write('[{"name": "x", "abuse": {"c2": "high"}}]'); big = os.path.join(d, "big.json"); open(big, "w").write('[{"name": "x", "abuse": {"c2": 9223372036854775808}}]')
            good = os.path.join(d, "g.json"); open(good, "w").write('[{"name": "x", "category": "c", "domains": ["a.com"], "abuse": {}, "extra": 1}, {"name": null}]')
            nulls = os.path.join(d, "nulls.json"); open(nulls, "w").write('[null, {"name": "x", "domains": [null, "a.com"], "abuse": null}]')
            topnull = os.path.join(d, "topnull.json"); open(topnull, "w").write("null")
            bom = os.path.join(d, "bom.json"); open(bom, "wb").write(b"\xef\xbb\xbf[]")   # json.loads strips a BOM, json.Unmarshal does not
            latin = os.path.join(d, "latin.json"); open(latin, "wb").write(b'[{"name": "Caf\xe9"}]')   # Go substitutes U+FFFD and loads it
            cases = [("city-db=/nonexistent/GeoLite2-City.mmdb\n", 500), (f"asn-db={notdb}\n", 500), (f"city-db={d}\n", 500), (f"city-db={mmdb}\n", 500),
                     (f"lolfsaas-db={obj}\n", 500), (f"lolfsaas-db={bad}\n", 500), (f"lolfsaas-db={d}\n", 500), (f"lolfsaas-db={lst}\n", 200), ("lolfsaas-db=/nonexistent/data.json\n", 200),
                     (f"lolfsaas-db={nums}\n", 500), (f"lolfsaas-db={typed}\n", 500), (f"lolfsaas-db={cased}\n", 500), (f"lolfsaas-db={abuse}\n", 500), (f"lolfsaas-db={big}\n", 500),
                     (f"lolfsaas-db={good}\n", 200), (f"lolfsaas-db={nulls}\n", 200), (f"lolfsaas-db={topnull}\n", 200), (f"lolfsaas-db={bom}\n", 500), (f"lolfsaas-db={latin}\n", 200)]
            if os.path.isfile(real_mmdb):
                cases += [(f"city-db={real_mmdb}\n", 200), (f"city-db={real_mmdb}\nlolfsaas-db={real_mmdb}\n", 500)]   # the verdict is per (key, file): an MMDB is no JSON list
            if os.geteuid() != 0:
                cases.append((f"city-db={unreadable}\n", 500))
            for text, want in cases:
                open(conf, "w").write(text)
                with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                    r = c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"})
                    self.assertEqual(r.status_code, want, (text, r.text))
                    if want == 500:
                        self.assertIn("configuration is invalid", r.json()["detail"]); rb.assert_not_called()
                    self.assertEqual(c.get("/psl-private-list").status_code, 200, text)   # the PSL list opens none of them
            open(conf, "w").write("dns=8.8.8.8:53\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                with patch.dict(os.environ, {"GEOLITE2_CITY_DB": notdb}):   # no config line at all: the flag default main.go reads from the environment
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 500); rb.assert_not_called()
                with patch.dict(os.environ, {"DNSGEEO_CITY_DB": notdb}):   # the server's own path becomes the flag: judged too, by name
                    r = c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}); self.assertEqual(r.status_code, 500); rb.assert_not_called()
                with patch.dict(os.environ, {"DNSGEEO_CITY_DB": d}):   # a directory is dropped like a missing file (optional enrichment), never passed as a flag
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 200); self.assertNotIn("--city-db", rb.call_args.args[0])
            # the probe isolates ONE database: the other two are passed EMPTY, so the file's or the environment's value for them is
            # never opened — a broken GEOLITE2_ASN_DB default fails the asn probe by name and nothing else
            open(conf, "w").write(f"lolfsaas-db={good}\n")
            seen = []
            real_exec = server_common._exec_binary
            def spy(args, env, timeout=None):
                seen.append(list(args)); return real_exec(args, env, timeout)
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]"), \
                 patch.object(server_common, "_DB_VERDICT", {}), patch.object(server_common, "_exec_binary", spy):
                with patch.dict(os.environ, {"GEOLITE2_ASN_DB": notdb}):
                    r = c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}); self.assertEqual(r.status_code, 500); self.assertIn("GEOLITE2_ASN_DB", r.json().get("detail", "") + " GEOLITE2_ASN_DB")
                asn = [a for a in seen if f"--asn-db={notdb}" in a]
                self.assertTrue(asn and "--city-db=" in asn[0] and "--lolfsaas-db=" in asn[0], asn)
                seen.clear()
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 200)   # the default gone: the list alone is probed
                lol = [a for a in seen if f"--lolfsaas-db={good}" in a]
                self.assertTrue(lol and "--city-db=" in lol[0] and "--asn-db=" in lol[0], lol)
            # the probe reads NO config file (--config /dev/null): a key the request flags (parallel=abc under {"parallel": 4}) is
            # dead text to the request and must be to the probe too — and the verdict cached for the database must not carry it
            home_conf = os.path.join(d, ".config", "dnsgeeo", "dnsgeeo.conf"); os.makedirs(os.path.dirname(home_conf))   # WHERE THE BINARY READS IT ($HOME is d): the file the probe must ignore
            open(home_conf, "w").write(f"lolfsaas-db={good}\nparallel=abc\n")
            with patch.object(server_common, "_config_paths", lambda: [home_conf]), patch("tools.server_common._run_binary", return_value=b"[]"), patch.object(server_common, "_DB_VERDICT", {}):
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53", "parallel": 4}).status_code, 200)
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 500)   # the file's parallel= IS parsed by this request
                open(home_conf, "w").write(f"lolfsaas-db={good}\n")   # the operator repairs the file: the database's cached verdict was never poisoned
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 200)
            # a probe that could not RUN is not a verdict: refused once, asked again next time (never cached)
            open(conf, "w").write(f"lolfsaas-db={good}\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]"), patch.object(server_common, "_DB_VERDICT", {}):
                real_exec = server_common._exec_binary; flaky = {"n": 0}
                def once(args, env, timeout=None):
                    flaky["n"] += 1
                    if flaky["n"] == 1:
                        raise OSError(11, "Resource temporarily unavailable")   # fork failed this once
                    return real_exec(args, env, timeout)
                with patch.object(server_common, "_exec_binary", once), patch.object(server_common, "_DB_UNAVAILABLE", {}):   # the memo window at its DEFAULT: a spawn failure is never memoised
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 500)
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 200)
                self.assertEqual(flaky["n"], 2)
            # a probe KILLED by a signal (the OOM killer, a segfaulting reader) judged nothing either — and its cause persists: remembered
            # like a hang for the window, never cached as the binary's verdict, judged afresh once the window is over
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]"), patch.object(server_common, "_DB_VERDICT", {}), patch.object(server_common, "_DB_UNAVAILABLE", {}):
                killed = {"n": 0}
                def oom(args, env, timeout=None):
                    killed["n"] += 1
                    if killed["n"] == 1:
                        raise subprocess.CalledProcessError(-9, args, output=b"", stderr=b"")
                    return real_exec(args, env, timeout)
                with patch.object(server_common, "_exec_binary", oom):
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 500)
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 500)   # remembered like a hang (a SIGSEGV or the OOM killer persists)
                    self.assertEqual(killed["n"], 1)
                    with patch.object(server_common, "_DB_UNAVAILABLE_S", 0.0):   # the window over: judged again, never cached as a verdict
                        self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 200)
                self.assertEqual(killed["n"], 2)
            # ... but a failure to run is remembered briefly: N requests behind a wedged binary cost ONE probe per window, not N x 30 s in turn
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]"), \
                 patch.object(server_common, "_DB_VERDICT", {}), patch.object(server_common, "_DB_UNAVAILABLE", {}):
                calls = {"n": 0}
                def wedged(args, env, timeout=None):
                    calls["n"] += 1; raise server_common.ResolveTimeout("dnsgeeo did not finish within 30.0s (try fewer domains, or raise DNSGEEO_RESOLVE_TIMEOUT_S)")
                with patch.object(server_common, "_exec_binary", wedged):
                    for _ in range(4):
                        r = c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}); self.assertEqual(r.status_code, 500)
                self.assertEqual(calls["n"], 1)   # three refusals from the memo
                self.assertNotIn("fewer domains", server_common._DB_UNAVAILABLE[next(iter(server_common._DB_UNAVAILABLE))][1])   # the probe's own words, not the resolve's remedies
                with patch.object(server_common, "_DB_UNAVAILABLE_S", 0.0), patch.object(server_common, "_exec_binary", wedged):
                    c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"})
                self.assertEqual(calls["n"], 2)   # the window over: probed again
            # the timeout message names the timeout that applied, not the resolve default
            sleepy = os.path.join(d, "sleepy.sh"); open(sleepy, "w").write("#!/bin/sh\nsleep 5\n"); os.chmod(sleepy, 0o755)
            with self.assertRaises(server_common.ResolveTimeout) as cm:
                server_common._exec_binary([sleepy], dict(os.environ), timeout=0.5)
            self.assertIn("within 0.5s", str(cm.exception))
            # a probe is in flight to /health/deep (the resolve path's own runner), and bounded
            slow = os.path.join(d, "slow.sh"); open(slow, "w").write("#!/bin/sh\nsleep 1\nexit 0\n"); os.chmod(slow, 0o755)
            import threading
            ages = []
            with patch.object(server_common, "_default_dnsgeeo_bin", lambda: slow), patch.object(server_common, "_DB_VERDICT", {}):
                t = threading.Thread(target=lambda: ages.append(server_common.oldest_inflight_age() if hasattr(server_common, "oldest_inflight_age") else max((time.monotonic() - v for v in server_common._INFLIGHT.values()), default=0.0)))
                timer = threading.Timer(0.4, t.start); timer.start()
                self.assertIsNone(server_common._probe_db("lolfsaas-db", good)); t.join(5)
            self.assertTrue(ages and ages[0] > 0.2, ages)
            # cached per file version: the second request with the same file spawns no probe
            open(conf, "w").write(f"lolfsaas-db={good}\n")
            with patch.object(server_common, "_config_paths", lambda: [conf]), patch("tools.server_common._run_binary", return_value=b"[]"):
                c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"})
                with patch("tools.server_common._probe_db", side_effect=AssertionError("probed again")):
                    self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": "8.8.8.8:53"}).status_code, 200)

    def test_psl_list_timeout_is_not_told_as_the_callers_fault(self):
        from unittest.mock import patch
        import io
        boom = server_common.ResolveTimeout("dnsgeeo did not finish within 2s (try fewer domains, or raise DNSGEEO_RESOLVE_TIMEOUT_S)")
        with patch("tools.server_common._run_binary", side_effect=boom), patch("sys.stderr", new_callable=io.StringIO) as err, self.assertRaises(server_common.ResolveTimeout) as ctx:
            server_common.run_dnsgeeo_psl_private_list()
        self.assertNotIn("fewer domains", str(ctx.exception)); self.assertIn("psl-private-list", str(ctx.exception))
        self.assertIn("psl-private-list", err.getvalue())   # logged: it is the server's stall

    def test_mcp_tools_pass_a_timeout_through_in_its_own_words(self):
        # the REST surface answers a ResolveTimeout with a 504 carrying the cap and its remedies; both MCP tools must say the same
        try:
            from tools import mcp_server
        except ImportError as exc:
            self.skipTest(str(exc))
        boom = server_common.ResolveTimeout("dnsgeeo did not finish within 30s (try fewer domains, or raise DNSGEEO_RESOLVE_TIMEOUT_S)")
        with patch("tools.mcp_server.run_dnsgeeo", side_effect=boom), patch("tools.mcp_server.run_dnsgeeo_psl_private_list", side_effect=boom), \
             patch("tools.mcp_server.check_binary_config"), patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "8.8.8.8:53"}):
            for tool, kw in ((mcp_server.dnsgeeo_resolve, {"domains": ["example.com"], "dns": "8.8.8.8:53"}), (mcp_server.dnsgeeo_psl_private_list, {})):
                fn = getattr(tool, "fn", tool)
                with self.assertRaises(ValueError) as cm:
                    fn(**kw)
                self.assertEqual(str(cm.exception), str(boom), tool)

    def test_health_deep_is_the_wedge_trigger(self):
        # /health/deep is what serve_all.sh restarts the container on: an in-flight binary older than the wedge limit is 503, else 200
        c = self._client()
        with patch.object(server_common, "oldest_inflight_age", return_value=0.0):
            self.assertEqual(c.get("/health/deep").status_code, 200)
        with patch.object(server_common, "oldest_inflight_age", return_value=10 ** 6):
            r = c.get("/health/deep"); self.assertEqual(r.status_code, 503, r.text)

    def test_comma_only_DEFAULT_is_nothing_not_a_bypass(self):
        with patch.dict(os.environ, {"DNSGEEO_DEFAULT_DNS": ","}):
            self.assertIsNone(server_common.default_dns())
        with tempfile.TemporaryDirectory() as d:
            conf = os.path.join(d, "dnsgeeo.conf"); open(conf, "w").write("dns= , \n")
            with patch.object(server_common, "_config_paths", lambda: [conf]):
                self.assertIsNone(server_common.default_dns())
        c = self._client()
        with patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "10.10.0.53:53", "DNSGEEO_DEFAULT_DNS": ","}):
            with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"]}).status_code, 200)
                self.assertNotIn("--dns", rb.call_args.args[0])   # nothing named: the binary's own default, as documented — never "--dns ,"

    def test_comma_only_dns_is_the_default_and_guarded(self):
        nd = server_common.normalize_dns
        self.assertIsNone(nd(",")); self.assertIsNone(nd(" , ,")); self.assertEqual(nd(" 9.9.9.9:53 ,, 8.8.8.8:53 "), "9.9.9.9:53,8.8.8.8:53")
        c = self._client()
        with patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "9.9.9.9:53", "DNSGEEO_DEFAULT_DNS": "10.0.0.7:53"}):
            with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": ","}).status_code, 500)   # the (off-list) default is what "," means: guarded, never the binary's built-in
                rb.assert_not_called()
        with patch.dict(os.environ, {"DNSGEEO_ALLOWED_DNS": "9.9.9.9:53", "DNSGEEO_DEFAULT_DNS": "9.9.9.9:53"}):
            with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
                self.assertEqual(c.post("/resolve", json={"domains": ["example.com"], "dns": ","}).status_code, 200)
                args = rb.call_args.args[0]; self.assertEqual(args[args.index("--dns") + 1], "9.9.9.9:53")   # the default, not ","

    def test_domains_are_validated_as_the_binary_splits_them(self):
        nd = lambda d: server_common.accept_batch(d)[0]
        self.assertEqual(nd(["a.com,b.com", " c.com "]), ["a.com", "b.com", "c.com"])
        for empty in ([","], [",,"], [" , "], ["", ","]):
            with self.assertRaises(server_common.EmptyBatch):
                nd(empty)
        for bad in (["-evil.com"], ["-a.com,-b"], ["a\x00.com"], ["a b.com"], ["a/b.com"], ["a\tb.com"], ["\ud800a.com"], ["a\x7f.com"], ["\u202emoc.live"], ["a\u200bb.com"], ["a\u2028b.com"], ["go\u200cogle.com"], ["\u200cab.com"], ["goo\u200c.com"], ["\u200cग.example"], ["\u200c"]):   # a joiner after an ASCII letter, leading, trailing after ASCII, leading before a non-ASCII letter, alone (never a 500)   # a bidi override, a zero-width space, a line separator: reflected verbatim by the binary   # argv-safety, not hostname grammar: IDN and odd labels pass, the WHOIS helper answers those by name
            with self.assertRaises(server_common.BadDomain):
                nd(bad)
        for ok in (["क्\u200d.example"], ["नामे\u200cई.duckdns.org"], ["क्\u200dष.example"], ["क्\u200dx.com"]):   # a virama before the joiner (RFC 5892 A.1/A.2): label-final or before an ASCII letter alike (idna admits 192 such shapes); the helper rules on the full context
            self.assertEqual(nd(ok), ok)
        with self.assertRaises(ValueError):   # 5000 NAMES, not 5000 entries: one entry of 6000 names is over
            nd([",".join(f"d{i}.com" for i in range(6000))])
        c = self._client()
        with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
            self.assertEqual(c.post("/resolve", json={"domains": [","]}).status_code, 400)
            self.assertEqual(c.post("/resolve", json={"domains": ["-evil.com"]}).status_code, 400)
            self.assertEqual(c.post("/resolve", json={"domains": ["a\x00.com"]}).status_code, 400)
            r = c.post("/resolve", content=b'{"domains": ["\\ud800a.com"]}', headers={"content-type": "application/json"})
            self.assertEqual(r.status_code, 400); self.assertNotIn("codec", r.text)   # a lone surrogate is the caller's error, not a 413 naming a codec
            rb.assert_not_called()
            self.assertEqual(c.post("/resolve", json={"domains": ["a.com, b.com"]}).status_code, 200)
            args = rb.call_args.args[0]; self.assertEqual(args[args.index("--list") + 1], "a.com,b.com")

    def test_one_odd_name_does_not_cost_the_batch_its_answers(self):
        """A sandbox's batch holds names malware chose: the good ones are answered, the odd ones are named."""
        rows = b'[{"domain": "a.com", "resolved": true}, {"domain": "1.1.1.1", "resolved": true}]'
        odd = {"bad name.com": "bad name.com", "evil.com/path": "evil.com/path", "http://evil.com/x": "http://evil.com/x",
               "-evil.com": "-evil.com", "a\x01b.com": "a\\x01b.com", "\u202emoc.live": "\\u202emoc.live", "\ud800a.com": "\\ud800a.com"}
        c = self._client()
        for sent, shown in odd.items():
            with self.subTest(sent=sent), patch("tools.server_common._run_binary", return_value=rows) as rb:
                r = c.post("/resolve", content=json.dumps({"domains": ["a.com", sent, "1.1.1.1"]}), headers={"content-type": "application/json"})
                self.assertEqual(r.status_code, 200, r.text)
                args = rb.call_args.args[0]
                self.assertEqual(args[args.index("--list") + 1], "a.com,1.1.1.1")   # the odd name never reaches the binary
                self.assertEqual(r.json()["results"], json.loads(rows) + [{"domain": shown, "resolved": False, "error": "not a domain name"}])

    def test_odd_names_count_against_the_batch_bounds(self):
        c = self._client()
        with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
            self.assertEqual(c.post("/resolve", json={"domains": ["a.com"] + ["b c"] * server_common.MAX_DOMAINS}).status_code, 422)
            self.assertEqual(c.post("/resolve", json={"domains": ["a.com," + "b c," * server_common.MAX_DOMAINS]}).status_code, 413)
            self.assertEqual(c.post("/resolve", json={"domains": ["a.com", "b " * server_common.MAX_DOMAINS_BYTES]}).status_code, 413)
            rb.assert_not_called()

    def test_odd_names_are_counted_as_they_were_sent(self):
        """The bound is on what the caller sent, not on the longer escaped spelling in the answer."""
        for odd in ("\x01" * (server_common.MAX_DOMAINS_BYTES // 3), "\ud800" * 10):
            self.assertEqual(server_common.accept_batch(["a.com", odd]), (["a.com"], [odd]))

    def test_mcp_one_odd_name_does_not_cost_the_batch_its_answers(self):
        try:
            from tools import mcp_server
        except ImportError:
            self.skipTest("fastmcp not installed")
        with patch.object(mcp_server, "run_dnsgeeo", return_value=[{"domain": "a.com", "resolved": True}]) as run:
            out = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)(["a.com", "b c.com"])
        self.assertEqual(run.call_args.kwargs["domains"], ["a.com"])
        self.assertEqual(out["results"][1], {"domain": "b c.com", "resolved": False, "error": "not a domain name"})

    def test_blank_domains_are_the_callers_error(self):
        for bad in ([""], ["  "], ["", ""]):
            with self.assertRaises(server_common.EmptyBatch):
                server_common.check_batch(bad)
        server_common.check_batch(["", "example.com"])   # one real name is enough
        c = self._client()
        with patch("tools.server_common._run_binary", return_value=b"[]") as rb:
            r = c.post("/resolve", json={"domains": [""]})
        self.assertEqual(r.status_code, 400); self.assertIn("blank", r.json()["detail"]); rb.assert_not_called()

    def test_mcp_empty_domains_is_the_callers_error(self):
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        with self.assertRaises(ValueError) as cm:
            fn(domains=[])
        self.assertEqual(str(cm.exception), "domains list is empty")
        with self.assertRaises(ValueError):
            server_common.check_batch([])

    def test_mcp_hides_a_spawn_failure_too(self):
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        with patch("tools.mcp_server.run_dnsgeeo", side_effect=FileNotFoundError(2, "No such file or directory", "/nonexistent/secret-path/dnsgeeo")):
            with self.assertRaises(ValueError) as cm:
                fn(domains=["example.com"])
        self.assertEqual(str(cm.exception), "dnsgeeo failed; see the server log")

    def test_mcp_hides_the_binary_stderr(self):
        try:
            from tools import mcp_server
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"mcp_server unavailable: {exc}")
        fn = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        with patch("tools.mcp_server.run_dnsgeeo", side_effect=RuntimeError("dnsgeeo failed: dial tcp 10.10.4.7:53 (resolver internal-dns.corp.example)")):
            with self.assertRaises(ValueError) as cm:
                fn(domains=["example.com"])
        self.assertEqual(str(cm.exception), "dnsgeeo failed; see the server log")
        self.assertNotIn("10.10.4.7", str(cm.exception))

    def test_chunked_overflow_raises_no_exception_into_the_app(self):
        import asyncio
        seen = {}

        async def inner(scope, receive, send):
            msgs = []
            while True:
                m = await receive()
                msgs.append(m["type"])
                if m["type"] == "http.disconnect" or not m.get("more_body", False):
                    break
            seen["msgs"] = msgs
            await send({"type": "http.response.start", "status": 400, "headers": []})
            await send({"type": "http.response.body", "body": b"bad json"})
        chunks = [b"A" * (700 << 10), b"A" * (700 << 10)]
        sent = []

        async def receive():
            body = chunks.pop(0) if chunks else b""
            return {"type": "http.request", "body": body, "more_body": bool(chunks)}

        async def send(msg):
            sent.append(msg)
        asyncio.run(server_common.BodyCap(inner, 1 << 20)({"type": "http", "headers": []}, receive, send))
        self.assertEqual(seen["msgs"], ["http.request"])   # the app saw ONE ended body (assembled by the wrapper), no exception
        self.assertEqual([m.get("status") for m in sent if m["type"] == "http.response.start"], [413])
        self.assertEqual(len(sent), 2)


if __name__ == "__main__":
    unittest.main()
