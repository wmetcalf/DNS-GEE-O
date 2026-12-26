import time
import urllib.request
import pathlib
import sys
import tempfile
import textwrap
import os
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import data_refresh


class PSLPrivateEntryTests(unittest.TestCase):
    def test_iter_psl_private_entries_preserves_owner_comments(self):
        psl_text = textwrap.dedent("""
            // ===BEGIN ICANN DOMAINS===
            com
            // ===BEGIN PRIVATE DOMAINS===
            // GitHub, Inc.: https://github.com
            github.io
            // Heroku, Inc.
            *.herokuapp.com
            !ignored.herokuapp.com
            """).strip()

        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write(psl_text)
            psl_path = handle.name

        try:
            entries = list(data_refresh.iter_psl_private_entries(psl_path))
        finally:
            pathlib.Path(psl_path).unlink(missing_ok=True)

        self.assertEqual(
            entries,
            [
                ("github.io", "GitHub, Inc."),
                ("herokuapp.com", "Heroku, Inc."),
                ("ignored.herokuapp.com", "Heroku, Inc."),
            ],
        )




class ContentLengthTests(unittest.TestCase):
    """Truncation detection in BOTH downloaders (rounds 17/22/32): the declared length is honoured for
    the shapes http.client really produces, and a short body never replaces a good file."""

    class _R:
        def __init__(self, body, cl):
            import io
            self.b = io.BytesIO(body); self.cl = cl
        def getheader(self, k): return self.cl
        def read1(self, n): return self.b.read(n)

    def test_copy_with_deadline_shapes(self):
        import io
        for cl, body, ok in (("100", b"x" * 100, True), ("100 ", b"x" * 100, True), ("100, 100", b"x" * 100, True),
                             ("100", b"x" * 60, False), ("100 ", b"x" * 60, False), ("100, 100", b"x" * 60, False),
                             ("100, 200", b"x" * 100, False), (None, b"x" * 60, True)):
            out = io.BytesIO()
            try:
                with data_refresh.hard_deadline(time.monotonic() + 30) as wd:
                    data_refresh._copy_with_deadline(self._R(body, cl), out, "u", 16, watchdog=wd); accepted = True
            except OSError:
                accepted = False
            self.assertEqual(accepted, ok, (cl, len(body)))

    def test_geoip_declared_length(self):
        from tools import geoip_fetch
        self.assertEqual(geoip_fetch.declared_length("100", "u"), 100)
        self.assertEqual(geoip_fetch.declared_length("100 ", "u"), 100)
        self.assertEqual(geoip_fetch.declared_length("100, 100", "u"), 100)
        self.assertIsNone(geoip_fetch.declared_length(None, "u"))
        with self.assertRaises(OSError):
            geoip_fetch.declared_length("100, 200", "u")


class TarFilterTests(unittest.TestCase):
    def test_archive_member_cannot_escape(self):
        """The MaxMind archive is extracted with filter="data": a member outside the temp dir is refused."""
        import io, tarfile, os, tempfile, unittest.mock
        from tools import geoip_fetch
        b = io.BytesIO(); t = tarfile.open(fileobj=b, mode="w:gz")
        for name, data in (("../escaped.txt", b"pwn"), ("GeoLite2-City_20260101/GeoLite2-City.mmdb", b"\x00" * 8)):
            ti = tarfile.TarInfo(name); ti.size = len(data); t.addfile(ti, io.BytesIO(data))
        t.close(); raw = b.getvalue()
        import http.server, threading
        class H(http.server.BaseHTTPRequestHandler):   # served, not doubled: a patch of urlopen went dead when the opener replaced it, and the test reached MaxMind and passed on its 401
            def do_GET(self): self.send_response(200); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        cwd = os.getcwd(); d = tempfile.mkdtemp(); os.chdir(d); own_tmp = os.path.join(d, "tmp"); os.mkdir(own_tmp)
        try:
            # the extraction's own temp dir lives under a FRESH temp root: an escaping member would land in own_tmp, which is
            # checked exactly (a walk over the whole system temp dir found residue of an earlier run against unfixed code)
            with patch.dict(os.environ, {"DNSGEEO_DOWNLOAD_TOTAL_S": "5", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "5"}), patch.object(geoip_fetch, "_deadline_opener", _geoip_opener_to(geoip_fetch, f"http://127.0.0.1:{srv.server_port}/")), patch.object(tempfile, "tempdir", own_tmp):
                with self.assertRaises(Exception) as cm:   # the escaping member is REFUSED (tarfile.OutsideDestinationError surfaces as a failed refresh)
                    geoip_fetch.download_and_extract("GeoLite2-City", "k", os.path.join(d, "out", "city.mmdb"))
            self.assertIn("escaped.txt", str(cm.exception)); srv.shutdown()
            found = [os.path.join(r, f) for r, _, fs in os.walk(d) for f in fs if f == "escaped.txt"]
            self.assertEqual(found, [], found)
        finally:
            os.chdir(cwd)


class _FakePipe:
    def __init__(self, r):
        self.r, self.ops = r, []

    def __getattr__(self, name):
        def op(*a, **k):
            self.ops.append((name, a, k)); return self
        return op

    def execute(self):
        for name, a, k in self.ops:
            d = self.r.d
            if name == "delete":
                for key in a: d.pop(key, None)
            elif name == "hset":
                d.setdefault(a[0], {})[a[1]] = a[2]
            elif name == "sadd":
                d.setdefault(a[0], set()).update(a[1:])
            elif name == "zadd":
                d.setdefault(a[0], {}).update(a[1])
            elif name == "rename":
                d[a[1]] = d.pop(a[0])
        self.ops = []
        return []


class _FakeRedis:
    def __init__(self):
        self.d = {}

    def ping(self): return True
    def pipeline(self, transaction=True): return _FakePipe(self)
    def exists(self, k): return 1 if k in self.d else 0
    def set(self, k, v): self.d[k] = v
    def delete(self, *ks):
        for k in ks: self.d.pop(k, None)


class Round35RefreshTests(unittest.TestCase):
    def _refresh(self, data_dir, lol, psl):
        import sys, types
        fake = _FakeRedis()
        mod = types.SimpleNamespace(from_url=lambda url: fake)
        with patch.dict(sys.modules, {"redis": mod}), patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "1"}):
            data_refresh.FAILURES.clear()
            data_refresh.refresh_signals("redis://x", "top-1m", data_dir, 24, lol, psl)
        return fake

    def test_psl_owner_is_not_the_submitter(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "psl.dat")
            open(p, "w").write("// ===BEGIN PRIVATE DOMAINS===\n// A2 Hosting : https://www.a2hosting.com\n// Submitted by Tyler Hall <sysadmin@a2hosting.com>\na2hosted.com\n")
            self.assertEqual(dict(data_refresh.iter_psl_private_entries(p)), {"a2hosted.com": "A2 Hosting"})

    def test_offline_missing_list_is_a_failure(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "1"}):
            data_refresh.FAILURES.clear()
            present = os.path.join(d, "have.txt"); open(present, "w").write("x\n")
            self.assertFalse(data_refresh.download_url("http://u/have", present)); self.assertEqual(data_refresh.FAILURES, [])
            self.assertFalse(data_refresh.download_url("http://u/miss", os.path.join(d, "miss.txt"))); self.assertEqual(data_refresh.FAILURES, ["http://u/miss"])

    def test_one_malformed_source_does_not_sink_the_others(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "sublime"))
            lol = os.path.join(d, "lolfsaas.json"); open(lol, "w").write("<html>error page</html>")
            psl = os.path.join(d, "psl.dat"); open(psl, "w").write("// ===BEGIN PRIVATE DOMAINS===\n// Owner : x\nexample.host\n")
            open(os.path.join(d, "afraid_public_domains.txt"), "w").write("mooo.com\n")
            fake = self._refresh(d, lol, psl)
            self.assertIn("signals:lolfsaas", data_refresh.FAILURES)
            self.assertNotIn("signals:lolfsaas", fake.d)
            self.assertNotIn("signals:lolfsaas:staging", fake.d)
            self.assertEqual(fake.d.get("signals:psl_private"), {"example.host": "Owner"})      # the OTHER sources still loaded
            self.assertEqual(fake.d.get("signals:afraid_public_reg"), {"mooo.com"})
            self.assertEqual(fake.d.get("signals:ddns_suffixes", {}).get("duckdns.org"), "duckdns")

    def test_last_refresh_only_when_every_set_is_present(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "sublime"))
            fake = self._refresh(d, os.path.join(d, "no.json"), os.path.join(d, "no.dat"))
            self.assertIn("signals:ddns_suffixes", fake.d)            # the hard-coded source swapped ...
            self.assertNotIn("signals:last_refresh", fake.d)          # ... but the gate is not opened on 1 of 14
            for k in data_refresh.SIGNAL_LIVE_KEYS:
                fake.d.setdefault(k, {"x": "y"})
            fake = self._refresh_with(fake, d)
            self.assertIn("signals:last_refresh", fake.d)             # every set present: stamped

    def _refresh_with(self, fake, d):
        import sys, types
        mod = types.SimpleNamespace(from_url=lambda url: fake)
        with patch.dict(sys.modules, {"redis": mod}), patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "1"}):
            data_refresh.FAILURES.clear()
            data_refresh.refresh_signals("redis://x", "top-1m", d, 24, os.path.join(d, "no.json"), os.path.join(d, "no.dat"))
        return fake


class Round36PslTests(unittest.TestCase):
    PSL = ("// ===BEGIN PRIVATE DOMAINS===\n\n"
           "// GoIP DNS Services : http://www.goip.de\n// Submitted by Christian Poulter <milchstrasse@goip.de>\ngoip.de\n\n"
           "// Google LLC\n// Submitted by Eduardo Vela <evn@google.com>\nappspot.com\n\n"
           "// Future Versatile Group. : https://www.fvg-on.net/\n// T.Kabu <webmaster@fvg-on.net>\n0am.jp\n\n"
           "// Amazon : https://www.amazon.com/\n// Submitted by AWS Security <psl-maintainers@amazon.com>\n// Subsections of Amazon/subsidiaries will appear until \"concludes\" phrase\n\n"
           "// Amazon API Gateway\n// Submitted by AWS Security <psl-maintainers@amazon.com>\n// Reference: 1c9a3bcb-f3b7-4b5d-a3e2-8d8a0f8ea0e5\nexecute-api.cn-north-1.amazonaws.com.cn\n")

    def test_first_eligible_comment_names_the_owner(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "psl.dat"); open(p, "w").write(self.PSL)
            self.assertEqual(dict(data_refresh.iter_psl_private_entries(p)), {
                "goip.de": "GoIP DNS Services", "appspot.com": "Google LLC", "0am.jp": "Future Versatile Group.",
                "execute-api.cn-north-1.amazonaws.com.cn": "Amazon API Gateway"})

    def test_both_parsers_agree_on_the_shipped_list(self):
        try:
            from tools import whois_rdap
        except ImportError as exc:
            self.skipTest(str(exc))
        psl = os.path.join(os.path.dirname(__file__), "..", "data", "public_suffix_list.dat")
        if not os.path.exists(psl):
            self.skipTest("no checked-in PSL")
        a = dict(data_refresh.iter_psl_private_entries(psl))
        with patch.dict(os.environ, {"DNSGEEO_PSL_PATH": psl}):
            whois_rdap._PSL_PRIVATE_RULES = whois_rdap._PSL_PRIVATE_OWNER_BY_SUFFIX = None
            _, b = whois_rdap.load_psl_private_rules()
            whois_rdap._PSL_PRIVATE_RULES = whois_rdap._PSL_PRIVATE_OWNER_BY_SUFFIX = None
        disagree = [k for k in a if k in b and a[k] != b[k]]
        self.assertEqual(disagree[:5], [], f"{len(disagree)} disagreements")
        self.assertEqual([k for k, v in a.items() if "@" in v or "<" in v], [])
        self.assertTrue(a.get("appspot.com", "").startswith("Google"), a.get("appspot.com"))



def _geoip_opener_to(geoip_fetch, url, cctx=None):
    """geoip_fetch's production opener (watchdog and all), pointed at a local URL instead of MaxMind's; `cctx` trusts a test CA."""
    import types
    orig = geoip_fetch._deadline_opener
    def opener(w):
        o = orig(w)
        if cctx is not None:
            for hd in o.handlers:
                if isinstance(hd, urllib.request.HTTPSHandler): hd._context = cctx
        return o
    def rebased(req):   # the production Request's headers AND its unredirected ones, on the local URL (a bare URL dropped both, and a header test saw nothing either way)
        r = urllib.request.Request(url, headers=dict(getattr(req, "headers", {})))   # req.headers only: header_items() would fold the unredirected ones in and make them redirectable
        for k, v in getattr(req, "unredirected_hdrs", {}).items(): r.add_unredirected_header(k, v)
        return r
    return lambda w: types.SimpleNamespace(open=lambda req, timeout=None: opener(w).open(rebased(req) if hasattr(req, "get_full_url") else url, timeout=timeout))


class SupervisorTests(unittest.TestCase):
    def test_serve_all_parses_and_its_booleans_trim(self):
        import subprocess
        sh = os.path.join(os.path.dirname(__file__), "serve_all.sh")
        self.assertEqual(subprocess.run(["sh", "-n", sh]).returncode, 0)   # the image's CMD: a syntax error here left every suite green
        src = open(sh).read().splitlines()
        def block(name):
            i = next(n for n, l in enumerate(src) if l.startswith(name + "()"))
            j = next(n for n in range(i + 1, len(src)) if src[n] and not src[n].startswith((" ", "\t", "}")))
            return "\n".join(src[i:j])
        for raw, want in ((" true ", "1"), ("TRUE", "1"), ("\tfalse", "0"), ("", "7"), ("maybe", "7")):   # trimmed like server_common.env_bool
            r = subprocess.run(["sh", "-c", block("bool_or") + f"\nbool_or '{raw}' 7 X"], capture_output=True, text=True)
            self.assertEqual(r.stdout.strip(), want, (raw, r.stderr))
        r = subprocess.run(["sh", "-e", "-c", block("descendants") + "\ndescendants $$; echo rc=$?"], capture_output=True, text=True)
        self.assertIn("rc=0", r.stdout)   # a pid with no children: nothing printed, status 0 under set -e

    def test_a_download_that_is_an_html_page_is_a_failure(self):
        import http.server, threading, subprocess
        body = b"<html><body>Sorry, we are down</body></html>"
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.send_header("Content-Type", "text/plain"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n")
            with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": ""}):
                data_refresh.FAILURES.clear()
                ok = data_refresh.download_url(f"http://127.0.0.1:{srv.server_port}/list", dest)
            self.assertFalse(ok); self.assertIn(f"http://127.0.0.1:{srv.server_port}/list", data_refresh.FAILURES)
            self.assertEqual(open(dest).read(), "good.example\n")   # the volume's good list survives
        srv.shutdown()

    def test_a_trickled_chunk_size_line_cannot_outlive_the_budget(self):
        # a chunked body whose chunk-size line never ends, one hex digit per 0.2 s: read1() sat inside http.client
        # for as long as the peer kept it up (20 s past a 2 s budget measured), holding the refresh lock
        import http.server, threading, time
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.send_header("Content-Type", "text/plain"); self.send_header("Transfer-Encoding", "chunked"); self.end_headers()
                self.wfile.write(b"5\r\nhello\r\n"); self.wfile.flush()
                for _ in range(60):
                    try: self.wfile.write(b"1"); self.wfile.flush()
                    except OSError: return
                    time.sleep(0.2)
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n")
            logged = []
            with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), patch.object(data_refresh, "log", logged.append):
                data_refresh.FAILURES.clear(); t0 = time.monotonic(); ok = data_refresh.download_url(f"http://127.0.0.1:{srv.server_port}/list", dest); elapsed = time.monotonic() - t0
            self.assertFalse(ok); self.assertLess(elapsed, 8.0, f"the budget did not end the read: {elapsed:.1f}s")   # 1 s budget + the 1 s floor (8 s: a busy runner is not a defect), not the peer's 12 s (the socket timeout, 30 s, never decides it)
            # the cut surfaces inside http.client as IncompleteRead: the operator reads the budget's name and the remedy, not the peer
            self.assertTrue(any("DNSGEEO_DOWNLOAD_TOTAL_S" in m for m in logged), logged)   # the budget named, by whichever arm ended it (under load the 1 s budget can be spent before the connect: the connect arm, not the cut); the rename-off mutant logs IncompleteRead with no budget named
            self.assertEqual(open(dest).read(), "good.example\n")
        srv.shutdown()

    def test_a_cut_close_delimited_body_is_not_published(self):
        # no Content-Length, not chunked: the peer sends two lines, then STALLS past the budget (and the watchdog's grace)
        # before sending the rest — the watchdog's cut read as a clean EOF and the fragment replaced the good list as a success
        import http.server, threading, time
        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"
            def do_GET(self):
                self.send_response(200); self.send_header("Content-Type", "text/plain"); self.send_header("Connection", "close"); self.end_headers()
                for pause in (0.0, 0.5, 3.0):
                    time.sleep(pause)
                    try: self.wfile.write(b"x.example\n"); self.wfile.flush()
                    except OSError: return
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n")
            with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "5"}):
                data_refresh.FAILURES.clear(); ok = data_refresh.download_url(f"http://127.0.0.1:{srv.server_port}/list", dest)
            self.assertFalse(ok); self.assertEqual(open(dest).read(), "good.example\n")
        srv.shutdown()

    def test_a_whole_content_length_body_is_kept_even_if_the_watchdog_fired_at_the_last_instant(self):
        # the watchdog can fire in the instant after the last read of a body that arrived whole: a complete Content-Length body is complete
        import io
        class _Resp:
            def __init__(s): s.fp = None; s.chunks = [b"good.example\n", b""]
            def getheader(s, k): return "13" if k == "Content-Length" else None
            def read1(s, n): return s.chunks.pop(0)
        out = io.BytesIO()
        def fired():   # as if the cut had just landed
            wd = data_refresh.hard_deadline(time.monotonic() + 30); wd.fired = True; return wd
        data_refresh._copy_with_deadline(_Resp(), out, "http://x/list", watchdog=fired())   # must NOT raise
        self.assertEqual(out.getvalue(), b"good.example\n")
        class _Short(_Resp):
            def __init__(s): super().__init__(); s.chunks = [b"good.exa", b""]
        with self.assertRaises(TimeoutError) as cm:
            data_refresh._copy_with_deadline(_Short(), io.BytesIO(), "http://x/list", watchdog=fired())   # a short one is refused BY THE WATCHDOG ARM (named as the budget, not as a truncation)
        self.assertIn("cut before the body was complete", str(cm.exception))

    def test_geoip_fetch_keeps_a_whole_archive_and_refuses_a_cut_one(self):
        # the geoip twin of the same arm: pinned by nothing until now (reverting it left the suite green)
        import io, tarfile, gzip, types
        from tools import geoip_fetch
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            data = b"MMDB-BYTES"; ti = tarfile.TarInfo("GeoLite2-City_20260101/GeoLite2-City.mmdb"); ti.size = len(data); tar.addfile(ti, io.BytesIO(data))
        archive = buf.getvalue()
        class _Resp:
            def __init__(s, body, cl): s.fp = None; s.chunks = [body, b""]; s.cl = cl
            def getheader(s, k): return s.cl if k == "Content-Length" else None
            def read1(s, n): return s.chunks.pop(0)
            def __enter__(s): return s
            def __exit__(s, *a): return False
        orig_init = geoip_fetch.hard_deadline.__init__
        def fired_init(self, deadline):
            orig_init(self, deadline); self.fired = True
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "GeoLite2-City.mmdb")
            with patch.object(geoip_fetch.hard_deadline, "__init__", fired_init), patch.object(geoip_fetch, "_deadline_opener", lambda w: types.SimpleNamespace(open=lambda req, timeout=None: _Resp(archive, str(len(archive))))):
                geoip_fetch.download_and_extract("GeoLite2-City", "key", dest)   # whole Content-Length archive + fired: kept
            self.assertEqual(open(dest, "rb").read(), b"MMDB-BYTES")
            for body, cl in ((archive[:-5], str(len(archive))), (archive, None)):   # short; close-delimited (a fragment is a fragment)
                with patch.object(geoip_fetch.hard_deadline, "__init__", fired_init), patch.object(geoip_fetch, "_deadline_opener", lambda w, b=body, c=cl: types.SimpleNamespace(open=lambda req, timeout=None: _Resp(b, c))), self.assertRaises(TimeoutError) as cm:
                    geoip_fetch.download_and_extract("GeoLite2-ASN", "key", os.path.join(d, "asn.mmdb"))
                self.assertIn("cut before the body was complete", str(cm.exception))

    def test_the_geoip_watchdog_timer_ends_a_trickle_and_names_the_budget(self):
        # the TIMER itself, live (the test above sets `fired` by hand and sock=None, so it reaches neither the timer nor the
        # except arm): a Content-Length archive whose peer STALLS inside read1 (a trickle is caught by the loop's own deadline
        # check; a stall is not) ends within budget+1 s, and a chunked one whose chunk-size line never ends surfaces the cut
        # as IncompleteRead — both renamed to the budget, never the peer
        import http.server, threading, time
        from tools import geoip_fetch
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                if self.path == "/cl": self.send_header("Content-Length", "1000"); self.end_headers(); self.wfile.write(b"x" * 10); self.wfile.flush(); time.sleep(12); return
                self.send_header("Transfer-Encoding", "chunked"); self.end_headers(); self.wfile.write(b"5\r\nhello\r\n")
                self.wfile.flush()
                for _ in range(60):
                    try: self.wfile.write(b"1"); self.wfile.flush()
                    except OSError: return
                    time.sleep(0.2)
            def log_message(self, *a): pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()   # threading: the stalled /cl handler must not queue the /chunked request behind its 12 s
        try:
            for path in ("/cl", "/chunked"):
                with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), \
                     patch.object(geoip_fetch, "_deadline_opener", _geoip_opener_to(geoip_fetch, f"http://127.0.0.1:{srv.server_port}{path}")):
                    t0 = time.monotonic()
                    with self.assertRaises(TimeoutError) as cm:
                        geoip_fetch.download_and_extract("GeoLite2-City", "key", os.path.join(d, "city.mmdb"))
                    elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 8.0, f"{path}: the watchdog did not end the read: {elapsed:.1f}s")   # 8 s: a busy runner is not a defect; the peers last 12 s and the socket timeout (30 s) never decides it
                self.assertIn("DNSGEEO_DOWNLOAD_TOTAL_S", str(cm.exception)); self.assertIn("the connection was cut", str(cm.exception), path)
        finally:
            srv.shutdown()

    def test_the_budget_bounds_the_response_headers_too(self):
        # a peer dribbling one HEADER byte per 0.2 s: urlopen reads headers inside itself, and the body watchdog was only
        # built after it returned — 30 s past a 1 s budget measured (in principle ~136 days), holding the shared refresh lock.
        # The watchdog is armed at connect now: the download fails within budget+1 s and the failure names the budget
        import socket as _socket, threading, time
        ls = _socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(5)
        def peer():
            while True:
                try: c, _ = ls.accept()
                except OSError: return
                def h(c=c):
                    try:
                        c.recv(65536)
                        for b in b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * 45:   # 12 s of dribble from the status line on, then the peer gives up: a mutant lands there, never at the budget
                            c.sendall(bytes([b])); time.sleep(0.2)
                    except OSError: pass
                    finally: c.close()
                threading.Thread(target=h, daemon=True).start()
        threading.Thread(target=peer, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as d:
                dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n"); logged = []
                with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), patch.object(data_refresh, "log", logged.append):
                    data_refresh.FAILURES.clear(); t0 = time.monotonic(); ok = data_refresh.download_url(f"http://127.0.0.1:{ls.getsockname()[1]}/list", dest); elapsed = time.monotonic() - t0
                self.assertFalse(ok); self.assertLess(elapsed, 8.0, f"the budget did not end the header read: {elapsed:.1f}s")
                self.assertTrue(any("response headers" in m and "DNSGEEO_DOWNLOAD_TOTAL_S" in m for m in logged), logged)
                self.assertEqual(open(dest).read(), "good.example\n")
        finally:
            ls.close()

    def test_the_budget_bounds_https_response_headers_too(self):
        # the TLS twin: wrap_socket DETACHES the raw socket object from its descriptor, so a watchdog holding the raw socket cuts
        # nothing — the SSLSocket is re-attached after connect(); without that, the dribble ran to the peer's end (13.9 s measured)
        import shutil, ssl, socket as _socket, subprocess, threading, time
        if not shutil.which("openssl"):
            self.skipTest("openssl not available to mint a test certificate")
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem", "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
            ls = _socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(5)
            def peer():
                while True:
                    try: c, _ = ls.accept()
                    except OSError: return
                    def h(c=c):
                        try:
                            s = sctx.wrap_socket(c, server_side=True); s.recv(65536)
                            for b in b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * 45: s.sendall(bytes([b])); time.sleep(0.2)
                        except OSError: pass
                        finally: c.close()
                    threading.Thread(target=h, daemon=True).start()
            threading.Thread(target=peer, daemon=True).start()
            cctx = ssl.create_default_context(cafile=f"{d}/c.pem"); orig = data_refresh._deadline_opener
            def trusting(w):   # the production opener, trusting the test certificate
                o = orig(w)
                for hd in o.handlers:
                    if isinstance(hd, urllib.request.HTTPSHandler): hd._context = cctx
                return o
            dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n"); logged = []
            try:
                with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), patch.object(data_refresh, "log", logged.append), patch.object(data_refresh, "_deadline_opener", trusting):
                    data_refresh.FAILURES.clear(); t0 = time.monotonic(); ok = data_refresh.download_url(f"https://127.0.0.1:{ls.getsockname()[1]}/list", dest); elapsed = time.monotonic() - t0
            finally:
                ls.close()
            self.assertFalse(ok); self.assertLess(elapsed, 8.0, f"the budget did not end the TLS header read: {elapsed:.1f}s")
            self.assertTrue(any("response headers" in m and "DNSGEEO_DOWNLOAD_TOTAL_S" in m for m in logged), logged)

    def test_the_budget_bounds_the_tls_handshake_too(self):
        # a TLS peer that accepts and never speaks, and one that completes the handshake only after 3 s and then dribbles
        # headers: the SSLSocket is attached BEFORE the handshake (the wrap detaches the raw socket object, so a timer
        # firing inside the handshake shut a dead descriptor, cut nothing, and never re-armed — 30 s / 60 s measured)
        import shutil, ssl, socket as _socket, subprocess, threading, time
        if not shutil.which("openssl"):
            self.skipTest("openssl not available to mint a test certificate")
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem", "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
            cctx = ssl.create_default_context(cafile=f"{d}/c.pem"); orig = data_refresh._deadline_opener
            def trusting(w):
                o = orig(w)
                for hd in o.handlers:
                    if isinstance(hd, urllib.request.HTTPSHandler): hd._context = cctx
                return o
            for name, delay in (("silent", 60), ("slow-handshake-then-dribble", 3)):
                ls = _socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(5)
                def peer(ls=ls, delay=delay):
                    while True:
                        try: c, _ = ls.accept()
                        except OSError: return
                        def h(c=c):
                            try:
                                time.sleep(delay)   # the handshake waits on the server
                                s = sctx.wrap_socket(c, server_side=True); s.recv(65536)
                                for b in b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * 45: s.sendall(bytes([b])); time.sleep(0.2)
                            except OSError: pass
                            finally: c.close()
                        threading.Thread(target=h, daemon=True).start()
                threading.Thread(target=peer, daemon=True).start()
                dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n"); logged = []
                try:
                    with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "10"}), patch.object(data_refresh, "log", logged.append), patch.object(data_refresh, "_deadline_opener", trusting):
                        data_refresh.FAILURES.clear(); t0 = time.monotonic(); ok = data_refresh.download_url(f"https://127.0.0.1:{ls.getsockname()[1]}/list", dest); elapsed = time.monotonic() - t0
                finally:
                    ls.close()
                self.assertFalse(ok, name); self.assertLess(elapsed, 8.0, f"{name}: the budget did not end the handshake: {elapsed:.1f}s")   # 10 s socket timeout: never what ends it
                self.assertTrue(any("DNSGEEO_DOWNLOAD_TOTAL_S" in m and "cut" in m for m in logged), (name, logged))

    def test_a_failed_tls_handshake_closes_its_socket(self):
        # do_handshake moved out of SSLSocket._create, and so did _create's close-on-failure: the connection's own close hit the
        # detached raw socket (a no-op), and every failed handshake left a live SSLSocket behind (31 after 30 failures measured)
        import gc, http.server, socket as _socket, ssl, threading
        class H(http.server.BaseHTTPRequestHandler):   # a PLAINTEXT server on the port the client speaks TLS to: every handshake fails
            def do_GET(self): self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
            def log_message(self, *a): pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        from tools import geoip_fetch
        def open_fds():   # the process's descriptors, with the cyclic collector OFF: a gc.collect() before counting reclaimed the leak and passed the test with the fix reverted
            return len(os.listdir("/proc/self/fd"))
        try:
            gc.disable()
            with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "5", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "5"}), patch.object(data_refresh, "log", lambda m: None):
                dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n")
                before = open_fds()
                for _ in range(5):
                    self.assertFalse(data_refresh.download_url(f"https://127.0.0.1:{srv.server_port}/list", dest))
                self.assertLessEqual(open_fds(), before + 1, "a failed handshake left its socket open (data_refresh)")   # +1: the test server's own accept thread may still hold its side for a moment (1 in 25 runs); the leak is 5
                with patch.object(geoip_fetch, "_deadline_opener", _geoip_opener_to(geoip_fetch, f"https://127.0.0.1:{srv.server_port}/")):
                    before = open_fds()
                    for _ in range(5):
                        with self.assertRaises(Exception):
                            geoip_fetch.download_and_extract("GeoLite2-City", "key", os.path.join(d, "city.mmdb"))
                    self.assertLessEqual(open_fds(), before + 1, "a failed handshake left its socket open (geoip_fetch)")
        finally:
            gc.enable(); gc.collect(); srv.shutdown()

    def test_the_budget_bounds_the_tcp_connect_too(self):
        # the connect runs before there is a socket to cut: a black-hole peer (TEST-NET-1) took the full socket timeout (30 s
        # here, 180 s deployed) per address, outside the budget. It gets what is left of the budget instead, and the failure names it
        import socket as _socket, time
        probe = _socket.socket(); probe.settimeout(1.0)
        try:
            probe.connect(("192.0.2.1", 9)); probe.close(); self.skipTest("192.0.2.1:9 answered: no black hole on this network")
        except _socket.timeout:
            pass
        except OSError as exc:
            self.skipTest(f"192.0.2.1 is not a black hole here: {exc}")
        finally:
            probe.close()
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n"); logged = []
            with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), patch.object(data_refresh, "log", logged.append):
                t0 = time.monotonic(); ok = data_refresh.download_url("http://192.0.2.1:9/list", dest); elapsed = time.monotonic() - t0
            self.assertFalse(ok); self.assertLess(elapsed, 8.0, f"the budget did not bound the connect: {elapsed:.1f}s")
            self.assertTrue(any("DNSGEEO_DOWNLOAD_TOTAL_S" in m and "connect" in m for m in logged), logged)

    def test_every_address_shares_the_one_budget(self):
        # socket.create_connection gave EVERY resolved address the same timeout: 4 black-holed addresses on a 5 s budget took 24 s
        import socket as _socket, time
        probe = _socket.socket(); probe.settimeout(1.0)
        try:
            probe.connect(("192.0.2.1", 9)); probe.close(); self.skipTest("192.0.2.1:9 answered: no black hole on this network")
        except _socket.timeout:
            pass
        except OSError as exc:
            self.skipTest(f"192.0.2.1 is not a black hole here: {exc}")
        finally:
            probe.close()
        four = [(_socket.AF_INET, _socket.SOCK_STREAM, 6, "", (f"192.0.2.{i}", 9)) for i in (1, 2, 3, 4)]
        with tempfile.TemporaryDirectory() as d, patch.object(data_refresh.socket, "getaddrinfo", lambda *a, **k: four):
            dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n"); logged = []
            with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), patch.object(data_refresh, "log", logged.append):
                t0 = time.monotonic(); ok = data_refresh.download_url("http://four.invalid:9/list", dest); elapsed = time.monotonic() - t0
            self.assertFalse(ok); self.assertLess(elapsed, 6.0, f"four addresses did not share the budget: {elapsed:.1f}s")   # one attempt of budget+1, then the budget is spent; not 4 x 2 s
            self.assertTrue(any("DNSGEEO_DOWNLOAD_TOTAL_S" in m for m in logged), logged)

    def test_an_address_family_the_host_lacks_falls_through_to_the_next(self):
        # getaddrinfo (no AI_ADDRCONFIG) still returns the AAAA on a host with IPv6 disabled: socket(AF_INET6) raises EAFNOSUPPORT
        # before the try and ended the loop, discarding the A record that would have connected (create_connection skips it)
        import http.server, socket as _socket, threading
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self): self.send_response(200); self.send_header("Content-Length", "3"); self.end_headers(); self.wfile.write(b"ok\n")
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        real_socket = _socket.socket
        class NoV6(real_socket):
            def __init__(self, family=-1, *a, **k):
                if family == _socket.AF_INET6: raise OSError(97, "Address family not supported by protocol")
                super().__init__(family, *a, **k)
        two = [(_socket.AF_INET6, _socket.SOCK_STREAM, 6, "", ("::1", srv.server_port, 0, 0)), (_socket.AF_INET, _socket.SOCK_STREAM, 6, "", ("127.0.0.1", srv.server_port))]
        try:
            with tempfile.TemporaryDirectory() as d, patch.object(data_refresh.socket, "getaddrinfo", lambda *a, **k: two), patch.object(data_refresh.socket, "socket", NoV6):
                dest = os.path.join(d, "list.txt"); logged = []
                with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "5", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "5"}), patch.object(data_refresh, "log", logged.append):
                    ok = data_refresh.download_url("http://dual.invalid/list", dest)
                self.assertTrue(ok, logged); self.assertEqual(open(dest).read(), "ok\n")
        finally:
            srv.shutdown()

    def test_a_redirect_off_http_is_refused_not_followed_unwatched(self):
        # a 302 to ftp:// went to urllib's FTPHandler, which the watchdog never sees: elapsed tracked the socket timeout (180 s
        # deployed), the refresh lock held, and the log blamed a cut that ended nothing
        import http.server, threading, time
        from tools import geoip_fetch
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self): self.send_response(302); self.send_header("Location", "ftp://192.0.2.1/list"); self.send_header("Content-Length", "0"); self.end_headers()
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as d:
                dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n"); logged = []
                with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "2", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), patch.object(data_refresh, "log", logged.append):
                    t0 = time.monotonic(); ok = data_refresh.download_url(f"http://127.0.0.1:{srv.server_port}/list", dest); elapsed = time.monotonic() - t0
                self.assertFalse(ok); self.assertLess(elapsed, 3.0, f"the ftp hop was followed: {elapsed:.1f}s"); self.assertTrue(any("ftp:// URL refused" in m for m in logged), logged)
                with patch.dict(os.environ, {"DNSGEEO_DOWNLOAD_TOTAL_S": "2", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), patch.object(geoip_fetch, "_deadline_opener", _geoip_opener_to(geoip_fetch, f"http://127.0.0.1:{srv.server_port}/")):
                    t0 = time.monotonic()
                    with self.assertRaises(Exception) as cm:
                        geoip_fetch.download_and_extract("GeoLite2-City", "key", os.path.join(d, "city.mmdb"))
                    self.assertLess(time.monotonic() - t0, 3.0); self.assertIn("ftp:// URL refused", str(cm.exception))
        finally:
            srv.shutdown()

    def test_a_redirect_from_https_to_http_is_refused_and_the_licence_key_never_rides_a_redirect(self):
        # urllib copies Request headers onto a redirected request: a TLS origin answering 302 to a plaintext host received the
        # MaxMind licence key in cleartext, and the target's bytes were untarred over the .mmdb. The downgrade is refused in both
        # openers, and the key is an unredirected header (an https->https cross-host redirect never sees it either)
        import http.server, shutil, ssl, socket as _socket, subprocess, threading, time
        from tools import geoip_fetch
        seen = {}
        class Target(http.server.BaseHTTPRequestHandler):
            def do_GET(self): seen["auth"] = self.headers.get("Authorization"); self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
            def log_message(self, *a): pass
        target = http.server.HTTPServer(("127.0.0.1", 0), Target); threading.Thread(target=target.serve_forever, daemon=True).start()
        class Origin(http.server.BaseHTTPRequestHandler):
            def do_GET(self): self.send_response(302); self.send_header("Location", f"http://127.0.0.1:{target.server_port}/x"); self.send_header("Content-Length", "0"); self.end_headers()
            def log_message(self, *a): pass
        origin = http.server.HTTPServer(("127.0.0.1", 0), Origin); threading.Thread(target=origin.serve_forever, daemon=True).start()
        try:
            # 1. plain http origin -> http target: followed, but the licence key does not ride along
            with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"DNSGEEO_DOWNLOAD_TOTAL_S": "5", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "5"}), patch.object(geoip_fetch, "_deadline_opener", _geoip_opener_to(geoip_fetch, f"http://127.0.0.1:{origin.server_port}/")):
                with self.assertRaises(Exception):   # 'ok' is not a tar archive: the download itself is not the point here
                    geoip_fetch.download_and_extract("GeoLite2-City", "SUPER-SECRET-KEY", os.path.join(d, "city.mmdb"))
            self.assertIn("auth", seen); self.assertIsNone(seen["auth"], "the licence key rode the redirect")
            # 2. a TLS origin -> plaintext target: refused before any request reaches the target
            if not shutil.which("openssl"):
                self.skipTest("openssl not available to mint a test certificate")
            with tempfile.TemporaryDirectory() as d:
                subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/k.pem", "-out", f"{d}/c.pem", "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
                sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain(f"{d}/c.pem", f"{d}/k.pem")
                tls_origin = http.server.HTTPServer(("127.0.0.1", 0), Origin); tls_origin.socket = sctx.wrap_socket(tls_origin.socket, server_side=True); threading.Thread(target=tls_origin.serve_forever, daemon=True).start()
                cctx = ssl.create_default_context(cafile=f"{d}/c.pem"); orig = data_refresh._deadline_opener
                def trusting(w):
                    o = orig(w)
                    for hd in o.handlers:
                        if isinstance(hd, urllib.request.HTTPSHandler): hd._context = cctx
                    return o
                seen.clear(); dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n"); logged = []
                try:
                    with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "5", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "5"}), patch.object(data_refresh, "log", logged.append), patch.object(data_refresh, "_deadline_opener", trusting):
                        ok = data_refresh.download_url(f"https://127.0.0.1:{tls_origin.server_port}/list", dest)
                finally:
                    tls_origin.shutdown()
                self.assertFalse(ok); self.assertTrue(any("https to http refused" in m for m in logged), logged); self.assertNotIn("auth", seen, "the plaintext target was contacted")
                # 3. the GeoLite2 twin's guard, on its own opener (the data_refresh arm above pins nothing in geoip_fetch)
                seen.clear(); tls_origin2 = http.server.HTTPServer(("127.0.0.1", 0), Origin); tls_origin2.socket = sctx.wrap_socket(tls_origin2.socket, server_side=True); threading.Thread(target=tls_origin2.serve_forever, daemon=True).start()
                try:
                    with patch.dict(os.environ, {"DNSGEEO_DOWNLOAD_TOTAL_S": "5", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "5"}), patch.object(geoip_fetch, "_deadline_opener", _geoip_opener_to(geoip_fetch, f"https://127.0.0.1:{tls_origin2.server_port}/", cctx)):
                        with self.assertRaises(Exception) as cm:
                            geoip_fetch.download_and_extract("GeoLite2-City", "SUPER-SECRET-KEY", os.path.join(d, "city.mmdb"))
                finally:
                    tls_origin2.shutdown()
                self.assertIn("https to http refused", str(cm.exception)); self.assertNotIn("auth", seen, "the plaintext target was contacted by the GeoLite2 downloader")
        finally:
            target.shutdown(); origin.shutdown()

    def test_a_city_failure_does_not_skip_asn(self):
        # one try around both editions: a City failure skipped ASN every run and ASN aged without bound, unlogged
        from tools import geoip_fetch
        asked = []
        def fake(edition, key, dest):
            asked.append(edition)
            if edition == geoip_fetch.CITY_EDITION: raise OSError("City is down")
        with tempfile.TemporaryDirectory() as d, patch.object(geoip_fetch, "download_and_extract", fake), patch.object(geoip_fetch, "log", lambda m: None), \
             patch.dict(os.environ, {"MAXMIND_LICENSE_KEY": "k", "GEOLITE2_CITY_DB": os.path.join(d, "c.mmdb"), "GEOLITE2_ASN_DB": os.path.join(d, "a.mmdb"), "DNSGEEO_GEOIP_FORCE_DOWNLOAD": "1"}):
            rc = geoip_fetch.main()
        self.assertEqual(rc, 1); self.assertEqual(asked, [geoip_fetch.CITY_EDITION, geoip_fetch.ASN_EDITION])

    def test_geoip_closes_the_response_on_a_conflicting_content_length(self):
        # declared_length() raised before `with response:` and left the socket open, once per refusal (the twin judged it inside)
        import gc, http.client, http.server, threading
        from tools import geoip_fetch
        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"   # the peer KEEPS the connection open (a server that closes it lets the refused response die with it; a live one is what leaks)
            def do_GET(self): self.send_response(200); self.send_header("Content-Length", "5"); self.send_header("Content-Length", "9"); self.end_headers(); self.wfile.write(b"hello"); self.wfile.flush()
            def log_message(self, *a): pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            gc.disable()
            with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"DNSGEEO_DOWNLOAD_TOTAL_S": "5", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "5"}), patch.object(geoip_fetch, "_deadline_opener", _geoip_opener_to(geoip_fetch, f"http://127.0.0.1:{srv.server_port}/")):
                before = len(os.listdir("/proc/self/fd")); refused = 0
                for _ in range(10):
                    try:
                        geoip_fetch.download_and_extract("GeoLite2-City", "key", os.path.join(d, "city.mmdb"))
                    except (OSError, http.client.HTTPException):   # caught and dropped, as the refresh loop does; a Python with gh-163335 refuses the headers itself
                        refused += 1
                self.assertEqual(refused, 10)
                self.assertLessEqual(len(os.listdir("/proc/self/fd")), before + 1, "a conflicting Content-Length left the response open")
        finally:
            gc.enable(); gc.collect(); srv.shutdown()

    def test_a_late_answer_past_the_deadline_keeps_its_own_error(self):
        # the timer fires a second after the deadline: an HTTP 403 delivered in that second was relabelled 'no connection ... name resolution' with the status gone
        import http.server, threading, time
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self): time.sleep(1.4); self.send_response(403); self.send_header("Content-Length", "0"); self.end_headers()
            def log_message(self, *a): pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as d:
                dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n"); logged = []
                with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": "", "DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), patch.object(data_refresh, "log", logged.append):
                    self.assertFalse(data_refresh.download_url(f"http://127.0.0.1:{srv.server_port}/list", dest))
                self.assertTrue(any("403" in m for m in logged), logged); self.assertFalse(any("name resolution" in m for m in logged), logged)
        finally:
            srv.shutdown()

    def test_a_socket_attached_after_the_cut_is_cut_at_once(self):
        # a redirect hop (or the SSLSocket replacing a cut raw one) arriving after the timer fired: never left unwatched
        import socket as _socket
        a, b = _socket.socketpair()
        try:
            wd = data_refresh.hard_deadline(time.monotonic() + 100); wd.fired = True
            with wd:
                wd.attach(a)
            a.settimeout(2); b.settimeout(2)
            try: got = b.recv(1)
            except OSError as exc: got = exc
            self.assertEqual(got, b"", f"the late socket was not cut: {got!r}")
        finally:
            a.close(); b.close()

    def test_the_geoip_budget_bounds_the_response_headers_too(self):
        # the GeoLite2 twin of the header-dribble test (round 94 fixed data_refresh alone; the child stayed on plain urlopen)
        import socket as _socket, threading, time
        from tools import geoip_fetch
        ls = _socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(5)
        def peer():
            while True:
                try: c, _ = ls.accept()
                except OSError: return
                def h(c=c):
                    try:
                        c.recv(65536)
                        for b in b"HTTP/1.1 200 OK\r\nX-Pad: " + b"a" * 45: c.sendall(bytes([b])); time.sleep(0.2)
                    except OSError: pass
                    finally: c.close()
                threading.Thread(target=h, daemon=True).start()
        threading.Thread(target=peer, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {"DNSGEEO_DOWNLOAD_TOTAL_S": "1", "DNSGEEO_DOWNLOAD_TIMEOUT_S": "30"}), \
                 patch.object(geoip_fetch, "_deadline_opener", _geoip_opener_to(geoip_fetch, f"http://127.0.0.1:{ls.getsockname()[1]}/")):
                t0 = time.monotonic()
                with self.assertRaises(TimeoutError) as cm:
                    geoip_fetch.download_and_extract("GeoLite2-City", "key", os.path.join(d, "city.mmdb"))
                elapsed = time.monotonic() - t0
        finally:
            ls.close()
        self.assertLess(elapsed, 8.0, f"the watchdog did not end the header read: {elapsed:.1f}s"); self.assertIn("response headers", str(cm.exception)); self.assertIn("DNSGEEO_DOWNLOAD_TOTAL_S", str(cm.exception))

    def test_the_health_routes_are_async(self):
        # /health/deep is the container's sole restart trigger (serve_all.sh): a sync `def` runs on the same anyio worker pool as
        # /resolve, and 40 in-flight resolves starved it into a crash loop (rounds 31/42). No test pinned the `async` since
        import inspect
        from tools import api_server
        self.assertTrue(inspect.iscoroutinefunction(api_server.health_deep)); self.assertTrue(inspect.iscoroutinefunction(api_server.health))

    def test_an_html_page_declared_as_html_is_refused_even_behind_a_bom(self):
        # the Content-Type arm of the HTML guard: a text/html 503 page starting with a UTF-8 BOM defeats the '<' sniff
        import http.server, threading
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = b"\xef\xbb\xbf<html><body>503</body></html>"; self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n"); logged = []
            with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": ""}), patch.object(data_refresh, "log", logged.append):
                ok = data_refresh.download_url(f"http://127.0.0.1:{srv.server_port}/list", dest)
            self.assertFalse(ok, logged); self.assertEqual(open(dest).read(), "good.example\n"); self.assertTrue(any("HTML page" in m for m in logged), logged)
        srv.shutdown()

    def test_an_empty_download_is_a_failure(self):
        import http.server, threading
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.send_header("Content-Type", "text/plain"); self.send_header("Content-Length", "0"); self.end_headers()
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "list.txt"); open(dest, "w").write("good.example\n")
            with patch.dict(os.environ, {"DNSGEEO_SKIP_DATA_REFRESH": ""}):
                data_refresh.FAILURES.clear(); ok = data_refresh.download_url(f"http://127.0.0.1:{srv.server_port}/list", dest)
            self.assertFalse(ok); self.assertEqual(open(dest).read(), "good.example\n")   # a 200 with no body must not replace the good list
        srv.shutdown()

    def test_a_future_mtime_is_refreshed(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x"); open(p, "w").write("x"); f = os.path.getmtime(p) + 30 * 86400; os.utime(p, (f, f))
            self.assertTrue(data_refresh.needs_refresh(p, 96))


class SeedMtimeTests(unittest.TestCase):
    def test_seed_db_keeps_the_seeds_age_and_a_future_seed_is_refreshed(self):
        # serve_all.sh's seed_db copies the mounted GeoLite2 seed into the volume: the copy must carry the SEED's mtime
        # (geoip_fetch ages a database by mtime; a copy stamped "now" hid a week-old seed for DNSGEEO_GEOIP_REFRESH_HOURS)
        import subprocess, time
        from tools import geoip_fetch
        sh = os.path.join(os.path.dirname(__file__), "serve_all.sh"); src = open(sh).read().splitlines()
        def block(name):
            i = next(n for n, l in enumerate(src) if l.startswith(name + "()"))
            j = next(n for n in range(i + 1, len(src)) if src[n] and not src[n].startswith((" ", "\t", "}")))
            return "\n".join(src[i:j])
        with tempfile.TemporaryDirectory() as d:
            seed = os.path.join(d, "seed"); data = os.path.join(d, "data"); os.makedirs(seed); os.makedirs(data)
            open(os.path.join(seed, "GeoLite2-City.mmdb"), "wb").write(b"old"); old = time.time() - 7 * 86400
            os.utime(os.path.join(seed, "GeoLite2-City.mmdb"), (old, old))
            fns = block("record_image_hash") + "\n" + block("seed_db") + "\n"
            r = subprocess.run(["sh", "-c", f"GEOIP_SEED_DIR={seed} DATA_DIR={data}\n{fns}\nseed_db GeoLite2-City.mmdb {data}/GeoLite2-City.mmdb"], capture_output=True, text=True, timeout=30)
            dest = os.path.join(data, "GeoLite2-City.mmdb")
            self.assertTrue(os.path.isfile(dest), r.stderr)
            self.assertEqual(int(os.path.getmtime(dest)), int(old))
            self.assertTrue(geoip_fetch.needs_refresh(dest, 96))   # a week old: refreshed
            future = time.time() + 30 * 86400; os.utime(dest, (future, future))
            self.assertTrue(geoip_fetch.needs_refresh(dest, 96))   # a future mtime is not "fresh": refreshed too
            # the NEXT start, after that refresh replaced the copy: the seed (future-dated, so "newer" for good) was applied once
            # already — the manifest records its hash — and must not be re-applied over the download, or every start re-seeds and re-downloads
            os.utime(os.path.join(seed, "GeoLite2-City.mmdb"), (future, future)); open(dest, "wb").write(b"downloaded")
            r = subprocess.run(["sh", "-c", f"GEOIP_SEED_DIR={seed} DATA_DIR={data}\n{fns}\nseed_db GeoLite2-City.mmdb {dest}"], capture_output=True, text=True, timeout=30)
            self.assertEqual(open(dest, "rb").read(), b"downloaded", r.stderr)
            self.assertFalse(geoip_fetch.needs_refresh(dest, 96))   # converged: the download, stamped now, is fresh
            # the documented degraded path (no manifest can be written): a successful copy is still exit 0 — under set -eu a 1 ended seed_dbs
            if os.geteuid() != 0:
                ro = os.path.join(d, "ro"); os.makedirs(ro); os.chmod(ro, 0o555)   # DATA_DIR unwritable: no manifest can be created (manifest=""); the destination lives elsewhere
                dest2 = os.path.join(d, "elsewhere", "GeoLite2-City.mmdb")
                try:
                    r = subprocess.run(["sh", "-eu", "-c", f"GEOIP_SEED_DIR={seed} DATA_DIR={ro}\n{fns}\nseed_db GeoLite2-City.mmdb {dest2}; echo rc=$?"], capture_output=True, text=True, timeout=30)
                finally:
                    os.chmod(ro, 0o755)
                self.assertIn("rc=0", r.stdout, r.stderr); self.assertTrue(os.path.isfile(dest2))


if __name__ == "__main__":
    unittest.main()
