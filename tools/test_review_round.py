"""One test per defect: the lookups and the servers are local stubs, no network."""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from tools import whois_rdap

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RF = "domain: XN--E1AFMKFD.XN--P1AI\norg: ACME LLC\nregistrar: RU-CENTER-RF\ncreated: 2010-05-12T12:00:00Z\npaid-till: 2027-05-12T12:00:00Z\n"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for(port):
    for _ in range(150):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"nothing listens on {port}")


def _mcp(port, method, params, timeout=30):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=body, headers={
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode()


RESOLVE = {"name": "dnsgeeo_resolve", "arguments": {"domains": ["a.test"]}}


def _stub(directory, seconds):
    """A binary that says it started, takes `seconds`, then answers."""
    path = os.path.join(directory, "bin.sh")
    with open(path, "w") as f:
        f.write(f"#!/bin/sh\n: > {directory}/started\nsleep {seconds} || exit 1\necho '[{{\"domain\":\"a.test\"}}]'\n")
    os.chmod(path, 0o755)
    return path


def _started(directory):
    for _ in range(150):
        if os.path.exists(os.path.join(directory, "started")):
            return
        time.sleep(0.1)
    raise AssertionError("the binary was never run")


class InternationalNames(unittest.TestCase):
    def _ask(self, name, text=RF):
        asked = []
        with patch.object(whois_rdap.whois.NICClient, "whois_lookup",
                          lambda self, options, query, flags=0, **k: asked.append(query) or text):
            info, created = whois_rdap.whois_lookup(whois_rdap.root_domain(whois_rdap.canonical_hostname(name)))
        return [q.decode() if isinstance(q, bytes) else q for q in asked], info, created

    def test_whois_is_asked_about_the_name_and_not_its_public_suffix(self):
        # python-whois knows IDN suffixes as U-labels only: handed the A-label it asked about 公司.cn itself
        for name in ("例子.公司.cn", "shop.例子.公司.cn"):
            self.assertEqual(self._ask(name)[0], ["xn--fsqu00a.xn--55qx5d.cn"], name)
        self.assertEqual(self._ask("bücher.de")[0], ["xn--bcher-kva.de"])
        self.assertEqual(self._ask("نامه\u200cای.com")[0], ["xn--mgba3gch31f060k.com"])   # the joiner survives

    def test_a_tld_with_its_own_reply_format_keeps_its_parser(self):
        for name in ("пример.рф", "xn--e1afmkfd.xn--p1ai"):
            asked, info, created = self._ask(name)
            self.assertEqual(asked, ["xn--e1afmkfd.xn--p1ai"])
            self.assertEqual((created.year, info["registrant_org"]), (2010, "ACME LLC"), name)


    def test_what_python_whois_itself_sends(self):
        # its own code down to the socket: the server it picks and the bytes on the wire
        for name, server, sent in (("bücher.de", "whois.denic.de", b"-T dn,ace -C UTF-8 xn--bcher-kva.de\r\n"),
                                   ("пример.рф", "whois.registry.tcinet.ru", b"xn--e1afmkfd.xn--p1ai\r\n")):
            wire = []

            class Peer:
                reply = [RF.encode(), b""]
                settimeout = close = lambda self, *a: None
                connect = lambda self, address: wire.append(address[0])
                send = lambda self, data: wire.append(data)
                recv = lambda self, size: self.reply.pop(0)

            with patch.object(whois_rdap.whois.NICClient, "get_socket", lambda self: Peer()):
                whois_rdap.whois_lookup(name)
            self.assertEqual(wire, [server, sent])


class WhoisHelperErrors(unittest.TestCase):
    def test_a_bad_redis_url_is_refused_without_quoting_it(self):
        env = dict(os.environ, DNSGEEO_WHOIS_REDIS_URL="redis://:FAKEpw/tail@127.0.0.1:1/0")
        r = subprocess.run([sys.executable, os.path.join(REPO, "tools", "whois_rdap.py"), "--list", "a.test"],
                           env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("DNSGEEO_WHOIS_REDIS_URL", r.stderr)
        self.assertNotIn("FAKEpw", r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_the_helpers_own_failure_stays_in_the_server_log(self):
        # it travels INSIDE the binary's successful JSON, so nothing redacted it
        from tools import server_common
        reply = json.dumps([
            {"domain": "a.test", "whois_error": "whois tool failed: Traceback: File \"/srv/x.py\" value as 'FAKEpw'"},
            {"domain": "-b.test", "whois_error": "invalid hostname"}]).encode()
        with patch.object(server_common, "_run_binary", return_value=reply), \
                self.assertLogs("dnsgeeo", level="ERROR") as logged:
            a, b = server_common.run_dnsgeeo(["a.test", "-b.test"])
        self.assertNotIn("FAKEpw", a["whois_error"])
        self.assertNotIn("/srv", a["whois_error"])
        self.assertTrue(a["whois_error"])
        self.assertIn("/srv/x.py", "".join(logged.output))
        self.assertEqual(b["whois_error"], "invalid hostname")     # about the caller's own name


class LostSignals(unittest.TestCase):
    def test_only_a_redis_that_answers_and_holds_no_list_is_loaded_again(self):
        import redis
        from tools import data_refresh

        def held(keys=None):
            def exists(*asked):
                if keys is None:
                    raise redis.ConnectionError("down")
                return len(set(asked) & set(keys))
            return lambda url, **kw: type("R", (), {"exists": staticmethod(exists)})

        for keys, lost in (((), True), (("signals:nrd",), False), (("dnsgeeo:whois:a.test",), True), (None, False)):
            with patch.object(redis, "from_url", held(keys)), patch.dict(os.environ, {"DNSGEEO_SIGNALS": "1"}), \
                    patch.object(data_refresh, "refresh_signals") as load, \
                    patch.object(data_refresh, "refresh_geoip") as other:
                self.assertEqual(data_refresh.main("--signals-lost"), 0 if lost else 1, keys)
                load.assert_not_called()
                self.assertEqual(data_refresh.main("--reload-lost"), 0)
                self.assertEqual(load.call_count, int(lost), keys)
                other.assert_not_called()

    def test_the_binary_knows_the_same_lists(self):
        import re
        from tools import data_refresh
        with open(os.path.join(REPO, "internal", "dnsgeeo", "signals.go")) as f:
            block = f.read().split("var signalKeys = ", 1)[1].split("\n}", 1)[0]
        self.assertEqual(sorted(re.findall(r'"(signals:\w+)"', block)), sorted(data_refresh.SIGNAL_LIVE_KEYS))


class Redaction(unittest.TestCase):
    def test_a_password_with_a_double_quote_is_redacted_whole(self):
        # Go prints the URL with %q: the quote inside it arrives escaped, and the pattern stopped there
        from tools import server_common
        out = server_common._redact(r'signals: invalid redis URL: parse "redis://user:a\"FAKEpw@redis.internal:6379/0": net/url: invalid userinfo')
        self.assertNotIn("FAKEpw", out)
        self.assertNotIn("redis.internal", out)
        self.assertIn("invalid userinfo", out)


class OuterDots(unittest.TestCase):
    def test_only_one_trailing_dot_is_forgiven(self):
        names = [".example.com", "example.com..", "example.com."]
        r = subprocess.run([sys.executable, os.path.join(REPO, "tools", "whois_rdap.py"), "--list", ",".join(names),
                            "--no-whois", "--no-rdap", "--no-cache"], capture_output=True, text=True, timeout=30)
        got = {row["domain"]: row.get("whois_error") for row in json.loads(r.stdout)}
        self.assertEqual(got, {".example.com": "invalid hostname", "example.com..": "invalid hostname", "example.com.": None})


class RefreshLog(unittest.TestCase):
    def test_a_bad_redis_url_is_not_quoted_in_the_log(self):
        from tools import data_refresh
        logged = []
        with tempfile.TemporaryDirectory() as d, patch.object(data_refresh, "log", logged.append), \
                patch.object(data_refresh, "needs_refresh", lambda *a, **k: False), \
                patch.object(data_refresh, "FAILURES", []) as failures:
            data_refresh.refresh_signals("redis://:FAKEpw/x@h/0", "10k", d, 24)
        self.assertEqual(failures, ["redis-connect"])
        self.assertIn("redis URL", logged[-1])
        self.assertNotIn("FAKEpw", " ".join(logged))


class StaleTempSweep(unittest.TestCase):
    def test_only_our_own_stale_temporaries_are_deleted(self):
        # the data directory is wherever DNSGEEO_LOLFSAAS_DB lies: it may hold other programs' files
        with tempfile.TemporaryDirectory() as d:
            data = os.path.join(d, "shared")
            ours = ["l.json.a1b2c3d4.tmp", "psl.a1b2c3d4.tmp", ".image-manifest.Ab12Cd.tmp", ".seed-manifest.Ab12Cd.tmp",
                    "hand.txt.Ab12Cd.tmp", "geo/City.mmdb.a1b2c3d4.tmp", "geo/ASN.mmdb.Ab12Cd.tmp",
                    "sublime/nrd-last-30-days.txt.a1b2c3d4.tmp", "sublime/tranco_top_10k.csv.a1b2c3d4.tmp"]
            others = ["draft.tmp", "report.backup.tmp", "other/db.a1b2c3d4.tmp", "sublime/session.tmp", "l.json.tmp"]
            for name in ours + others + ["psl.zzzzzzzz.tmp"]:
                path = os.path.join(data, name)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                open(path, "w").close()
                if "zzz" not in name:
                    os.utime(path, (time.time() - 7200,) * 2)
            image = os.path.join(d, "image")
            os.mkdir(image)
            open(os.path.join(image, "hand.txt"), "w").close()
            api, mcp = _free_port(), _free_port()
            env = dict(os.environ, HOME=d, DNSGEEO_PYTHON=sys.executable, DNSGEEO_BIN=_stub(d, 0),
                       DNSGEEO_SKIP_DATA_REFRESH="1", DNSGEEO_DATA_REFRESH_HOURS="0", DNSGEEO_HEALTH_PROBE="0",
                       DNSGEEO_LOLFSAAS_DB=data + "/l.json", DNSGEEO_PSL_PATH=data + "/psl",
                       DNSGEEO_CITY_DB=data + "/geo/City.mmdb", DNSGEEO_ASN_DB=data + "/geo/ASN.mmdb",
                       DNSGEEO_IMAGE_DATA_DIR=image, DNSGEEO_GEOIP_SEED_DIR=d + "/none", DNSGEEO_API_HOST="127.0.0.1",
                       DNSGEEO_MCP_HOST="127.0.0.1", DNSGEEO_API_PORT=str(api), DNSGEEO_MCP_PORT=str(mcp))
            p = subprocess.Popen(["sh", os.path.join(REPO, "tools", "serve_all.sh")], env=env,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                _wait_for(api)
            finally:
                p.terminate()
                p.wait(30)
            left = {n for n in ours + others + ["psl.zzzzzzzz.tmp"] if os.path.exists(os.path.join(data, n))}
            self.assertEqual(left, set(others) | {"psl.zzzzzzzz.tmp"})     # a fresh one may be in flight


class SeedWithoutADataDirectory(unittest.TestCase):
    @unittest.skipIf(os.geteuid() == 0, "root can write anywhere")
    def test_the_databases_are_still_seeded(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("seed", "ok", "ro"):
                os.mkdir(os.path.join(d, name))
            for name in ("City", "ASN"):
                open(os.path.join(d, "seed", f"GeoLite2-{name}.mmdb"), "w").close()
            os.chmod(os.path.join(d, "ro"), 0o555)
            api = _free_port()
            env = dict(os.environ, HOME=d, DNSGEEO_PYTHON=sys.executable, DNSGEEO_BIN=_stub(d, 0),
                       DNSGEEO_SKIP_DATA_REFRESH="1", DNSGEEO_DATA_REFRESH_HOURS="0", DNSGEEO_HEALTH_PROBE="0",
                       DNSGEEO_LOLFSAAS_DB=d + "/ro/sub/l.json", DNSGEEO_PSL_PATH=d + "/ok/psl", DNSGEEO_MCP="0",
                       DNSGEEO_REFRESH_LOCK=d + "/ok/lock", DNSGEEO_IMAGE_DATA_DIR=d + "/none",
                       DNSGEEO_CITY_DB=d + "/ro/geo/City.mmdb", DNSGEEO_ASN_DB=d + "/ok/ASN.mmdb",
                       DNSGEEO_GEOIP_SEED_DIR=d + "/seed", DNSGEEO_API_HOST="127.0.0.1", DNSGEEO_API_PORT=str(api))
            with open(os.path.join(d, "log"), "w+") as log:
                p = subprocess.Popen(["sh", os.path.join(REPO, "tools", "serve_all.sh")], env=env, stdout=log, stderr=log)
                try:
                    _wait_for(api)
                finally:
                    p.terminate()
                    p.wait(30)
                    os.chmod(os.path.join(d, "ro"), 0o755)
                log.seek(0)
                said = log.read()
            self.assertTrue(os.path.exists(d + "/ok/ASN.mmdb"))     # one database with nowhere to go does not cost the other
            self.assertIn("ro/geo/City.mmdb", said.split("could not", 1)[-1])
            self.assertIn("offline (DNSGEEO_SKIP_DATA_REFRESH)", said)       # and the startup refresh ran


class McpServer(unittest.TestCase):
    def test_a_get_is_refused_and_does_not_stay_open(self):
        # stateless: nothing is ever sent on that stream, and an open one held a stop for its whole grace
        with tempfile.TemporaryDirectory() as d:
            port = _free_port()
            p = subprocess.Popen([sys.executable, os.path.join(REPO, "tools", "mcp_server.py"), "--host", "127.0.0.1",
                                  "--port", str(port)], cwd=REPO, env=dict(os.environ, HOME=d),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                _wait_for(port)
                req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", headers={"Accept": "text/event-stream"})
                with self.assertRaises(urllib.error.HTTPError) as refused:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual((refused.exception.code, refused.exception.headers["Allow"]), (405, "POST"))
                refused.exception.close()
                self.assertIn("dnsgeeo_resolve", _mcp(port, "tools/list", {}))
            finally:
                p.kill()
                p.wait()

    def test_one_slow_call_does_not_hold_up_the_others(self):
        with tempfile.TemporaryDirectory() as d:
            port = _free_port()
            p = subprocess.Popen([sys.executable, os.path.join(REPO, "tools", "mcp_server.py"), "--host", "127.0.0.1",
                                  "--port", str(port)], cwd=REPO, env=dict(os.environ, HOME=d, DNSGEEO_BIN=_stub(d, 5)),
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            answer = []
            try:
                _wait_for(port)
                t = threading.Thread(target=lambda: answer.append(_mcp(port, "tools/call", RESOLVE)))
                t.start()
                _started(d)
                begun = time.monotonic()
                _mcp(port, "ping", {})
                took = time.monotonic() - begun
                t.join(30)
            finally:
                p.kill()
                p.wait()
            self.assertLess(took, 2.5)
            self.assertIn("a.test", answer[0])

    def test_a_stop_lets_a_running_mcp_call_finish(self):
        with tempfile.TemporaryDirectory() as d:
            api, mcp = _free_port(), _free_port()
            env = dict(os.environ, HOME=d, DNSGEEO_PYTHON=sys.executable, DNSGEEO_BIN=_stub(d, 4),
                       DNSGEEO_SKIP_DATA_REFRESH="1", DNSGEEO_DATA_REFRESH_HOURS="0", DNSGEEO_HEALTH_PROBE="0",
                       DNSGEEO_LOLFSAAS_DB=d + "/data/l.json", DNSGEEO_PSL_PATH=d + "/data/psl",
                       DNSGEEO_IMAGE_DATA_DIR=d + "/none", DNSGEEO_GEOIP_SEED_DIR=d + "/none",
                       DNSGEEO_API_HOST="127.0.0.1", DNSGEEO_MCP_HOST="127.0.0.1", DNSGEEO_API_PORT=str(api),
                       DNSGEEO_MCP_PORT=str(mcp), DNSGEEO_STOP_GRACE_S="15")
            p = subprocess.Popen(["sh", os.path.join(REPO, "tools", "serve_all.sh")], env=env,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            answer = []

            def call():
                try:
                    answer.append(_mcp(mcp, "tools/call", RESOLVE))
                except Exception as exc:  # noqa: BLE001 — a cut connection is the defect
                    answer.append(repr(exc))
            try:
                _wait_for(api)
                _wait_for(mcp)
                t = threading.Thread(target=call)
                t.start()
                _started(d)
                begun = time.monotonic()
                p.send_signal(signal.SIGTERM)
                code = p.wait(25)
                took = time.monotonic() - begun
                t.join(5)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
            self.assertIn("a.test", answer[0])
            self.assertNotIn("isError\":true", answer[0])
            self.assertEqual(code, 0)
            self.assertLess(took, 12)        # when it is done, not when the grace is over

    def test_an_mcp_call_that_outlives_the_grace_is_dropped_not_answered_as_failed(self):
        # as for the API: a dropped connection is retried, a made-up tool failure is believed
        with tempfile.TemporaryDirectory() as d:
            api, mcp = _free_port(), _free_port()
            env = dict(os.environ, HOME=d, DNSGEEO_PYTHON=sys.executable, DNSGEEO_BIN=_stub(d, 20),
                       DNSGEEO_SKIP_DATA_REFRESH="1", DNSGEEO_DATA_REFRESH_HOURS="0", DNSGEEO_HEALTH_PROBE="0",
                       DNSGEEO_LOLFSAAS_DB=d + "/data/l.json", DNSGEEO_PSL_PATH=d + "/data/psl",
                       DNSGEEO_IMAGE_DATA_DIR=d + "/none", DNSGEEO_GEOIP_SEED_DIR=d + "/none",
                       DNSGEEO_API_HOST="127.0.0.1", DNSGEEO_MCP_HOST="127.0.0.1", DNSGEEO_API_PORT=str(api),
                       DNSGEEO_MCP_PORT=str(mcp), DNSGEEO_STOP_GRACE_S="2")
            p = subprocess.Popen(["sh", os.path.join(REPO, "tools", "serve_all.sh")], env=env,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            answer = []

            def call():
                try:
                    answer.append(_mcp(mcp, "tools/call", RESOLVE))
                except Exception as exc:  # noqa: BLE001 — the dropped connection
                    answer.append(repr(exc))
            try:
                _wait_for(api)
                _wait_for(mcp)
                t = threading.Thread(target=call)
                t.start()
                _started(d)
                p.send_signal(signal.SIGTERM)
                self.assertEqual(p.wait(12), 0)
                t.join(5)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
            self.assertNotIn("isError", answer[0])
            with self.assertRaises(OSError):       # and nothing keeps the port
                socket.create_connection(("127.0.0.1", mcp), 1).close()
