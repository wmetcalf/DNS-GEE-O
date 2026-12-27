"""A forced WHOIS/RDAP lookup: what it returns, and how often it reaches a registry.

No registry is contacted: `rdap_lookup` and `whois_lookup` are replaced."""
import asyncio
import contextlib
import datetime as dt
import inspect
import io
import json
import os
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import server_common, whois_rdap

CREATED = dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc)
SAVED_AT = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=5)).isoformat()


class FakeRedis:
    def __init__(self, down=False):
        self.data, self.down, self.lock = {}, down, threading.Lock()

    def _up(self):
        if self.down:
            raise ConnectionError("Error -2 connecting to internal-redis.invalid:6379")

    def get(self, k):
        self._up()
        return self.data.get(k)

    def set(self, k, v, nx=False, ex=None):
        self._up()
        with self.lock:
            if nx and k in self.data:
                return None
            self.data[k] = v
            return True

    def setex(self, k, ttl, v):
        self.set(k, v)

    def incr(self, k):
        self._up()
        with self.lock:
            self.data[k] = int(self.data.get(k, 0)) + 1
            return self.data[k]

    def expire(self, k, ttl):
        self._up()

    def delete(self, k):
        self._up()
        self.data.pop(k, None)


class Harness(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.cache = os.path.join(d.name, "cache.json")
        self.calls = []
        self.redis_options = []
        self.registrar = "New Registrar"
        self.fail = None

    def rdap(self, domain, timeout):
        self.calls.append(domain)
        if self.fail:
            raise self.fail
        return "https://rdap.test/" + domain, {
            "events": [{"eventAction": "registration", "eventDate": CREATED.isoformat()}]}

    def whois(self, domain):
        if self.fail:
            raise self.fail
        return {"created_at": CREATED.isoformat(), "registrar": self.registrar}, CREATED

    def save(self, *domains):
        with open(self.cache, "w", encoding="utf-8") as f:
            json.dump({d: {"fetched_at": SAVED_AT, "data": {
                "domain": d, "registrar": "Old Registrar", "created_at": CREATED.isoformat()}} for d in domains}, f)

    def run_tool(self, *domains, refresh=True, timeout="20", redis=None, **env):
        out = io.StringIO()
        base = {k: v for k, v in os.environ.items() if not k.startswith("DNSGEEO_")}
        base["DNSGEEO_WHOIS_REFRESH"] = "1" if refresh else "0"
        if redis is not None:
            base["DNSGEEO_WHOIS_REDIS_URL"] = "redis://stub"
        base.update(env)
        fake = type("m", (), {"Redis": type("R", (), {"from_url": staticmethod(lambda url, **kw: self.redis_options.append(kw) or redis)})})
        with patch.dict(os.environ, base, clear=True), patch.dict(sys.modules, {"redis": fake}), \
                patch.object(whois_rdap, "rdap_lookup", self.rdap), \
                patch.object(whois_rdap, "whois_lookup", self.whois), \
                patch.object(sys, "argv", ["whois_rdap.py", "--cache-path", self.cache, "--timeout", timeout, *domains]), \
                contextlib.redirect_stdout(out):
            self.assertEqual(whois_rdap.main(), 0)
        got = json.loads(out.getvalue())
        return got[0] if len(got) == 1 else got

    def assertSaved(self, got, reason):
        self.assertEqual((got["registrar"], got["cache_hit"], got["whois_fetched_at"]), ("Old Registrar", True, SAVED_AT))
        self.assertIn(reason, got["whois_refresh_error"])


class RefreshTests(Harness):
    def test_default_uses_the_saved_answer_and_dates_it(self):
        self.save("example.com")
        got = self.run_tool("example.com", refresh=False)
        self.assertEqual((self.calls, got["registrar"], got["cache_hit"]), ([], "Old Registrar", True))
        self.assertEqual(got["whois_fetched_at"], SAVED_AT)
        self.assertNotIn("whois_refresh_error", got)

    def test_refresh_asks_again_and_replaces_the_saved_answer(self):
        self.save("example.com")
        got = self.run_tool("example.com")
        self.assertEqual((self.calls, got["registrar"]), (["example.com"], "New Registrar"))
        self.assertNotIn("cache_hit", got)
        self.assertGreater(got["whois_fetched_at"], SAVED_AT)
        later = self.run_tool("example.com", refresh=False)
        self.assertEqual((later["registrar"], later["whois_fetched_at"]), ("New Registrar", got["whois_fetched_at"]))

    def test_a_failed_refresh_gives_the_saved_answer(self):
        for error, reason in ((ValueError("refused"), "refused"), (TimeoutError("slow"), "the lookup failed")):
            with self.subTest(error=error):
                self.save("example.com")
                self.fail = error
                self.assertSaved(self.run_tool("example.com", DNSGEEO_WHOIS_REFRESH_INTERVAL_S="0"), reason)
                self.assertEqual(self.run_tool("example.com", refresh=False)["whois_fetched_at"], SAVED_AT)

    def test_an_answer_without_the_registration_is_a_failed_refresh(self):
        """Some registries refuse with a page of text, which parses as an answer with nothing in it."""
        self.save("example.com")
        with patch.object(self, "rdap", lambda d, t: ("u", {})), \
                patch.object(self, "whois", lambda d: ({}, None)):
            self.assertSaved(self.run_tool("example.com"), "no registration data")

    def test_a_registry_that_hangs_gives_the_saved_answer_in_time(self):
        self.save("example.com")
        started = time.monotonic()
        with patch.object(self, "whois", lambda d: time.sleep(8)):
            got = self.run_tool("example.com", timeout="1")
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertSaved(got, "no answer")

    def test_a_name_with_nothing_saved_cannot_cost_the_others_their_answers(self):
        self.save("example.com")
        started = time.monotonic()
        with patch.object(self, "whois", lambda d: time.sleep(8)):
            saved, new = self.run_tool("example.com", "example.org", timeout="1")
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertSaved(saved, "no answer in time")
        self.assertEqual(new["whois_error"], "no answer in time")
        self.assertNotIn("cache_hit", new)

    def test_a_limit_check_that_stalls_gives_the_saved_answer_in_time(self):
        self.save("example.com")
        redis, started = FakeRedis(), time.monotonic()
        with patch.object(redis, "incr", lambda k: time.sleep(1.2) or 1):
            got = self.run_tool("example.com", redis=redis, timeout="1")
            self.assertLess(time.monotonic() - started, 1.0)
            self.assertSaved(got, "no answer in time")
            time.sleep(0.8)
        self.assertEqual(self.calls, [], "too late to ask a registry")

    def test_only_a_refresh_gives_up_early_on_a_stalled_redis(self):
        for refresh, timeout, want in ((False, "20", None), (True, "20", 2.0), (True, "1", 0.25)):
            self.save("example.com")
            self.run_tool("example.com", refresh=refresh, timeout=timeout, redis=FakeRedis())
            got = self.redis_options.pop()
            self.assertEqual((got.get("socket_timeout"), got.get("socket_connect_timeout")), (want, want))

    def test_no_time_left_asks_nobody_and_uses_no_limit(self):
        self.save("example.com")
        self.assertSaved(self.run_tool("example.com", timeout="0"), "no answer in time")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.run_tool("example.com")["registrar"], "New Registrar")

    def test_nothing_saved_is_an_ordinary_lookup(self):
        self.fail = ValueError("refused")
        got = self.run_tool("example.com")
        self.assertEqual(got["whois_error"], "refused")
        self.assertNotIn("whois_refresh_error", got)
        self.assertNotIn("whois_fetched_at", got)

    def test_one_domain_is_not_asked_again_at_once(self):
        for redis in (None, FakeRedis()):
            with self.subTest(redis=redis is not None):
                self.calls.clear()
                self.save("example.com")
                self.run_tool("example.com", redis=redis)
                again = self.run_tool("www.example.com", redis=redis)
                self.assertEqual(self.calls, ["example.com"])
                self.assertIn("limit", again["whois_refresh_error"])
                self.assertEqual((again["registrar"], again["cache_hit"]), ("New Registrar", True))

    def test_all_domains_together_are_limited(self):
        names = [f"example{i}.com" for i in range(6)]
        for redis in (None, FakeRedis()):
            with self.subTest(redis=redis is not None):
                self.calls.clear()
                self.save(*names)
                got = self.run_tool(*names, redis=redis, DNSGEEO_WHOIS_REFRESH_PER_MINUTE="2")
                self.assertEqual(len(self.calls), 2)
                self.assertEqual(sum("limit" in g.get("whois_refresh_error", "") for g in got), 4)

    def test_a_limit_that_cannot_be_checked_refuses(self):
        self.save("example.com")
        got = self.run_tool("example.com", redis=FakeRedis(down=True))
        self.assertSaved(got, "limit")
        self.assertEqual(self.calls, [])


class NothingInternalTests(Harness):
    """`whois_refresh_error` and `whois_error` reach anyone who can call the API, and so does
    the helper's stderr when it fails."""

    def check(self, want, **kw):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            got = self.run_tool("example.com", **kw)
        self.assertEqual(got.get("whois_refresh_error") or got["whois_error"], want)
        for private in ("internal", "6379", os.path.dirname(self.cache), "secret"):
            self.assertNotIn(private, json.dumps(got) + err.getvalue())

    def test_redis_down(self):
        self.save("example.com")
        self.check("refresh limit could not be checked", redis=FakeRedis(down=True))

    def test_unwritable_limit_file(self):
        self.save("example.com")
        os.mkdir(self.cache + ".refreshes")
        self.check("refresh limit could not be checked")

    def test_a_setting_that_is_not_a_number(self):
        self.save("example.com")
        self.check("refresh limit could not be checked", DNSGEEO_WHOIS_REFRESH_INTERVAL_S="secret")

    def test_an_unexpected_error_in_the_lookup(self):
        self.fail = OSError(2, "No such file", "/srv/secret/file")
        for saved in (True, False):
            with self.subTest(saved=saved):
                self.save(*(["example.com"] if saved else []))
                with patch.object(self, "whois", lambda d: ({}, None)):
                    self.check("the lookup failed")


class OptionTests(unittest.TestCase):
    @patch("tools.server_common._run_binary", return_value=b"[]")
    def test_only_a_caller_who_asks_forces_a_lookup(self, run):
        with patch.dict(os.environ, {"DNSGEEO_WHOIS_REFRESH": "1"}):
            for asked, want in ((True, "1"), (None, "0"), (False, "0")):
                server_common.run_dnsgeeo(["example.com"], whois=True, whois_refresh=asked)
                self.assertEqual(run.call_args.args[1]["DNSGEEO_WHOIS_REFRESH"], want)

    @patch("tools.server_common._run_binary", return_value=b"[]")
    def test_both_servers_pass_the_choice_on(self, run):
        from tools import api_server, mcp_server
        tool = getattr(mcp_server.dnsgeeo_resolve, "fn", mcp_server.dnsgeeo_resolve)
        for asked, want in ((True, "1"), (None, "0")):
            api_server.resolve(api_server.ResolveRequest(domains=["example.com"], whois_refresh=asked))
            self.assertEqual(run.call_args.args[1]["DNSGEEO_WHOIS_REFRESH"], want)
            run.reset_mock()
            answer = tool(["example.com"], whois_refresh=asked)
            if inspect.isawaitable(answer):
                asyncio.run(answer)
            self.assertEqual(run.call_args.args[1]["DNSGEEO_WHOIS_REFRESH"], want)


if __name__ == "__main__":
    unittest.main()
