import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from tools import whois_rdap
except ImportError as exc:   # python-whois / publicsuffixlist missing in this interpreter
    whois_rdap = None
    _WHY = str(exc)


@unittest.skipIf(whois_rdap is None, "whois_rdap deps unavailable")
class Round35WhoisTests(unittest.TestCase):
    def test_empty_name_returns_six_values(self):
        self.assertEqual(len(whois_rdap.psl_private_info(".")), 6)
        self.assertEqual(len(whois_rdap.psl_private_info("example.com")), 6)

    def test_hostname_shape(self):
        for ok in ("example.com", "xn--bcher-kva.example", "a_b.example.com", "host-1.example", "उदाहरण.duckdns.org", "bücher.example", "日本語.jp"):   # IDN with combining marks (Devanagari vowel signs are category Mn/Mc)
            self.assertTrue(whois_rdap.valid_hostname(ok), ok)
        for bad in ("x#y.com", "evil.com/../../x", "a?b=c.com", "user@host.com", "a b.com", "a:53", ""):
            self.assertFalse(whois_rdap.valid_hostname(bad), bad)

    def test_rdap_url_is_encoded(self):
        seen = {}

        def fake_urlopen(req, timeout):
            seen["url"] = req.full_url
            raise OSError("stop here")
        with patch.object(whois_rdap.urllib.request, "urlopen", fake_urlopen):
            with self.assertRaises(OSError):
                whois_rdap.rdap_lookup("x#y.com", 1)
        self.assertEqual(seen["url"], "https://rdap.org/domain/x%23y.com")

    def test_env_ints_are_tolerant(self):
        with patch.dict(os.environ, {"DNSGEEO_WHOIS_WORKERS": "four", "DNSGEEO_WHOIS_CACHE_TTL_HOURS": "48h"}):
            self.assertEqual(whois_rdap._env_int("DNSGEEO_WHOIS_WORKERS", 8), 8)
            self.assertEqual(whois_rdap._env_int("DNSGEEO_WHOIS_CACHE_TTL_HOURS", 24), 24)
        with patch.dict(os.environ, {"DNSGEEO_WHOIS_WORKERS": "3"}):
            self.assertEqual(whois_rdap._env_int("DNSGEEO_WHOIS_WORKERS", 8), 3)

    def test_save_cache_is_atomic(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json")
            whois_rdap.save_cache(p, {"a": 1})
            self.assertEqual(whois_rdap.load_cache(p), {"a": 1})
            self.assertEqual([f for f in os.listdir(d) if f.endswith(".tmp")], [])
            real_replace = os.replace
            with patch.object(whois_rdap.os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    whois_rdap.save_cache(p, {"b": 2})
            self.assertEqual(whois_rdap.load_cache(p), {"a": 1})   # the previous cache survives a failed write
            self.assertEqual([f for f in os.listdir(d) if f.endswith(".tmp")], [])

    def test_invalid_name_is_answered_not_looked_up(self):
        import json, subprocess
        out = subprocess.run([sys.executable, str(ROOT / "tools" / "whois_rdap.py"), "--list", "x#y.com,.", "--no-whois", "--no-rdap", "--no-cache"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        res = json.loads(out.stdout)
        self.assertEqual([r["domain"] for r in res], ["x#y.com", "."])
        self.assertEqual(res[0].get("error"), "invalid hostname")
        self.assertEqual(res[0].get("whois_error"), "invalid hostname")   # the field the Go wrapper forwards (whois_tool.go); "error" alone is dropped




@unittest.skipIf(whois_rdap is None, "whois_rdap deps unavailable")
class Round36WhoisTests(unittest.TestCase):
    def test_owner_comment_rule(self):
        f = whois_rdap.psl_owner_from_comment
        self.assertEqual(f("Google LLC"), "Google LLC")
        self.assertEqual(f("A2 Hosting : https://www.a2hosting.com"), "A2 Hosting")
        self.assertEqual(f("Submitted by Tyler Hall <sysadmin@a2hosting.com>"), "")
        self.assertEqual(f("T.Kabu <webmaster@fvg-on.net>"), "")
        self.assertEqual(f("===END PRIVATE DOMAINS==="), "")

    def test_new_cache_honours_a_restrictive_umask(self):
        old = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "c.json"); whois_rdap.save_cache(p, {"a": 1})
                self.assertEqual(oct(os.stat(p).st_mode & 0o777), "0o600")
        finally:
            os.umask(old)

    def test_save_cache_writes_through_a_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "target.json"); link = os.path.join(d, "link.json")
            open(target, "w").write('{"old": 1}'); os.symlink(target, link)
            whois_rdap.save_cache(link, {"new": 2})
            self.assertTrue(os.path.islink(link)); self.assertEqual(whois_rdap.load_cache(target), {"new": 2})   # the link survives, the TARGET got the data

    def test_save_cache_keeps_the_file_world_readable(self):
        cur = os.umask(0); os.umask(cur)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json"); whois_rdap.save_cache(p, {"a": 1})
            self.assertEqual(oct(os.stat(p).st_mode & 0o777), oct(0o666 & ~cur))   # a NEW cache: what open(path, "w") gave it under this umask
            os.chmod(p, 0o600); whois_rdap.save_cache(p, {"a": 2})
            self.assertEqual(oct(os.stat(p).st_mode & 0o777), "0o600")   # a PRIVATE cache stays private across the rewrite

if __name__ == "__main__":
    unittest.main()
