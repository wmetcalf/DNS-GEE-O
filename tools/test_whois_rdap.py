import os
import pathlib
import sys
import tempfile
import subprocess
import json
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
        for ok in ("example.com", "xn--bcher-kva.example", "a_b.example.com", "host-1.example", "उदाहरण.duckdns.org", "bücher.example", "日本語.jp", "نامه\u200cای.duckdns.org", "क्\u200dष.example", "col·legi.cat", "ノ・ハ.jp", "Bücher.Example", "ＥＸＡＭＰＬＥ.com"):   # IDN with combining marks (Devanagari vowel signs are category Mn/Mc), the CONTEXTJ joiners (category Cf) and CONTEXTO marks
            self.assertTrue(whois_rdap.valid_hostname(ok), ok)
        for bad in ("x#y.com", "evil.com/../../x", "a?b=c.com", "user@host.com", "a b.com", "a:53", "", "ab\u200ccd.com", "co·mo.com"):   # a joiner or a middle dot OUT of context (col·lab is IN context: the dot sits between two l) is what IDNA refuses
            self.assertFalse(whois_rdap.valid_hostname(bad), bad)

    def test_classification_and_cache_use_the_canonical_name(self):
        # UTS 46 mapped what was LOOKED UP but not what was CLASSIFIED: a fullwidth d got duckdns.org's registrar and 'not private';
        # 267 ignorable codepoints each minted a fresh cache key; an xn-- spelling missed the PSL's U-label private rules
        import io, json, subprocess, types
        names = ["evil.\uff44uckdns.org", "evil.duckdns\ufe00.org", "evil.xn--90amc.xn--p1acf", "Example.COM", "exam\u034fple.com"]   # U+034F (CGJ, category Mn) passes the char filter and UTS 46 deletes it
        self.assertEqual(whois_rdap.canonical_hostname(names[0]), "evil.duckdns.org")
        self.assertEqual(whois_rdap.canonical_hostname(names[2]), "evil.биз.рус")
        self.assertTrue(whois_rdap.valid_hostname(names[4]))
        self.assertEqual(whois_rdap.canonical_hostname(names[3]), whois_rdap.canonical_hostname(names[4]))
        self.assertEqual(whois_rdap.canonical_hostname("xn--ls8h.duckdns.org"), "xn--ls8h.duckdns.org")   # an xn-- label IDNA 2008 refuses (an emoji) stays as it is on the wire: not a reason to void the name
        self.assertEqual(whois_rdap.canonical_hostname("💩.duckdns.org"), "xn--ls8h.duckdns.org")   # and its Unicode spelling is the SAME name: one canonical form
        self.assertTrue(whois_rdap.valid_hostname("💩.duckdns.org")); self.assertEqual(whois_rdap._alabel("💩.duckdns.org"), "xn--ls8h.duckdns.org")
        for bad in ("a b.com", "a\u2028b.com", "a\x01b.com", "x\u200bz.com", "a\u3002b.example", "a\uff0eb.example", "a\u2488b.example",
                    "💩a\u200cb.com", "💩אa.com", "אa.duckdns.org", "xn--9caaa" + "a" * 60 + ".example", "💩" * 100 + ".example", "xn--ls8h" + "a" * 60 + ".example", "x" * 64 + ".example"):   # separators, controls, an unlisted format char, a full stop UTS 46 maps to '.', a joiner out of context BEHIND an emoji (idna stops at the emoji), a bidi violation, a 64-octet label in every spelling
            self.assertFalse(whois_rdap.valid_hostname(bad), repr(bad))
        self.assertEqual(whois_rdap.canonical_hostname("xn--a-zhc.duckdns.org"), "xn--a-zhc.duckdns.org")   # the punycode of a bidi-invalid string is the A-label of no name: an opaque ASCII label, its own name (the Unicode spelling above is refused, and they are not the same name)
        self.assertTrue(whois_rdap.valid_hostname("xn--ls8h.duckdns.org"))
        self.assertEqual(whois_rdap.canonical_hostname("evil.xn--uckdns-9x68a.org"), "evil.xn--uckdns-9x68a.org")   # the punycode of a FULLWIDTH d spelling: UTS 46 maps it to plain duckdns, so this label is the A-label of nothing — an opaque name of its own, never duckdns
        self.assertEqual(whois_rdap.canonical_hostname("xn--mnchen-bja54d.de"), "xn--mnchen-bja54d.de")   # the punycode of mü<SOFT HYPHEN>nchen: the ignorable is deleted by UTS 46, so this is its own opaque name, never münchen.de (it used to share münchen.de's lookups and cache key)
        a253 = ".".join(["a" * 63] * 3) + "." + "b" * 61; self.assertEqual(len(a253), 253)
        self.assertTrue(whois_rdap.valid_hostname(a253)); self.assertFalse(whois_rdap.valid_hostname(a253 + "c"))
        self.assertFalse(whois_rdap.valid_hostname("evil.duckdns..org"))   # an empty label: the PSL matcher dropped it and the row named duckdns.org, a domain the caller never sent, while the DDNS matcher said none
        self.assertTrue(whois_rdap.valid_hostname("\u034f" * 250 + "muenchen.de"))   # 261 characters of caller spelling, 11 on the wire: the bound is the A-label's, not the spelling's
        self.assertTrue(whois_rdap.valid_hostname("xn--mnchen-3ya.de"))
        long_u = ".".join(["日本語"] * 17) + ".jp"   # 70 characters as U-labels, 257 as A-labels: DNS carries the latter
        self.assertFalse(whois_rdap.valid_hostname(long_u))
        sixteen = ".".join(["日本語"] * 16) + ".jp"; self.assertLessEqual(len(whois_rdap._alabel(sixteen)), 253)
        self.assertTrue(whois_rdap.valid_hostname(sixteen)); self.assertTrue(whois_rdap.valid_hostname(whois_rdap._alabel(sixteen)))   # the accept side, in both spellings
        with tempfile.TemporaryDirectory() as d:   # ONE cache key for the two spellings: the second run is a hit, one WHOIS query in all
            cache = os.path.join(d, "c.json"); fake_whois = types.SimpleNamespace(creation_date=None, expiration_date=None, updated_date=None, registrar="R", name_servers=None, emails=None, org=None, address=None, city=None, state=None, country=None, zipcode=None, dnssec=None, status=None, registrant_postal_code=None)
            asked = []
            with patch.object(whois_rdap.whois, "whois", lambda domain: asked.append(domain) or fake_whois), patch.object(sys, "argv", ["whois_rdap", "--list", ",".join(names[3:]), "--no-rdap", "--cache-path", cache]), patch.object(sys, "stdout", io.StringIO()):
                whois_rdap.main()
            self.assertEqual(asked, ["example.com"]); self.assertEqual(list(json.load(open(cache))), ["example.com"])
        out = subprocess.run([sys.executable, whois_rdap.__file__, "--list", ",".join(names[:3]), "--no-whois", "--no-rdap", "--no-cache"], capture_output=True, text=True, timeout=120)
        self.assertEqual(out.returncode, 0, out.stderr[-500:])
        res = {e["domain"]: e for e in json.loads(out.stdout)}
        self.assertEqual(res[names[0]].get("ddns_provider_by_suffix"), "duckdns", res[names[0]])
        self.assertTrue(res[names[1]].get("psl_is_private"), res[names[1]])
        self.assertEqual(res[names[2]].get("psl_private_owner"), "Rusnames Limited", res[names[2]])
        self.assertEqual(sorted(res), sorted(names[:3]))   # the caller's spelling is what the answer is filed under
        with patch.object(whois_rdap, "idna", None):   # without the idna package the stdlib codec (IDNA 2003) would answer for faß.de as fass.de: refused instead
            self.assertFalse(whois_rdap.valid_hostname("faß.de")); self.assertTrue(whois_rdap.valid_hostname("Example.com"))

    def test_afraid_list_matches_the_canonical_root(self):
        # the shipped list carries xn-- entries (15); the root compared against it is the canonical U-label form since 6464b45
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "afraid.txt"); open(p, "w", encoding="utf-8").write("xn--ds-bja.org\nmooo.com\n")
            with patch.dict(os.environ, {"DNSGEEO_AFRAID_DOMAINS_PATH": p}), patch.object(whois_rdap, "_AFRAID_PUBLIC_DOMAINS", None):
                self.assertTrue(whois_rdap.is_afraid_public_registration(whois_rdap.canonical_hostname("host.xn--ds-bja.org")))
                self.assertTrue(whois_rdap.is_afraid_public_registration(whois_rdap.canonical_hostname("host.dés.org")))
                self.assertTrue(whois_rdap.is_afraid_public_registration("sub.mooo.com"))
            whois_rdap._AFRAID_PUBLIC_DOMAINS = None

    def test_lookups_ask_about_the_idna2008_alabel(self):
        # the stdlib codec (python-whois's own) maps ZWNJ away: نامه‌ای.com became xn--mgba3gch31f.com, the registrar of ANOTHER name
        import types
        name = "نامه\u200cای.com"
        self.assertEqual(name.encode("idna"), b"xn--mgba3gch31f.com")   # the trap, as the stdlib has it
        asked = []
        fake = types.SimpleNamespace(creation_date=None, expiration_date=None, updated_date=None, registrar="R", name_servers=None, emails=None, org=None, address=None, city=None, state=None, country=None, zipcode=None, dnssec=None, status=None, registrant_postal_code=None)
        with patch.object(whois_rdap.whois, "whois", lambda domain: asked.append(domain) or fake):
            whois_rdap.whois_lookup(name)
        self.assertEqual(asked, ["xn--mgba3gch31f060k.com"])
        seen = {}
        class _Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b"{}"
        with patch.object(whois_rdap.urllib.request, "urlopen", lambda req, timeout=None: seen.setdefault("url", req.full_url) and _Resp()):
            url, _ = whois_rdap.rdap_lookup(name, 5)
        self.assertEqual(url, "https://rdap.org/domain/xn--mgba3gch31f060k.com")
        self.assertEqual(whois_rdap._alabel("col·legi.cat"), "xn--collegi-xma.cat")
        self.assertEqual(whois_rdap._alabel("Bücher.Example"), "xn--bcher-kva.example")   # case-mapped either way: the wire fallback remaps too, so this line pins the RESULT, not uts46=True
        self.assertEqual(whois_rdap._alabel("ｄuckdns.org"), "duckdns.org")   # what uts46=True buys and nothing else does: width/compat mapping (fullwidth ｄ → d); uts46=False refuses U+FF44 outright
        self.assertEqual(whois_rdap._alabel("ﬁ.example"), "fi.example")
        self.assertEqual(whois_rdap._alabel("example.com"), "example.com")
        self.assertEqual(whois_rdap._alabel("a_b.bücher.example"), "a_b.xn--bcher-kva.example")   # per label: IDNA is not asked about an ASCII label it would refuse
        self.assertEqual(whois_rdap.canonical_hostname("A_B.XN--BCHER-KVA.example"), "a_b.bücher.example")
        self.assertEqual(whois_rdap.canonical_hostname("xn--abc-.example"), "xn--abc-.example")   # decodes to ASCII: no IDN, and xn--abc- is not the name abc
        self.assertEqual(whois_rdap.canonical_hostname("xn--a.example"), "xn--a.example")   # decodes to U+0080, a control: the A-label of nothing, kept as the opaque ASCII label it is
        self.assertEqual(whois_rdap.canonical_hostname("xn--jm6c.example"), "xn--jm6c.example")   # the punycode of the ligature ﬁ, which UTS 46 maps to fi: not the name fi.example — kept as the opaque ASCII label it is on the wire
        self.assertEqual(whois_rdap._alabel("xn--jm6c.example"), "xn--jm6c.example")
        self.assertFalse(whois_rdap.valid_hostname("¨a.example"))   # U+00A8 maps to a space plus a combining mark: the wire fallback's filter, not just idna's
        self.assertFalse(whois_rdap.valid_hostname("💩·a.example"))   # a middle dot out of context BEHIND an emoji: the CONTEXTO arm of the fallback
        n63 = max(n for n in range(1, 80) if len("xn--" + ("é" * n).encode("punycode").decode()) <= 63)   # punycode compresses repeats: find the edge instead of assuming it
        self.assertEqual(len(whois_rdap._alabel("é" * n63 + ".x").split(".")[0]), 63)
        self.assertTrue(whois_rdap.valid_hostname("é" * n63 + ".example")); self.assertFalse(whois_rdap.valid_hostname("é" * (n63 + 1) + ".example"))   # 63 / 64 octets as an A-label
        self.assertEqual(whois_rdap.canonical_hostname("xn--Bcher-kva.example"), "bücher.example")   # case inside the punycode is still the same A-label once lowercased
        self.assertFalse(whois_rdap.valid_hostname("xn--" + "9caaa" + "a" * 60 + ".example"))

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

    def test_save_cache_rewrites_in_place_when_the_directory_refuses_a_temp_file(self):
        # a service user that owns the cache FILE in a root-owned directory (/var/cache): the write-then-rename needs
        # a temp file the directory refuses; the previous in-place open worked there and must keep working
        if os.geteuid() == 0:
            self.skipTest("root ignores directory modes")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json"); open(p, "w").write('{"old": 1}'); os.chmod(p, 0o600)
            os.chmod(d, 0o555)
            try:
                whois_rdap.save_cache(p, {"new": 2})
                self.assertEqual(json.load(open(p)), {"new": 2})
                self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)   # the file's own mode, untouched
                with self.assertRaises(OSError):   # no file to rewrite either: the caller's problem, said as OSError
                    whois_rdap.save_cache(os.path.join(d, "absent.json"), {"x": 1})
            finally:
                os.chmod(d, 0o755)

    def test_a_cache_that_cannot_be_saved_does_not_cost_the_results(self):
        # main() prints the results it collected even when the cache store refuses the write (a warning on stderr):
        # the lookup itself is stubbed (no network), the refusal is a real 0555 directory with no file to rewrite
        if os.geteuid() == 0:
            self.skipTest("root ignores directory modes")
        import io, contextlib
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o555)
            try:
                out = io.StringIO(); err = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                     patch.object(sys, "argv", ["whois_rdap.py", "--cache-path", os.path.join(d, "absent.json"), "--timeout", "1", "example.com"]), \
                     patch.object(whois_rdap, "rdap_lookup", lambda root, timeout: ("https://rdap.example/domain/" + root, {"ldhName": root, "entities": [], "events": []})), \
                     patch.object(whois_rdap, "whois_lookup", lambda root: ({"registrar": "stub"}, None)):   # the lookups stubbed: no network, a fresh payload that dirties the cache
                    try:
                        whois_rdap.main()
                    except SystemExit as e:
                        self.assertIn(e.code, (0, None))
                self.assertTrue(out.getvalue().strip().startswith("["), out.getvalue()[:80])
                self.assertIn("whois cache not saved", err.getvalue())
            finally:
                os.chmod(d, 0o755)

    def test_load_cache_waits_for_an_in_place_rewrite(self):
        # the in-place fallback truncates under LOCK_EX; a reader must wait for the whole file, not read a truncated one
        import fcntl, threading
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json"); whois_rdap.save_cache(p, {str(i): i for i in range(2000)})
            fd = os.open(p, os.O_RDWR); fcntl.flock(fd, fcntl.LOCK_EX)   # a writer mid-rewrite
            os.ftruncate(fd, 0)   # the file is empty for as long as the lock is held
            got = {}
            t = threading.Thread(target=lambda: got.update(whois_rdap.load_cache(p))); t.start(); t.join(0.5)
            self.assertTrue(t.is_alive(), "the reader did not wait for the writer's lock")
            os.write(fd, json.dumps({"a": 1}).encode()); fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)
            t.join(5); self.assertEqual(got, {"a": 1})

    def test_load_cache_reads_unlocked_where_flock_is_refused(self):
        # a filesystem without flock: the cache is read (with a warning), never reported empty and then overwritten with one entry
        import fcntl, io, contextlib
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json"); whois_rdap.save_cache(p, {str(i): i for i in range(50)})
            err = io.StringIO()
            with patch.object(fcntl, "flock", side_effect=OSError(38, "Function not implemented")), contextlib.redirect_stderr(err):
                self.assertEqual(len(whois_rdap.load_cache(p)), 50)
            self.assertIn("cannot be locked", err.getvalue())

    def test_in_place_rewrite_proceeds_unlocked_where_flock_is_refused(self):
        # the read side's rule, mirrored: a filesystem without flock still gets the cache rewritten (with a warning)
        if os.geteuid() == 0:
            self.skipTest("root ignores directory modes")
        import fcntl, io, contextlib
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.json"); open(p, "w").write('{"old": 1}'); os.chmod(d, 0o555)
            try:
                err = io.StringIO()
                with patch.object(fcntl, "flock", side_effect=OSError(38, "Function not implemented")), contextlib.redirect_stderr(err):
                    whois_rdap.save_cache(p, {"new": 2})
                self.assertEqual(json.load(open(p)), {"new": 2}); self.assertIn("cannot be locked", err.getvalue())
            finally:
                os.chmod(d, 0o755)

    def test_cache_works_without_fcntl(self):
        # the helper runs wherever the binary runs (Windows too): no fcntl there must mean unlocked I/O, not a crash
        import builtins
        real_import = builtins.__import__
        def no_fcntl(name, *a, **k):
            if name == "fcntl":
                raise ImportError("No module named 'fcntl'")
            return real_import(name, *a, **k)
        with tempfile.TemporaryDirectory() as d, patch.object(builtins, "__import__", no_fcntl):
            p = os.path.join(d, "c.json"); whois_rdap.save_cache(p, {"a": 1}); self.assertEqual(whois_rdap.load_cache(p), {"a": 1})
            if os.geteuid() != 0:
                os.chmod(d, 0o555)
                try:
                    whois_rdap.save_cache(p, {"b": 2}); self.assertEqual(whois_rdap.load_cache(p), {"b": 2})   # the in-place fallback, unlocked
                finally:
                    os.chmod(d, 0o755)

    def test_a_bad_date_field_does_not_drop_the_entry(self):
        # python-whois hands back the RAW string when no date format matches ('0000-00-00', 'not defined'): the entry must keep
        # its other fields — through whois_lookup itself, not the date parser alone (a guard on one field left its twin unguarded)
        import datetime as dt, types
        fake = types.SimpleNamespace(creation_date=dt.datetime(2020, 1, 2, tzinfo=dt.timezone.utc), expiration_date="0000-00-00", updated_date="not defined",
                                     registrar="Stub Registrar", name_servers=["ns1.example"], emails=None, org=None, address=None, city=None, state=None, country=None, zipcode=None, dnssec=None, status=None, registrant_postal_code=None)
        with patch.object(whois_rdap.whois, "whois", lambda domain: fake):
            info, created = whois_rdap.whois_lookup("example.com")
        self.assertEqual(info.get("registrar"), "Stub Registrar"); self.assertIsNone(info.get("expiration_date")); self.assertIsNone(info.get("updated_date"))
        self.assertIsNotNone(created)

    def test_an_afraid_list_that_is_not_utf8_is_skipped_not_fatal(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "afraid.txt"); open(p, "wb").write(b"caf\xe9.example\n")
            with patch.dict(os.environ, {"DNSGEEO_AFRAID_DOMAINS_PATH": p}):
                whois_rdap._AFRAID_PUBLIC_DOMAINS = None
                got = whois_rdap._load_afraid_public_domains()   # no exception: the bad candidate is skipped and the next one (the repo's list) serves
                self.assertNotIn("caf\xe9.example", got); self.assertIsInstance(got, frozenset)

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
