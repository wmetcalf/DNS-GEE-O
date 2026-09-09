import pathlib
import sys
import tempfile
import textwrap
import unittest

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


if __name__ == "__main__":
    unittest.main()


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
                data_refresh._copy_with_deadline(self._R(body, cl), out, "u", 16); accepted = True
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
        class R:
            def __init__(s): s.b = io.BytesIO(raw)
            def read(s, n=-1): return s.b.read(n)
            def read1(s, n=-1): return s.b.read(n)
            def getheader(s, k): return None
            def __enter__(s): return s
            def __exit__(s, *a): pass
        cwd = os.getcwd(); d = tempfile.mkdtemp(); os.chdir(d)
        try:
            with unittest.mock.patch.object(geoip_fetch.urllib.request, "urlopen", lambda *a, **k: R()):
                with self.assertRaises(Exception):   # the escaping member is REFUSED (tarfile.OutsideDestinationError surfaces as a failed refresh)
                    geoip_fetch.download_and_extract("GeoLite2-City", "k", os.path.join(d, "out", "city.mmdb"))
            found = [os.path.join(r, f) for base in (d, tempfile.gettempdir()) for r, _, fs in os.walk(base) for f in fs if f == "escaped.txt"]
            self.assertEqual(found, [], found)
        finally:
            os.chdir(cwd)
