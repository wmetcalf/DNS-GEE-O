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
    from tools import scrape_afraid_registry as scr
except ImportError:
    scr = None


def _page(n, total, rows):
    body = "".join(f"<tr class='trd'><td><a href='#'>{d}</a></td><td>{t}</td></tr>" for d, t in rows)
    return f"<html><head><title>Page {n} of {total}</title></head><body><table>{body}</table></body></html>"


@unittest.skipIf(scr is None, "bs4 unavailable")
class Round35ScrapeTests(unittest.TestCase):
    def test_partial_scrape_is_not_complete(self):
        pages = {1: _page(1, 3, [("a.com", "public")]), 2: None}   # page 2 fails
        with patch.object(scr, "fetch_page", lambda page, delay: pages.get(page)), patch.object(scr.time, "sleep", lambda s: None):
            domains, complete = scr.scrape_all(delay=0)
        self.assertEqual(domains, ["a.com"]); self.assertFalse(complete)

    def test_empty_page_with_unknown_page_count_is_not_complete(self):
        blank = "<html><head><title>Domain Registry</title></head><body><table></table></body></html>"
        pages = {1: _page(1, 0, [("a.com", "public")]).replace("<title>Page 1 of 0</title>", "<title>Domain Registry</title>"), 2: blank}
        with patch.object(scr, "fetch_page", lambda page, delay: pages.get(page)), patch.object(scr.time, "sleep", lambda s: None):
            domains, complete = scr.scrape_all(delay=0)
        self.assertEqual(domains, ["a.com"]); self.assertFalse(complete)

    def test_max_pages_is_the_operators_limit_not_a_failure(self):
        pages = {i: _page(i, 10, [(f"d{i}.com", "public")]) for i in range(1, 11)}
        with patch.object(scr, "fetch_page", lambda page, delay: pages[page]), patch.object(scr.time, "sleep", lambda s: None):
            domains, complete = scr.scrape_all(delay=0, max_pages=3)
        self.assertEqual(domains, ["d1.com", "d2.com", "d3.com"]); self.assertTrue(complete)

    def test_full_scrape_is_complete(self):
        pages = {1: _page(1, 2, [("a.com", "public")]), 2: _page(2, 2, [("b.com", "public")])}
        with patch.object(scr, "fetch_page", lambda page, delay: pages[page]), patch.object(scr.time, "sleep", lambda s: None):
            domains, complete = scr.scrape_all(delay=0)
        self.assertEqual(domains, ["a.com", "b.com"]); self.assertTrue(complete)

    def test_zero_tolerance_accepts_an_unchanged_size(self):
        # --max-shrink-pct 0 means "no shrink allowed": a same-size refresh (0.0% shrink) is no shrink and must be written
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "afraid.txt"); open(out, "w").write("".join(f"d{i}.com\n" for i in range(2000)))   # above the 1000-domain floor
            same = [f"d{i}.com" for i in range(1999)] + ["x.com"]   # one registration replaced: the same size
            with patch.object(scr, "scrape_all", lambda **k: (same, True)), patch.object(sys, "argv", ["scr", "-o", out, "--max-shrink-pct", "0"]):
                self.assertEqual(scr.main(), 0)
            self.assertIn("x.com", open(out).read())
            with patch.object(scr, "scrape_all", lambda **k: (same[:1999], True)), patch.object(sys, "argv", ["scr", "-o", out, "--max-shrink-pct", "0"]):
                self.assertEqual(scr.main(), 1)   # any real shrink is still refused under 0

    def test_main_refuses_a_truncated_list_and_the_exact_shrink_bound(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "afraid.txt"); open(out, "w").write("".join(f"d{i}.com\n" for i in range(2000)))
            with patch.object(scr, "scrape_all", lambda **k: ([f"x{i}.com" for i in range(1500)], False)), patch.object(sys, "argv", ["scr", "-o", out]):
                self.assertEqual(scr.main(), 1)                    # incomplete: refused
            self.assertEqual(sum(1 for _ in open(out)), 2000)      # untouched
            with patch.object(scr, "scrape_all", lambda **k: ([f"x{i}.com" for i in range(1000)], True)), patch.object(sys, "argv", ["scr", "-o", out]):
                self.assertEqual(scr.main(), 1)                    # exactly 50% smaller: refused too
            with patch.object(scr, "scrape_all", lambda **k: ([f"x{i}.com" for i in range(1500)], False)), patch.object(sys, "argv", ["scr", "-o", out, "--allow-partial"]):
                self.assertEqual(scr.main(), 0)
            self.assertEqual(sum(1 for _ in open(out)), 1500)


if __name__ == "__main__":
    unittest.main()
