"""
Unit tests for backend/url_check.py. Standard library only, no database needed.

Run from the project root:
    python3 tests/test_url_check_logic.py
"""
import csv
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.url_check import (  # noqa: E402
    InvalidUrl,
    SlidingWindowLimiter,
    build_candidates,
    defang,
    sha256_hex,
)

OPENPHISH = ROOT / "data" / "raw" / "openphish.txt"
URLHAUS = ROOT / "data" / "raw" / "urlhaus_full.csv"


def etl_hash(url: str) -> str:
    # Same expression the ETL scripts use to fill threat_urls.url_hash.
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


class CandidateTests(unittest.TestCase):
    def test_as_typed_is_first(self):
        c = build_candidates("https://Example.com/Path?a=B")
        self.assertEqual(c[0], "https://Example.com/Path?a=B")
        self.assertIn("https://example.com/Path?a=B", c)  # host lowercased, path kept

    def test_no_scheme_tries_both(self):
        c = build_candidates("evil.example/login")
        self.assertIn("https://evil.example/login", c)
        self.assertIn("http://evil.example/login", c)

    def test_trailing_slash_variants(self):
        self.assertIn("http://evil.example", build_candidates("http://evil.example/"))
        self.assertIn("http://evil.example/", build_candidates("http://evil.example"))

    def test_path_slash_is_not_stripped(self):
        c = build_candidates("http://evil.example/a/")
        self.assertNotIn("http://evil.example/a", c)

    def test_no_duplicates(self):
        c = build_candidates("http://evil.example/x")
        self.assertEqual(len(c), len(set(c)))

    def test_rejects_bad_input(self):
        for bad in ["", "   ", "ftp://x.example/a", "javascript:alert(1)",
                    "http://", "http://nodot/", "http://a b.example/",
                    "http://x.example/a\nb", "a" * 2100]:
            with self.assertRaises(InvalidUrl, msg=repr(bad[:30])):
                build_candidates(bad)


class DefangTests(unittest.TestCase):
    def test_scheme_and_host(self):
        self.assertEqual(defang("https://a.b.example/x.php?q=1.2"),
                         "hxxps://a[.]b[.]example/x.php?q=1.2")

    def test_http(self):
        self.assertEqual(defang("http://evil.example/"), "hxxp://evil[.]example/")

    def test_never_clickable(self):
        self.assertNotIn("http", defang("http://evil.example/http-in-path").split("/")[0])
        self.assertFalse(defang("https://evil.example/").startswith("http"))


class LimiterTests(unittest.TestCase):
    def test_blocks_then_recovers(self):
        lim = SlidingWindowLimiter(max_calls=3, window_seconds=60)
        for i in range(3):
            self.assertTrue(lim.allow("ip", now=100 + i)[0])
        ok, retry = lim.allow("ip", now=103)
        self.assertFalse(ok)
        self.assertGreaterEqual(retry, 1)
        self.assertTrue(lim.allow("ip", now=161)[0])

    def test_keys_independent(self):
        lim = SlidingWindowLimiter(max_calls=1, window_seconds=60)
        self.assertTrue(lim.allow("a", now=0)[0])
        self.assertFalse(lim.allow("a", now=1)[0])
        self.assertTrue(lim.allow("b", now=1)[0])


@unittest.skipUnless(OPENPHISH.exists(), "raw OpenPhish file not present")
class RealDataTests(unittest.TestCase):
    """Checks against the real feed files that the ETL loads."""

    def test_every_openphish_url_hashes_to_stored_value(self):
        n = 0
        for line in OPENPHISH.read_text(encoding="utf-8").splitlines():
            url = line.strip()
            if not url or url.startswith("#"):
                continue
            hashes = [sha256_hex(c) for c in build_candidates(url)]
            self.assertEqual(hashes[0], etl_hash(url), url)
            n += 1
        self.assertGreater(n, 100)

    def test_variants_still_find_the_stored_hash(self):
        checked = 0
        for line in OPENPHISH.read_text(encoding="utf-8").splitlines():
            url = line.strip()
            if not url or url.startswith("#"):
                continue
            stored = etl_hash(url)
            scheme, rest = url.split("://", 1)
            host_end = min([i for i in (rest.find("/"), rest.find("?")) if i != -1] or [len(rest)])
            typed_variants = [
                rest,                                   # no scheme
                scheme.upper() + "://" + rest,          # HTTP:// uppercase scheme
                scheme + "://" + rest[:host_end].upper() + rest[host_end:],  # shouting host
            ]
            if url.endswith("/") and rest.count("/") == 1:
                typed_variants.append(url[:-1])         # slash dropped
            for typed in typed_variants:
                hashes = [sha256_hex(c) for c in build_candidates(typed)]
                self.assertIn(stored, hashes, f"{typed!r} should reach {url!r}")
            checked += 1
        self.assertGreater(checked, 100)


@unittest.skipUnless(URLHAUS.exists(), "raw URLhaus file not present")
class URLhausSampleTests(unittest.TestCase):
    def test_sample_of_urlhaus_urls(self):
        total = 0
        with URLHAUS.open("r", encoding="utf-8", newline="") as f:
            lines = (ln for ln in f if not ln.startswith("#"))
            for row in csv.reader(lines):
                if len(row) < 3:
                    continue
                url = row[2].strip()
                if not url.startswith(("http://", "https://")):
                    continue
                try:
                    c = build_candidates(url)
                except InvalidUrl:
                    # Feed contains hosts such as bare IPs without a dot rule hit
                    # or very long URLs; the endpoint reports these as invalid.
                    continue
                self.assertEqual(sha256_hex(c[0]), etl_hash(url))
                total += 1
                if total >= 5000:
                    break
        self.assertGreater(total, 1000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
