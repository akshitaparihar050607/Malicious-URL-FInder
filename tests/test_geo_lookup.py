"""
Unit tests for etl/geo_lookup.py. Standard library only, no database.

The small range table below is invented purely to test the lookup logic.
It is NOT geolocation data. Real countries come from the DB-IP file.

Run from the project root:
    python3 tests/test_geo_lookup.py
"""
import csv
import gzip
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "etl"))

# pyrefly: ignore[missing-import]
from geo_lookup import ip_host_from_url, load_dbip_country_csv  # noqa: E402

URLHAUS = ROOT / "data" / "raw" / "urlhaus_full.csv"

FAKE_ROWS = [
    ["ip_start", "ip_end", "country"],                 # header line must be skipped
    ["10.0.0.0", "10.0.0.255", "AA"],
    ["10.0.1.0", "10.0.1.255", "BB"],
    ["10.0.5.0", "10.0.5.9", "ZZ"],                    # unknown marker
    ["2001:db8::", "2001:db8::ffff", "CC"],            # IPv6 must be skipped
    ["20.0.0.0", "20.0.0.0", "dd"],                    # single address, lowercase code
]


def write_fake(path: Path, gz: bool):
    opener = gzip.open if gz else open
    with opener(path, "wt", encoding="utf-8", newline="") as f:
        csv.writer(f, quoting=csv.QUOTE_ALL).writerows(FAKE_ROWS)


class HostTests(unittest.TestCase):
    def test_ip_hosts(self):
        self.assertEqual(ip_host_from_url("http://1.2.3.4:8080/bin.sh"), "1.2.3.4")
        self.assertEqual(ip_host_from_url("https://5.6.7.8/a?b=c"), "5.6.7.8")

    def test_non_ip_hosts(self):
        for u in ["http://example.com/x", "http://999.1.1.1/x", "http://1.2.3/x",
                  "http://[2001:db8::1]/x", "not a url", ""]:
            self.assertIsNone(ip_host_from_url(u), u)


class IndexTests(unittest.TestCase):
    def _index(self, gz):
        d = tempfile.mkdtemp()
        p = Path(d) / ("fake.csv.gz" if gz else "fake.csv")
        write_fake(p, gz)
        return load_dbip_country_csv(p)

    def test_plain_and_gzip(self):
        for gz in (False, True):
            idx = self._index(gz)
            self.assertEqual(len(idx), 4)               # header and IPv6 skipped
            self.assertEqual(idx.lookup("10.0.0.0"), "AA")
            self.assertEqual(idx.lookup("10.0.0.255"), "AA")
            self.assertEqual(idx.lookup("10.0.1.0"), "BB")
            self.assertEqual(idx.lookup("20.0.0.0"), "DD")

    def test_misses_and_unknown(self):
        idx = self._index(False)
        self.assertIsNone(idx.lookup("9.255.255.255"))   # before first range
        self.assertIsNone(idx.lookup("10.0.2.1"))         # gap between ranges
        self.assertIsNone(idx.lookup("10.0.5.5"))         # ZZ means unknown
        self.assertIsNone(idx.lookup("200.0.0.1"))        # after last range

    def test_wrong_file_is_rejected(self):
        d = tempfile.mkdtemp()
        p = Path(d) / "bad.csv"
        p.write_text("hello,world\nfoo,bar\n")
        with self.assertRaises(ValueError):
            load_dbip_country_csv(p)


@unittest.skipUnless(URLHAUS.exists(), "raw URLhaus file not present")
class RealFeedTests(unittest.TestCase):
    def test_ip_host_count_matches_expectation(self):
        n = total = 0
        with URLHAUS.open("r", encoding="utf-8", newline="") as f:
            for row in csv.reader(l for l in f if not l.startswith("#")):
                if len(row) > 2 and row[2].startswith(("http://", "https://")):
                    total += 1
                    if ip_host_from_url(row[2].strip()):
                        n += 1
        self.assertEqual(total, 73485)
        self.assertGreater(n, 40000)
        print(f"\n  real feed: {n:,} of {total:,} URLhaus URLs have an IP host")


if __name__ == "__main__":
    unittest.main(verbosity=2)
