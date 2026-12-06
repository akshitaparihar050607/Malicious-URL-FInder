"""
Offline IPv4 to country lookup built from the DB-IP "IP to Country Lite" CSV.

Pure standard library, no database. Expected file rows look like:
    "1.0.0.0","1.0.0.255","AU"
Both .csv and .csv.gz are accepted. IPv6 rows are skipped because the feed
URLs we geolocate use IPv4 literals.
"""
import bisect
import csv
import gzip
import ipaddress
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import urlsplit


def ip_host_from_url(url: str) -> Optional[str]:
    """Returns the host if (and only if) it is a literal IPv4 address."""
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    if not host:
        return None
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        return None


def _clean_country(code: str) -> Optional[str]:
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha() or code == "ZZ":  # ZZ = unknown in DB-IP
        return None
    return code


class IPv4CountryIndex:
    def __init__(self, ranges: List[Tuple[int, int, Optional[str]]]):
        ranges = sorted(ranges, key=lambda r: r[0])
        self._starts = [r[0] for r in ranges]
        self._ends = [r[1] for r in ranges]
        self._codes = [r[2] for r in ranges]

    def __len__(self) -> int:
        return len(self._starts)

    def lookup(self, ip: str) -> Optional[str]:
        value = int(ipaddress.IPv4Address(ip))
        i = bisect.bisect_right(self._starts, value) - 1
        if i >= 0 and value <= self._ends[i]:
            return self._codes[i]
        return None


def load_dbip_country_csv(path: Path) -> IPv4CountryIndex:
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    ranges: List[Tuple[int, int, Optional[str]]] = []
    with opener(path, "rt", encoding="utf-8", newline="") as handle:
        for row in csv.reader(handle):
            if len(row) < 3 or ":" in row[0]:
                continue
            try:
                start = int(ipaddress.IPv4Address(row[0].strip()))
                end = int(ipaddress.IPv4Address(row[1].strip()))
            except ValueError:
                continue  # header line or malformed row
            ranges.append((start, end, _clean_country(row[2])))
    if not ranges:
        raise ValueError(f"No IPv4 ranges found in {path}. Is this the DB-IP IP to Country Lite CSV?")
    return IPv4CountryIndex(ranges)
