# Cyber Platform — Data Sources

## 1. URLhaus

- **Provider:** abuse.ch
- **Official website:** https://urlhaus.abuse.ch/
- **Download documentation:** https://urlhaus.abuse.ch/api/
- **Local file:** `data/raw/urlhaus_full.csv`
- **Format:** CSV
- **Download date:** 2026-10-16
- **Terms:** https://urlhaus.abuse.ch/api/
- **Purpose:** Threat intelligence about URLs used to distribute malware.
- **Records inspected:** 73,495

## 2. OpenPhish

- **Provider:** OpenPhish
- **Feed repository:** https://github.com/openphish/public_feed
- **Feed URL:** https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt
- **Local file:** `data/raw/openphish.txt`
- **Format:** Plain text, one URL per line
- **Download date:** 2026-10-16
- **Terms:** https://www.openphish.com/terms.html
- **Purpose:** Phishing URL intelligence.
- **Records inspected:** 300

## Combined Dataset Summary

- **Total raw records:** 73,795
- **Unique URLs:** See the output of `etl/inspect_raw.py`
- **Minimum required records:** 5,000
- **Requirement met:** Yes

## Notes

- Record counts reflect the downloaded snapshots and may change when feeds are refreshed.
- The combined raw record count includes both sources before deduplication.
- Review each provider's terms before redistributing its data.
