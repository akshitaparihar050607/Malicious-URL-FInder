from pathlib import Path
import pandas as pd

raw_dir = Path(__file__).resolve().parents[1] / "data" / "raw"

urlhaus_columns = [
    "id", "date_added", "url", "url_status", "last_online",
    "threat", "tags", "urlhaus_link", "reporter"
]

urlhaus_file = raw_dir / "urlhaus_full.csv"
openphish_file = raw_dir / "openphish.txt"

total_records = 0

print("\nURLHAUS DATASET")
print("=" * 50)

urlhaus = pd.read_csv(
    urlhaus_file,
    comment="#",
    header=None,
    names=urlhaus_columns,
    low_memory=False
)

print(f"Rows: {len(urlhaus):,}")
print(f"Columns: {len(urlhaus.columns)}")
print("Column names:", urlhaus.columns.tolist())
print("\nFirst 5 records:")
print(urlhaus.head().to_string(index=False))

total_records += len(urlhaus)

print("\nOPENPHISH DATASET")
print("=" * 50)

openphish_urls = [
    line.strip()
    for line in open(openphish_file, encoding="utf-8")
    if line.strip()
]

openphish = pd.DataFrame({"url": openphish_urls})

print(f"Rows: {len(openphish):,}")
print(f"Columns: {len(openphish.columns)}")
print("Column names:", openphish.columns.tolist())
print("\nFirst 5 records:")
print(openphish.head().to_string(index=False))

total_records += len(openphish)

print("\nSUMMARY")
print("=" * 50)
print(f"URLhaus records: {len(urlhaus):,}")
print(f"OpenPhish records: {len(openphish):,}")
print(f"Combined raw records: {total_records:,}")
print(f"Over 5,000 records: {total_records > 5000}")
print(
    "Unique URLs across both sources:",
    pd.concat([urlhaus["url"], openphish["url"]])
      .nunique()
)
