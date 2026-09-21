"""Fetch the training corpora that can be fetched.

    python ml/download_data.py

Downloads what is freely available without an API key:

  * **URLhaus** (abuse.ch) -- current malware-distribution URLs, refreshed
    hourly. Small and genuinely current.
  * **OpenPhish** community feed -- a rolling window of live phishing URLs,
    typically a few hundred. Small, but it is the only *modern* phishing source
    here, and modern is what the 2016 ISCX corpus is not.

Two files it cannot fetch:

  * **ISCX-URL-2016** -- Kaggle login required.
    https://www.kaggle.com/datasets/teseract/urldataset
  * **Tranco Top-1M** -- generated list, download the current one.
    https://tranco-list.eu/

`ml/train.py` skips whatever is missing, so a partial download still trains.
"""

from __future__ import annotations

import os
import sys

import httpx

_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(_DIR, "data")

SOURCES = [
    ("urlhaus.csv", "https://urlhaus.abuse.ch/downloads/csv_online/",
     "URLhaus current online malware URLs"),
    ("openphish.txt", "https://openphish.com/feed.txt",
     "OpenPhish community feed (live phishing URLs)"),
]

MANUAL = [
    ("iscx_url_2016.csv", "https://www.kaggle.com/datasets/teseract/urldataset",
     "ISCX-URL-2016 (Kaggle login required)"),
    ("tranco_top1m.csv", "https://tranco-list.eu/",
     "Tranco Top-1M (download the current list)"),
]


def download(filename: str, url: str, description: str) -> bool:
    target = os.path.join(DATA_DIR, filename)
    try:
        with httpx.Client(timeout=60, follow_redirects=True) as client:
            response = client.get(url)
            response.raise_for_status()
    except Exception as exc:
        print(f"  [!] {description}: {type(exc).__name__}: {exc}")
        return False

    # Write only after a successful fetch, so a network failure cannot leave a
    # truncated file that `train.py` would then silently train on.
    with open(target, "wb") as fh:
        fh.write(response.content)
    lines = response.text.count("\n")
    print(f"  [+] {filename:20s} {len(response.content):>10,} bytes  "
          f"~{lines:,} lines  ({description})")
    return True


def main() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    print(f"Downloading into {os.path.relpath(DATA_DIR, os.path.dirname(_DIR))}/\n")

    ok = sum(download(*source) for source in SOURCES)

    print(f"\n{ok}/{len(SOURCES)} automatic downloads succeeded.")
    print("\nThese two need a manual download:")
    for filename, url, description in MANUAL:
        present = os.path.isfile(os.path.join(DATA_DIR, filename))
        mark = "present" if present else "MISSING"
        print(f"  [{mark:>7}] {filename:20s} {url}")
        if not present:
            print(f"            {description}")

    print("\nThen run: python ml/train.py")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
