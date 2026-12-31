"""Download explicitly selected training sources under the operator's terms."""

from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import quote

import httpx

DATA_DIR = Path(__file__).resolve().parent / "data"


def download(client: httpx.Client, url: str, target: Path) -> None:
    temporary = None
    try:
        with client.stream("GET", url) as response:
            response.raise_for_status()
            with NamedTemporaryFile(dir=target.parent, delete=False) as handle:
                temporary = Path(handle.name)
                for chunk in response.iter_bytes():
                    handle.write(chunk)
        if temporary.stat().st_size == 0:
            raise ValueError("source returned an empty file")
        temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", choices=("urlhaus", "openphish"), action="append",
                        required=True, help="Download a source you are authorized to use")
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    args = parser.parse_args()

    sources = {"openphish": ("https://openphish.com/feed.txt", "openphish.txt")}
    if "urlhaus" in args.source:
        key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
        if not key:
            parser.error("Set URLHAUS_AUTH_KEY to download from URLhaus.")
        sources["urlhaus"] = (
            f"https://urlhaus-api.abuse.ch/v2/files/exports/{quote(key, safe='')}/recent.csv",
            "urlhaus.csv",
        )

    logging.getLogger("httpx").setLevel(logging.WARNING)
    args.data_dir.mkdir(parents=True, exist_ok=True)
    failed = False
    with httpx.Client(timeout=60, follow_redirects=False, trust_env=False) as client:
        for name in dict.fromkeys(args.source):
            url, filename = sources[name]
            try:
                download(client, url, args.data_dir / filename)
            except (httpx.HTTPError, OSError, ValueError) as exc:
                print(f"{name} download failed ({type(exc).__name__}).")
                failed = True
            else:
                print(f"Saved {filename}.")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
