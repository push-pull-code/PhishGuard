"""JSON Lines interface for offline URL triage."""

import argparse
import json
import sys
from importlib.metadata import version

from . import scan_url


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze URLs offline and emit JSON Lines.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--stdin", action="store_true", help="Read one URL per line.")
    source.add_argument("url", nargs="?", help="Analyze one URL.")
    parser.add_argument("--version", action="version", version=version("phishguard-triage"))
    args = parser.parse_args(argv)

    code = 0
    for line_number, raw in enumerate(sys.stdin if args.stdin else (args.url,), 1):
        # Strip the line separator while leaving other URL validation to the scanner.
        url = raw.rstrip("\r\n") if args.stdin else raw
        if args.stdin and not url.strip():
            continue
        try:
            result = scan_url(url)
        except ValueError as exc:
            print(json.dumps({"schema_version": 1, "line": line_number, "error": str(exc)}))
            code = 2
        else:
            print(json.dumps(result))
    return code
