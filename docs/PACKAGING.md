# Offline package

The distribution name is `phishguard-triage`, the import is
`phishguard_triage`, and the CLI is `phishguard-triage`. The exact name
returned no project metadata on PyPI or TestPyPI on December 30, 2026.
Recheck availability before the first upload. The initial artifact version
is `0.1.0a1`.

## Install from this checkout

Use Python 3.12 in a virtual environment.

```bash
python -m pip install .
phishguard-triage https://example.org/account
```

```python
from phishguard_triage import scan_url

result = scan_url("https://example.org/account")
print(result["verdict"], result["signals"])
```

The package analyzes URLs offline with a bundled suffix snapshot supplied by
its dependency and a curated brand list. It returns `suspicious` for a brand
impersonation finding and `indeterminate` otherwise. Lexical indicators remain
available in either case. The heuristic score is a signal strength, and model
availability is always false in this package. Use the separate repository API
for verified local model inference or opt-in enrichment.

The CLI emits one JSON object per nonblank input line. Use
`phishguard-triage --stdin` for newline-delimited input or when a URL should
stay out of command-line history. It continues after invalid lines, records
their line number and a validation error, and exits with status 2 if any
input was invalid. Output includes the host and findings. It omits the original
URL and query. Apply your workflow's usual access controls to this output.

## Build and verify

```bash
python -m pip install build twine
python -m build
python -m twine check --strict dist/*
```

Install the wheel and source archive independently in clean environments.
From outside the repository, import `scan_url` and run the installed
`phishguard-triage` command. The distributions contain the offline Python
package and packaging metadata. API, demo, training inputs and model weights
are shipped through separate workflows only after their applicable reviews.

## Publishing gate

Publishing is on hold pending the [release and licensing review](RELEASE_READINESS.md).
After clearance, configure distinct TestPyPI and PyPI Trusted Publishers in
protected GitHub environments. The [manual workflow](../.github/workflows/publish.yml)
requires `PHISHGUARD_PUBLISH_ENABLED=true`, an approved tag matching the
package version, and a license recorded in both `LICENSE` and package metadata.
Verify the TestPyPI install before authorizing the PyPI run.
[PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/using-a-publisher/)
