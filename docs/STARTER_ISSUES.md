# Starter issue drafts

These tasks can be reproduced with synthetic fixtures on a clean checkout.
They are ready for review as `good first issue` candidates.

## Exercise mixed input in the installed CLI smoke test

**Suggested labels** · good first issue, testing

The package CI check currently invokes a single URL. Extend the installed
CLI check in [CI](../.github/workflows/ci.yml) to send a valid reserved URL,
a blank line, an invalid string, and a second valid reserved URL to
`phishguard-triage --stdin`.

Done when the check confirms three JSON records in input order, the error
points to input line 3, both valid URLs are processed, and the process
returns 2. Keep the test on the installed wheel and use local input only.
The expected behavior is documented in [Packaging](PACKAGING.md).

## Add a PowerShell example for offline batch triage

**Suggested labels** · good first issue, documentation

Add a Windows example to [Packaging](PACKAGING.md) that pipes two reserved
URLs into the CLI and parses the JSON records with `ConvertFrom-Json`.
The example should work in a Python 3.12 virtual environment after
`python -m pip install .`.

Done when the commands were tried in PowerShell and the example identifies
the fields most useful to a reviewer. Keep the example local and use only
reserved test domains.

## Cover isolation between repeated library results

**Suggested labels** · good first issue, testing

Add a regression test to [test_offline_package.py](../tests/test_offline_package.py).
Scan a reserved URL, change a field in the returned `typosquatting` dictionary,
and scan the same URL again. The second result should retain the original
value, so one caller's modifications cannot affect later results.

Done when the test exercises two calls to `scan_url` using the same URL and
passes with `python -m pytest tests/test_offline_package.py`.

## Cover retry after a temporary extension API error

**Suggested labels** · good first issue, testing, extension

The [extension worker tests](../tests/test_extension.cjs) cover cache hits,
coalescing and refresh during an active request. Extend the fetch stub with
a synthetic HTTP 503, then retry the same reserved URL with a successful
response.

Done when the first request reports an error, the retry issues a new fetch,
and a later request can reuse the successful result. The test should run
with Node.js 22 and stub the API throughout.
