# Contributing to PhishGuard

Bug reports, documentation corrections, reproducible evaluation work and
small fixes to URL analysis are welcome. Follow the
[code of conduct](CODE_OF_CONDUCT.md) and use the
[security reporting instructions](SECURITY.md) for vulnerabilities.

## Set up a development environment

Use Python 3.12 and Node.js 22 or later. Create an isolated Python environment
from the repository root.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pytest
node --test tests/test_extension.cjs
```

On Windows, either activate `.venv\Scripts\Activate.ps1` or run
`.\.venv\Scripts\python.exe` in place of `python`. See the
[integration guide](docs/INTEGRATION.md) for starting the API.

Most tests run entirely offline. The model-artifact tests run when a verified
local bundle is available. See [Data and models](docs/DATA_AND_MODELS.md) if
your change specifically needs to exercise training or inference.

## Find work

- Reproduce a parser or UI issue with a URL on `example.org` or a synthetic
  `.test` hostname.
- Improve an example or update an API response description against the
  running OpenAPI schema.
- Add a regression test for an existing behavior gap in validation, caching
  or offline mode.

The [roadmap](docs/ROADMAP.md) tracks larger changes and release gates.

## Propose a change

1. Open an issue for a behavior change or a larger refactor. Small fixes can
   start as pull requests.
2. Keep the diff focused. Add a regression test when the existing suite
   would miss the bug. Report which checks ran and any that were skipped.
3. For model or evaluation changes, record the input provenance, split
   protocol, threshold, baseline and false-positive tradeoff.
4. Identify the source and permission for third-party code, data, weights
   or assets in the pull request. The project's code license and historical
   third-party rights are under review. [Release and licensing status](docs/RELEASE_READINESS.md)

Use synthetic or redacted examples. Keep raw corpora, model weights, API
keys and real scan history out of commits and issue bodies.
