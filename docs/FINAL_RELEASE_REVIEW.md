# Final release-readiness report

This report records the reviewed December snapshot. The maintainer subsequently
approved MIT for their code. See the [current release and licensing status](RELEASE_READINESS.md).

**Decision · Hold publishing.** The offline alpha built and installed
successfully. Code licensing and historical data and model rights still
need clearance. The optional demo also has an unpatched dependency advisory.

**Scope.** Reviewed `opensource-launch` at `72baad6` against the original
`main` snapshot at `2b2b6b0`. The intended distribution is the offline
`phishguard-triage` library and CLI, version `0.1.0a1`.

## Before and after

| Area | Original snapshot | Reviewed branch |
| --- | --- | --- |
| Use and distribution | Clone-based API and demo, with no Python package build | Small offline library and JSON Lines CLI, with wheel and source distribution |
| Runtime and privacy | Domain-keyed full URL verdicts, shared raw scan history, live enrichment by default | URL- and option-scoped verdict cache, bounded work, loopback defaults, opt-in enrichment and no raw history endpoint |
| Model and evaluation | Bundled pickle, threshold selected on the reported split | Verified optional local bundle, indeterminate results when evidence is insufficient, separate fit/validation/test groups, and recorded data fingerprints |
| Maintenance | 209 passing Python tests in the original audit and no CI | 238 passing Python tests with the compatible local model, three extension tests, and Linux/Windows CI |
| Contributor readiness | Research and demo documentation | Contributor and security policies, templates, reproducible setup, starter issue drafts and a launch draft |

The package shares URL normalization, lexical indicators and brand
comparison with the repository scanner. The FastAPI and Streamlit surfaces
retain the separate model and enrichment paths. Private vulnerability
reporting is enabled on GitHub. [Architecture](ARCHITECTURE.md) · [Packaging](PACKAGING.md)

## Tests and artifacts

- Python 3.12 with the compatible local model passed **238 tests**.
  Both extension scripts passed syntax checks and all **three** Node.js
  worker tests passed.
- GitHub CI passed for the reviewed commit on Linux and Windows and
  verified the installed package and dependency audits on Linux.
  [CI run](https://github.com/push-pull-code/PhishGuard/actions/runs/52952403492)
- Built from a Git archive of the reviewed commit. Both artifacts passed
  `twine check --strict`. Each installed from a local wheelhouse into its
  own clean Python 3.12 environment and passed `pip check`. Tests outside
  the checkout exercised the library and the installed CLI, including
  mixed valid and invalid input, line numbering and exit status.
- Inspected the archives. They contain package code and packaging
  metadata. The API, demo, training corpora and serialized weights are
  excluded. The reviewed branch diff passed `git diff --check`.

| Artifact | Files | SHA-256 |
| --- | ---: | --- |
| `phishguard_triage-0.1.0a1-py3-none-any.whl` | 12 | `76fa4e2c4a77b81c42cf928b6df8875ac40f4d034c8b017757693bb418b857a0` |
| `phishguard_triage-0.1.0a1.tar.gz` | 18 | `ab2d747d09cab0d888691193ab28f5ee7946506e0844ad832ce66c438dfebabf` |

## Detection evidence and limitations

The final replay used the historical model and the 70-URL regression
fixture, with 35 positive and 35 benign examples. The positive examples
include synthetic patterns. These results characterize a small replay
fixture and provide no estimate of live campaign recall.

| Decision rule | Positives flagged | Benign URLs flagged |
| --- | ---: | ---: |
| Model at 0.60 | 19/35 | 6/35 |
| Offline pipeline, suspicious or malicious | 31/35 | 9/35 |
| Offline pipeline, malicious only | 23/35 | 5/35 |

The original audit replay of the model at 0.60 flagged 18/35 positive
and 6/35 benign examples. The package itself contains heuristics.
Treat its outputs as triage signals and retain human review. A URL string
provides limited evidence for short links and compromised legitimate pages.
[Historical technical report](REPORT.md)

The standalone local Windows benchmark with the verified historical model
measured 26.16 ms median and 30.33 ms p95 across 12 offline scans. A run
alongside verification work measured 118.4 ms p95. These small samples
describe local development measurements.

## Security and licensing

- **Dependencies.** The final clean offline install resolved nine
  dependencies. `pip-audit` found zero known advisories for that resolution
  and zero for the recorded 42-package clean backend resolution. An audit
  without CI exceptions found one advisory in the recorded clean demo
  resolution. PyPI still lists Pillow 13.0.0 as the latest release and
  the advisory lists no patched version.
  [Pillow advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) · [Pillow releases](https://pypi.org/project/pillow/#history)
- **Secrets and sensitive content.** A targeted signature scan covered
  339 eligible reachable Git blobs. It found one unverified credential-shaped
  value in a historical dataset that is absent from the current checkout.
  It found no matches in the current tracked files under the tested signatures.
  Only match metadata was reviewed. Keep investigation of the old snapshot
  private.
- **Code rights.** Historical README text named MIT. Reachable history
  lacks license or notice files and records multiple author identities on
  substantive work. Confirm the rights to retained contributions before
  adding a license grant and package license metadata.
  [GitHub licensing guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository)
- **Third-party rights.** The installed offline dependency metadata lists
  MIT, BSD-3-Clause, Apache Software License and MPL 2.0 terms. Those
  dependencies install separately from the project wheel. Review the exact
  notices for the intended distribution. Dataset terms and permission to
  redistribute the historical weights are separate and remain unresolved.
  Earlier public Git objects still contain historical assets.
  [Data and model sources](DATA_AND_MODELS.md) · [Release and licensing status](RELEASE_READINESS.md)

## Distribution and remaining actions

The exact `phishguard-triage` name returned HTTP 404 on both PyPI and
TestPyPI during the final check. Recheck it before attempting registration.
The manual publishing workflow requires an approved tag, license metadata
and an explicit enable flag. Keep publishing and launch outreach on
hold pending clearance.

1. Confirm contributor rights and document the selected code license and
   notices.
2. Settle rights for historical snapshots and weights and decide with the
   repository owner whether any coordinated history remediation is needed.
3. Recheck the demo dependency once upstream publishes a fixed version.
4. Rebuild and audit the cleared artifacts, verify TestPyPI installation,
   and approve the PyPI promotion and launch separately.

The next evaluation milestone is a timestamped, rights-cleared benchmark
with separate campaigns and domains and reporting at low false-positive
rates. [Roadmap](ROADMAP.md) · [Launch draft](LAUNCH_PLAN.md)
