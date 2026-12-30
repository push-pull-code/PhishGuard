# Roadmap

PhishGuard's first supported release is planned as a local Python URL-triage
library with a CLI. The demo, API and browser extension remain ways to try
the scanner while the package interface and release checks are being prepared.

## Available in the development preview

- Offline URL analysis, optional provider lookups, and explicit model
  availability in the response.
- Loopback API, Streamlit demo and an unpacked Chromium extension.
- Verified local model loading and separate fit, threshold-validation and
  test partitions by registered domain.
- Windows and Linux Python tests, extension-worker tests, and dependency
  audits. See [Contributing](../CONTRIBUTING.md) for local commands.

## Before a public beta

1. **Clear distribution rights.** Establish the code license, review
   contributor rights and resolve the status of third-party corpora, weights
   and historical copies. [Release status](RELEASE_READINESS.md)
2. **Validate the operating point.** Obtain authorized, timestamped evaluation
   data. Separate campaigns and domains, and compare a reputation-only
   baseline, a simple lexical model, XGBoost and the existing ensemble.
   Report recall at low false-positive rates with uncertainty estimates.
3. **Package the core scanner.** Define a small stable Python interface and
   a CLI for single or newline-delimited URLs. Validate a wheel and source
   distribution in clean environments. Choose a distinct distribution name
   after checking the package index.
4. **Run release checks.** Audit final artifacts, verify installation and
   check dependency advisories before preparing a beta.

## After the core beta

Evaluate demand for a supported API deployment, container image and
browser-store extension. Review each surface's privacy, load and maintenance
requirements before committing to it.

## Starter contributions

- Add offline parser regressions using reserved domains.
- Check response fields against the [integration examples](INTEGRATION.md).
- Improve benchmark reporting on reproducible, authorized inputs.
