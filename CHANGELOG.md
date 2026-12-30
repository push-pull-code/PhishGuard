# Changelog

## Unreleased

### Added

- Offline `phishguard-triage` alpha library, JSON Lines CLI, wheel and source distribution configuration.

- Contributor, conduct, security and API integration documentation.
- GitHub issue and pull request templates and CI for Python, Node.js and
  dependency auditing.
- Verified local model bundles, reproducible data fingerprints and a
  validation partition for threshold selection.

### Changed

- Cache and coalescing keys include the full URL and applicable scan options.
- Network enrichment is off by default. The API starts on loopback and
  accepts explicit sources per request.
- Missing or invalid model inference produces an indeterminate verdict
  when the available evidence is insufficient.
- URL validation, concurrency limits and offline mode apply across the
  API, demo and extension.
- Raw corpora and legacy weights have been removed from current checkouts.

### Security

- Removed the raw scan-history endpoint and protected cache administration.
- Updated dependency floors for known fixes. The demo's remaining Pillow
  advisory and the rights review are tracked in
  [release status](docs/RELEASE_READINESS.md).
