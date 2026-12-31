# Security policy

## Supported code

PhishGuard is in development. Maintainers triage vulnerabilities in current
source and supported dependencies. See the
[release status](docs/RELEASE_READINESS.md) for known release gates.

## Report a vulnerability privately

Submit a [private vulnerability report on GitHub](https://github.com/push-pull-code/PhishGuard/security/advisories/new).
If the form is unavailable to your account, open a
[contact request](https://github.com/push-pull-code/PhishGuard/issues/new)
with a subject such as “Private contact request” and ask a maintainer for
a secure channel. Leave vulnerability details out of that public request.

In the private report, include the affected commit and component, what an
attacker could access or change, your Python and operating system versions,
and the minimum sanitized information needed to understand the issue.
An example using a reserved domain or locally generated data is helpful.
Keep API keys, credentials, user URLs and customer data out of the report.

Maintainers will review the report, coordinate remediation and work with you
on disclosure timing. If a dependency is affected, link its advisory or
upstream report.

## Operating guidance

- Keep the API on loopback for local use. Shared deployments require HTTPS,
  an API bearer token and explicit host settings.
- Enable only the enrichment sources your deployment is authorized to use.
  See the [API integration guide](docs/INTEGRATION.md#external-lookups)
  for what providers receive.
- Use a model and manifest from a trusted training run. A manifest bundled
  with a file from an unknown source does not establish its provenance.
