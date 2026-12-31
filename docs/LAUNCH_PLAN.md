# Launch draft and outreach plan

**Hold for release clearance.** Use the draft below once the
[release blockers](RELEASE_READINESS.md) are cleared and the install
command has been verified against the public artifact. Until then, this
page is a planning draft.

## Launch announcement draft

**PhishGuard alpha for offline URL triage**

I built PhishGuard for the moment a suspicious link lands in a report or
ticket and someone needs a first pass before deciding whether to open it.
The Python library and CLI analyze the URL string locally and explain the
lexical signals and brand impersonation findings they see.

```bash
python -m pip install phishguard-triage
phishguard-triage https://example.org/account
```

Use `--stdin` for a list of URLs. Each result is JSON, so you can pipe it
into a script or keep it with a local triage record.

This alpha is a heuristic triage aid. It returns `suspicious` for a brand
impersonation finding and `indeterminate` when that evidence is absent.
The offline package includes no trained model and makes no request to the
submitted destination.

I'd like feedback from people who review reported links or build local
security tooling. What signals would help you decide what to investigate
next? Please use synthetic URLs in feedback.

[Repository](https://github.com/push-pull-code/PhishGuard)

## Communities

| Community | What to share after clearance |
| --- | --- |
| [Show HN](https://news.ycombinator.com/showhn.html) | Share the runnable alpha with a sample command and invite hands-on feedback. Its guidelines favor projects people can try. |
| [OWASP local chapters](https://owasp.org/chapters/) | Pitch a short live demonstration to a chapter organizer. Show how to triage a URL without opening the destination and discuss where lexical evidence falls short. |
| [MISP project community](https://www.misp-project.org/) | Ask for feedback on an integration prototype once it exists. Bring the proposed mapping and a synthetic example so practitioners can comment on how the evidence fits an analyst's workflow. |

## Integration opportunities

### 1. Cortex analyzer for TheHive

Use the offline library inside a custom analyzer for URL observables.
Pass the observable to `scan_url` and return a short summary containing
the verdict and observed signals. Start with a mocked analyzer invocation
and a reserved URL. Test that an indeterminate result stays neutral and
that the analyzer does not copy the full URL into its summary.
[Cortex analyzer development guide](https://docs.strangebee.com/cortex/api/how-to-create-an-analyzer/)

### 2. MISP event review with PyMISP

Prototype a local, read-only review of exported MISP `url` attributes.
Use `scan_url` to attach verdicts and lexical evidence to a local report,
keyed by the input attribute UUID. Start with a synthetic event export
and verify that non-URL attributes are skipped and no changes are sent
back to MISP. Use the results to decide whether an opt-in enrichment
module is worth maintaining. [PyMISP](https://github.com/MISP/PyMISP)
