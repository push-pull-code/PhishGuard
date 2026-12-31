# Release and licensing status

PhishGuard is a public development preview. Publishing is on hold. The offline
distribution is limited to the licensed Python package and its packaging files.
See the [final release-readiness report](FINAL_RELEASE_REVIEW.md) for the
verified tests, artifact hashes and remaining actions.

| Area | Verified state | Gate |
| --- | --- | --- |
| Source code | Ayush Kumar approved the [MIT License](../LICENSE) for their PhishGuard code. The [mailmap](../.mailmap) groups the maintainer's historical Git identities. The offline package declares MIT and includes the license text. | Review any additional third-party material before adding it to a distribution. |
| Dependencies and vendored assets | The backend uses RapidFuzz in place of the earlier GPL Levenshtein wrapper. The extension stylesheet matches the tagged Tailwind CSS distribution, and the Tailwind CSS and modern-normalize notices are included with the extension. | Review the exact resolved dependencies and notices for the proposed distribution and platform. [Extension notices](../extension/THIRD_PARTY_LICENSES.txt) |
| Training snapshots and model weights | The source corpora and serialized weights are excluded from the checkout and offline package. The checkout retains a curated regression fixture and historical benchmark metadata outside the package. | Keep assets with unverified rights out of distributions. Verify snapshot and model rights before any future distribution that includes them. |
| Git history | Earlier public Git objects contain dataset snapshots and model weights. CI checks which files are tracked in the current checkout. | Review historical assets with the owners and coordinate repository history remediation where needed. |
| Optional demo dependency | Pillow 13.0.0 is the latest verified release and is affected by `CVE-2026-137940`. The advisory lists no published patched version. The backend-only installation excludes Pillow. | Install and audit the first fixed demo dependency release when it is available. |
| Package distribution | The offline library and CLI build as `phishguard-triage` version `0.1.0a1`. The name returned no project on either index when checked. | Recheck name availability before the first upload and obtain explicit publishing authorization. See [Packaging](PACKAGING.md). |

## Dependency audit

CI audits the Python dependencies installed from `backend/requirements.txt`
without advisory exceptions. It independently audits the demo environment
with one temporary exception for the Pillow CVE while no fixed release is
available. Other findings still fail CI. Remove the exception and update
the minimum fix requirement when a patched Pillow release is published.
The backend-only install is available for work that does not require
Streamlit.

## References

- [GitHub guidance on licensing a repository](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository)
- [Data and model sources, terms and local setup](DATA_AND_MODELS.md)
- [RapidFuzz license](https://github.com/rapidfuzz/RapidFuzz/blob/main/LICENSE)
- [Pillow upstream advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) and [PyPI releases](https://pypi.org/project/pillow/#history)
- [Existing PyPI project using the name phishguard](https://pypi.org/project/phishguard/)
