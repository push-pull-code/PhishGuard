# Release and licensing status

PhishGuard is a public development preview. A release needs a documented
code license and clearance for the material included in the distribution.
See the [final release-readiness report](FINAL_RELEASE_REVIEW.md) for the
verified tests, artifact hashes and remaining actions.

| Area | Verified state | Gate |
| --- | --- | --- |
| Source code | The maintainer confirmed the historical commit identities are theirs. The [mailmap](../.mailmap) groups those identities in Git reports. Earlier README revisions named MIT. The repository has no root license grant. | Confirm the rights to any other retained source or assets and record the maintainer's selected code license and copyright notice. |
| Dependencies and vendored assets | The backend uses RapidFuzz in place of the earlier GPL Levenshtein wrapper. The extension stylesheet matches the tagged Tailwind CSS distribution, and the Tailwind CSS and modern-normalize notices are included with the extension. | Review the exact resolved dependencies and notices for the proposed distribution and platform. [Extension notices](../extension/THIRD_PARTY_LICENSES.txt) |
| Training snapshots and model weights | Current checkouts exclude the source corpora and serialized weights. The project retains a curated regression fixture and historical benchmark metadata. | Verify rights for the exact training snapshots and derived model. If those rights are unavailable, train a release model on inputs with documented permissions. |
| Git history | Earlier public Git objects contain dataset snapshots and model weights. CI checks which files are tracked in the current checkout. | Review historical assets with the owners and coordinate repository history remediation where needed. |
| Optional demo dependency | Pillow 13.0.0 is the latest verified release and is affected by `CVE-2026-137940`. The advisory lists no published patched version. The backend-only installation excludes Pillow. | Install and audit the first fixed demo dependency release when it is available. |
| Package distribution | The offline library and CLI build as `phishguard-triage` version `0.1.0a1`. The name returned no project on either index when checked. | Recheck availability and rerun the artifact checks after the rights review. See [Packaging](PACKAGING.md). |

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
