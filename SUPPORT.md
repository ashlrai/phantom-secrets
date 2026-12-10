# Support

Phantom is an open-source project with community support. This repository does
not promise paid support, priority response, uptime, or a contractual service
level. Hosted pilots and enterprise work require a separate written agreement.

## Choose the right channel

| Need | Channel |
|---|---|
| Setup, usage, or design question | [GitHub Discussions](https://github.com/ashlrai/phantom-secrets/discussions) |
| Reproducible defect | [Bug report](https://github.com/ashlrai/phantom-secrets/issues/new?template=bug_report.yml) |
| Feature or design proposal | [Feature request](https://github.com/ashlrai/phantom-secrets/issues/new?template=feature_request.yml) |
| Contribute a fix or improvement | [Contribute with an agent](CONTRIBUTING.md#contribute-with-an-agent) |
| Documentation problem | [Documentation report](https://github.com/ashlrai/phantom-secrets/issues/new?template=documentation.yml) |
| Suspected vulnerability | [Private vulnerability report](https://github.com/ashlrai/phantom-secrets/security/advisories/new) or [security@ashlr.ai](mailto:security@ashlr.ai) |
| Commissioned pilot or enterprise evaluation | [mason@ashlr.ai](mailto:mason@ashlr.ai) |

Do not put a vulnerability in a public issue or discussion. Follow the
[security policy](SECURITY.md) instead.

## Before asking for help

1. Check the [documentation map](docs/README.md) and
   [troubleshooting guide](docs/troubleshooting.md).
2. Record `phantom --version`, the installation method, operating system and
   architecture, shell, and the exact command that failed.
3. For a source build, include the full commit SHA and dirty state.
4. Include the smallest reproducible example and the result you expected.
5. Redact real credentials, cookies, device codes, vault contents, cloud
   tokens, and `phm_` mappings. Persistent mappings are sensitive metadata.

Release-state snapshot, verified 2026-11-16: the reviewed immutable GitHub
release is `v0.8.11` at source commit
`2c93e578d8d1a8097b32c1cd89292e339681b77c`. Its 19 assets, all six native
release rows, checksums, archive-specific SPDX SBOMs, and GitHub attestations
were verified. For `v0.8.7` (checked 2026-11-06), both exact npm packages had
verified registry signatures and provenance; no such receipt is recorded here
for the `0.8.11` npm packages. See [distribution status](docs/distribution-status.md) for dated
channel observations. These receipts do not establish a deployed provider
integration, commissioned hosted entitlement, certification, or customer acceptance.

## Response expectations

Community questions and public issues are handled as maintainer availability
allows. Security reports use the non-contractual response targets in
[SECURITY.md](SECURITY.md). A written commercial agreement, if any, is the only
source for customer-specific support scope and service terms.
