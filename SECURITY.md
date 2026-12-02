# Security Policy

## Supported version

Security fixes are prepared for the current v1 line. Until a public release is published, this repository should be treated as a release candidate rather than a supported distribution.

## Reporting a vulnerability

Report suspected vulnerabilities privately to the project maintainers through the hosting platform's private security-reporting channel once the repository is hosted. Do not open a public issue containing credentials, session records, filesystem maps, forensic bundles, or other sensitive evidence.

A useful report contains:

- the affected version and machine-contract versions from `--version`;
- a minimal synthetic reproducer;
- expected and observed behavior;
- impact and any known workaround.

Do not attach real investigation material. Replace names, paths, IDs, hashes, and content with synthetic equivalents.

## Security boundaries

The runtime is local and standard-library-only. It does not upload evidence, run a daemon, or provide telemetry. It invokes the local Git executable for repository evidence and reads caller-selected files. Operators remain responsible for access control, safe evidence copies, output-directory permissions, retention, and disclosure review.

The validation gate checks structural and provenance contracts. It does not establish that an analyst conclusion is true, that recorded context reached a model, or that source material is safe to publish.
