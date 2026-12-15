# Changelog

KubeSeek follows [Semantic Versioning](https://semver.org/). This file records
human-readable, user-visible changes. GitHub release pages contain the
corresponding downloadable artifacts and checksums.

## Unreleased

- Added the public contribution and security-reporting policies.
- Added CodeQL analysis for Go and JavaScript/TypeScript.
- No publicly known vulnerability is fixed in this unreleased work.

## [1.1.0] - 2026-12-12

- Added 37 Kubernetes posture checks based on the Pod Security Standards and
  the NSA/CISA Kubernetes Hardening Guide.
- Added ISMS-P and NIST SP 800-53 mappings for posture-check results.
- Added CLI and dashboard views for posture checks, exceptions, and changes
  between two results.
- Added CSV, OCSF, and AWS Security Finding Format exports for posture checks.
- Extended collection and contracts with the workload fields required by the
  new checks.
- No publicly known vulnerability was fixed in this release.

## [1.0.1] - 2026-12-11

- Documented the tested Kubernetes 1.33 through 1.37 patch ranges and the
  behavior used for versions outside those ranges.
- No publicly known vulnerability was fixed in this release.

## [1.0.0] - 2026-12-11

- First stable release of the KubeSeek attack-path evaluator, collector,
  remediation recommender, CLI, dashboard, and detection-rule/MCP tooling.
- Added release archives for Linux, macOS, and Windows on amd64 and arm64,
  together with SHA-256 checksums.
- Documented installation, first scan, result interpretation, CI policy gates,
  exports, and in-cluster scheduled scans.
- No publicly known vulnerability was fixed in this release.

[1.1.0]: https://github.com/kubeseek-project/kubeseek/releases/tag/v1.1.0
[1.0.1]: https://github.com/kubeseek-project/kubeseek/releases/tag/v1.0.1
[1.0.0]: https://github.com/kubeseek-project/kubeseek/releases/tag/v1.0.0
