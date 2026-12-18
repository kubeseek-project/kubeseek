# Changelog

KubeSeek follows [Semantic Versioning](https://semver.org/). This file records
human-readable, user-visible changes. GitHub release pages contain the
corresponding downloadable artifacts and checksums.

## [1.2.2] - 2026-12-18

- Added a Claude Code plugin: the repository is a plugin marketplace whose
  `kubeseek` plugin runs `kubeseek mcp serve` with options set when it is
  enabled, and adds skills for what the newest scan found and for detection
  rules from the paths that hold. The MCP server and the plugin show the
  KubeSeek icon.
- Changed ASFF exports to the document AWS Security Hub takes:
  `report --format asff` and `checks --format asff` write only
  `{"Findings": [...]}`, so `aws securityhub batch-import-findings` accepts the
  file; the counts the header held go to stderr. With `-o`, more than 100
  findings are split into files of 100 with the import command of each, and the
  dashboard downloads such an export as a zip of those files.
- Added `uninstall.sh` and `uninstall.ps1` to remove what the install scripts
  put on a computer, and a README section on removing KubeSeek.
- The quick start and the examples no longer add `--html` to `kubeseek scan`.
- No publicly known vulnerability was fixed in this release.

## [1.2.1] - 2026-12-17

- The MCP detection rule tools read the report of the newest evaluation when
  no report is given, instead of running without one.
- `kubeseek mcp install --client claude-desktop` writes the configuration
  newer Claude Desktop versions read on Windows (`%LOCALAPPDATA%\Claude-Data`).
- No publicly known vulnerability was fixed in this release.

## [1.2.0] - 2026-12-17

- Added Amazon EKS and cloud identity support: four scenarios (64 in all) for
  paths that obtain IAM role credentials through IRSA web identity tokens, EKS
  Pod Identity and node IMDS, or that edit `kube-system/aws-auth` to become
  cluster administrator; the EKS authorization model with access entries and
  access policies; and EKS control-plane defaults held as named assumptions.
- Added `--aws` and `--aws-input-dir` to collect read-only EKS supplement data
  with the aws CLI (cluster settings, access entries, Pod Identity
  associations, IAM OIDC providers, EC2 metadata options and role trust
  policies), checked against the scanned API server.
- Added a first screen when `kubeseek` runs alone at a terminal: scan, open the
  results and the dashboard, install, change settings and uninstall from
  arrow-key menus, in Korean or English, keeping the chosen kubeconfig file.
- Changed the scan output to a short summary with the fixes that cut the most
  paths, followed by a result screen at a terminal; `--full` gives the whole
  summary.
- Added `kubeseek install --agentless` (read-only bindings and a read-only
  kubeconfig for outside scans), `kubeseek access`, `kubeseek doctor`,
  `kubeseek settings`, part-by-part `kubeseek uninstall`, and warnings before a
  credential expires.
- Added `kubeseek serve` to run the dashboard on this computer with the CLI's
  scan results, `kubeseek assets` for the collected inventory, path filters in
  `kubeseek report`, and CEL-based custom posture checks (`--custom-checks`).
- Added the starts and targets of every true path, with an example route, and
  the identity chains between true paths to the report, CLI and dashboard; the
  dashboard also gained an evaluation trend tab.
- Collection now works for a reader limited to some namespaces: refused kinds
  are read namespace by namespace, and what could not be read stays undecided.
- Added an MCP server that answers questions about scan results
  (`kubeseek mcp serve`).
- Changed the release archives to one per platform with every tool, the
  dashboard files and the MCP server; added one-line install scripts for Linux,
  macOS and Windows, and the licenses of the server, MCP and dashboard
  third-party components.
- Added the public contribution and security-reporting policies and CodeQL
  analysis for Go and JavaScript/TypeScript.
- No publicly known vulnerability was fixed in this release.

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

[1.2.2]: https://github.com/kubeseek-project/kubeseek/releases/tag/v1.2.2
[1.2.1]: https://github.com/kubeseek-project/kubeseek/releases/tag/v1.2.1
[1.2.0]: https://github.com/kubeseek-project/kubeseek/releases/tag/v1.2.0
[1.1.0]: https://github.com/kubeseek-project/kubeseek/releases/tag/v1.1.0
[1.0.1]: https://github.com/kubeseek-project/kubeseek/releases/tag/v1.0.1
[1.0.0]: https://github.com/kubeseek-project/kubeseek/releases/tag/v1.0.0
