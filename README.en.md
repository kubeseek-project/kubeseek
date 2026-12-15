<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/kubeseek-logo-dark.png">
    <img alt="KubeSeek" src=".github/assets/kubeseek-logo-light.png" width="560">
  </picture>
  <p><b>Kubernetes attack-path analysis and prioritized remediation</b></p>
</div>

<p align="center">
  <a href="LICENSE"><img alt="Apache-2.0 license" src="https://img.shields.io/badge/license-Apache--2.0-3B82F6?style=flat-square"></a>
  <a href="https://github.com/kubeseek-project/kubeseek/releases"><img alt="Latest release" src="https://img.shields.io/github/v/release/kubeseek-project/kubeseek?style=flat-square"></a>
  <a href="https://github.com/kubeseek-project/kubeseek/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/kubeseek-project/kubeseek/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/kubeseek-project/kubeseek/actions/workflows/codeql.yml"><img alt="CodeQL status" src="https://github.com/kubeseek-project/kubeseek/actions/workflows/codeql.yml/badge.svg?branch=main"></a>
  <img alt="Go 1.27.4" src="https://img.shields.io/badge/Go-1.27.4-00ADD8?style=flat-square&logo=go&logoColor=white">
  <img alt="Kubernetes 1.33 through 1.37" src="https://img.shields.io/badge/Kubernetes-1.33--1.37-326CE5?style=flat-square&logo=kubernetes&logoColor=white">
  <a href="https://www.bestpractices.dev/projects/18193"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18193/badge"></a>
</p>

<p align="center">
  <a href="#first-scan">Quick start</a> &nbsp;|&nbsp;
  <a href="#features">Features</a> &nbsp;|&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;|&nbsp;
  <a href="#common-workflows">Workflows</a> &nbsp;|&nbsp;
  <a href="#custom-scenarios">Custom scenarios</a> &nbsp;|&nbsp;
  <a href="CONTRIBUTING.md">Contributing</a> &nbsp;|&nbsp;
  <a href="SECURITY.md">Security</a> &nbsp;|&nbsp;
  <a href="README.md">한국어</a>
</p>

KubeSeek reads Kubernetes cluster configuration to find attack paths that are
actually possible and the changes that will break those paths. Instead of
listing isolated weaknesses, it evaluates how permissions and workload
settings connect—for example, a principal that can create a privileged Pod may
be able to obtain root access on a node.

## Features

| Capability | What it does |
|---|---|
| 🧭 Attack-path evaluation | Evaluates 60 built-in scenarios containing 382 paths and records why each path is established, unresolved, or blocked |
| 🛠️ Prioritized remediation | Ranks path-breaking changes by risk, service impact, blocking effect, and ease of change |
| 🛡️ Posture checks | Runs 37 Pod security, RBAC, and network checks derived from PSS and the NSA/CISA guide, with ISMS-P and NIST SP 800-53 mappings |
| 📄 Reports and standard formats | Produces HTML, JSON, CSV, OCSF, and AWS Security Finding Format results |
| 🔄 Result comparison | Shows paths and posture findings that appeared, disappeared, or changed between two scans |
| ☸️ Scheduled scans and dashboard | Installs a daily in-cluster scan and an optional web dashboard |
| 📡 Detection content and MCP | Generates Sigma, Splunk, Elastic, Sentinel, and Falco content and exposes MCP tools |
| 🚦 CI policy gates | Fails CI on established paths or posture findings while keeping accepted risk visible through expiring exceptions |

## Architecture

```mermaid
flowchart LR
    K["Kubernetes API"] -->|GET only| C["Collector"]
    C --> S["snapshot.json<br/>supplement.json"]
    S --> E["Scenario Engine"]
    E --> R["report.json<br/>checks.json"]
    R --> A["Action Recommendation"]
    R --> X["HTML · CSV · OCSF · ASFF"]
    R --> D["Server · Dashboard"]
```

The `kubeseek` CLI orchestrates the collector, engine, and recommendation tool. Collection and evaluation can run separately, while the server and dashboard consume the same result contracts. See [docs/development.md](docs/development.md) for module boundaries.

## Security model and safe use

KubeSeek's collector sends GET requests only. It does not collect Secret
values, ConfigMap data, or Pod logs. Collection and evaluation can run on
different computers, and evaluation itself is offline.

The collector verifies the Kubernetes API server certificate by default,
requires TLS 1.2 or newer, refuses credential-bearing redirects, and accepts
plain HTTP only for a loopback endpoint. The `--allow-insecure-tls` option is
an explicit unsafe override for controlled test environments.

Scan results can contain cluster object names and configuration even though
secret values are excluded. Store and share them only with people authorized
to view the cluster. Review requested RBAC in
[`deploy/rbac/base`](deploy/rbac/base) before deploying. Access to Secret
metadata improves attack-path certainty but does not grant access to Secret
values.

Report suspected vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## Installation

KubeSeek supports Linux, macOS, and Windows on amd64 and arm64. Local scans
need at least one CPU core, about 2 GB of available memory, and enough disk
space for reports (a large `report.json` has typically been 20–70 MB).

### Release archives

Download the archive for your operating system and architecture from
[GitHub Releases](https://github.com/kubeseek-project/kubeseek/releases), and
verify it with the `checksums.txt` file from the same HTTPS release page.
Archives contain these four programs in one directory:

- `kubeseek`
- `scenario-engine`
- `kubeseek-collector`
- `action-recommendation`

On Linux or macOS:

```sh
tar -xzf kubeseek_1.1.0_linux_amd64.tar.gz
mkdir -p ~/.local/bin
cp kubeseek_1.1.0_linux_amd64/{kubeseek,scenario-engine,kubeseek-collector,action-recommendation} ~/.local/bin/
kubeseek version
```

On Windows, extract the zip and run `./kubeseek.exe version` in PowerShell.
The release binaries are not code-signed, so the operating system may require
you to approve a downloaded archive before first use.

### Build from source

Go 1.27.4 is required. On Linux or macOS:

```sh
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
make
sudo make install
```

Use `make install PREFIX=$HOME/.local` to install without `sudo`. On Windows:

```powershell
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
./build.ps1
```

The build uses only FLOSS tools and standard Go, Node.js/npm, Make, PowerShell,
and container tooling. See [docs/development.md](docs/development.md) for the
module layout and verification commands.

## First scan

You need a kubeconfig context and read permissions. The maintained RBAC
manifests are in [`deploy/rbac/base`](deploy/rbac/base).

```sh
kubeseek scan --html
```

By default KubeSeek scans the current kubeconfig context. Use `--kubeconfig`
and `--context` to select another one. Results are written below
`kubeseek-results/<cluster>-<time>/`; use `-o DIR` to choose another location.

| File | Purpose |
| --- | --- |
| `report.html` | Browser-readable attack-path report when `--html` is used |
| `report.json` | Scenario and path decisions with evidence |
| `action-recommendations.json` | Ranked points that break established paths |
| `checks.json` | Pod security, RBAC, and network posture-check results |
| `snapshot.json`, `supplement.json` | Collected configuration used for evaluation |

Read an existing result without contacting the cluster:

```sh
kubeseek report kubeseek-results/<directory>
kubeseek report kubeseek-results/<directory> --format html
kubeseek checks kubeseek-results/<directory>
```

An established path means the observed configuration connects every required
step. A blocked path has a broken step. An unresolved path lacks enough input
or model information for a safe decision. KubeSeek evaluates configuration; it
does not execute attacks against the cluster.

## Common workflows

Compare two result directories:

```sh
kubeseek diff <old-result> <new-result>
```

Collect on a host with cluster access and evaluate elsewhere:

```sh
kubeseek collect -o snap/
kubeseek scan snap/ --html
```

## Custom scenarios

Built-in scenarios ship in the executables. Put organization-specific scenario YAML in a separate directory and add it with `--scenarios-dir`.

The [KubeSeek Scenario Template](https://github.com/kubeseek-project/kubeseek-scenario-template) is a GitHub Template repository with an example scenario, editor JSON Schema, and automatic validation workflow. Select **Use this template**, then edit the YAML under `scenarios/`.

```sh
kubeseek scenarios --scenarios-dir ./scenarios
kubeseek scan --scenarios-dir ./scenarios --html
```

Enforce policy in CI:

```sh
kubeseek scan --fail-on-paths
kubeseek scan --fail-on-checks high
kubeseek scan --exceptions exceptions.yaml
```

Export standard formats:

```sh
kubeseek report <result> --format ocsf -o findings.json
kubeseek report <result> --format asff -o asff.json
kubeseek report <result> --format csv -o paths.csv
kubeseek checks <result> --result all --format asff -o checks-asff.json
```

For scheduled scans and the dashboard, build the repository's `Dockerfile`
into a registry your cluster can access, then use `kubeseek install`. The
command previews the Kubernetes resources and asks before applying them.
Deployment details are in [deploy/README.md](deploy/README.md).

## Command and data interfaces

`kubeseek --help` is the command-line reference. The component documentation
describes additional inputs and outputs:

- [CLI commands, exceptions, and output formats](cli/README.md)
- [Collector inputs and collected datasets](collector/README.md)
- [Scenario engine interfaces](engine/README.md)
- [Action-recommendation input and policy](recommend/README.md)
- [Server endpoints and execution](server/README.md)
- [Dashboard development and API use](dashboard/README.md)
- [MCP tools and detection-rule outputs](mcp/README.md)
- [JSON schemas and OpenAPI contract](contracts/README.md)
- [Scenario definition format](scenarios/README.md)

The server's machine-readable HTTP contract is
[`contracts/api/openapi.yaml`](contracts/api/openapi.yaml). Versioned JSON
schemas for collected and generated documents are in `contracts/`.

## Supported Kubernetes versions

The current release has explicit version-aware checks for Kubernetes 1.33.0
through 1.37.2. Other versions can be scanned, but decisions that depend on
version-specific defaults may be reported as unresolved.

## Contributing and support

Use [GitHub Issues](https://github.com/kubeseek-project/kubeseek/issues) for
public bug reports and feature requests. The contribution process, coding
rules, required tests, and review expectations are in
[CONTRIBUTING.md](CONTRIBUTING.md). Public discussion and responses are
archived in GitHub issues and pull requests, and both English and Korean are
welcome.

See [CHANGELOG.md](CHANGELOG.md) for human-readable release notes.

## CI and releases

- Every pull request and push to `main` checks Go formatting and workspace metadata, module boundaries, build/vet/test for each Go module, the CLI quick start, dashboard tests and build, GoReleaser configuration, and a container build and smoke test.
- CodeQL analyzes Go and JavaScript/TypeScript on pull requests, pushes to `main`, and a weekly schedule.
- Pushing a `v*` tag runs the [release workflow](.github/workflows/release.yml), which publishes archives for each supported operating system and architecture plus `checksums.txt` to GitHub Releases. A manual run creates an unpublished snapshot artifact instead.

## License

KubeSeek is released under the [Apache License 2.0](LICENSE).

---

<p align="center">
  <sub>Copyright Ⓒ 2026 Team LGTM</sub><br>
  <sub>본 소스는 한국인터넷진흥원(KISA)이 주관하는 「차세대 보안리더 양성 프로그램(Best of the Best, BoB)」의 지원을 받아 수행된 결과물입니다.</sub><br>
  <sub>Developed with support from the Best of the Best (BoB) Program administered by the Korea Internet &amp; Security Agency (KISA).</sub>
</p>
