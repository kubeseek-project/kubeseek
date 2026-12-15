# KubeSeek

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18193/badge)](https://www.bestpractices.dev/projects/18193)

[한국어 문서](README.md)

KubeSeek reads Kubernetes cluster configuration to find attack paths that are
actually possible and the changes that will break those paths. Instead of
listing isolated weaknesses, it evaluates how permissions and workload
settings connect—for example, a principal that can create a privileged Pod may
be able to obtain root access on a node.

## Features

- Evaluates 60 built-in scenarios containing 382 attack paths and records why
  each path is established, unresolved, or blocked.
- Ranks remediation points by risk, service impact, blocking effect, and ease
  of change.
- Runs 37 Pod security, RBAC, and network posture checks derived from the
  Kubernetes Pod Security Standards and the NSA/CISA Kubernetes Hardening
  Guide, with optional ISMS-P and NIST SP 800-53 mappings.
- Produces HTML, JSON, CSV, OCSF, and AWS Security Finding Format reports.
- Compares two scans to show paths and posture findings that appeared or were
  resolved.
- Supports scheduled in-cluster scans and a web dashboard.
- Generates Sigma, Splunk, Elastic, Microsoft Sentinel, and Falco detection
  content and exposes the same functionality through an MCP server.
- Can fail CI when established paths or posture findings exceed policy, while
  keeping accepted risks visible through expiring exceptions.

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

## License

KubeSeek is released under the [Apache License 2.0](LICENSE).
