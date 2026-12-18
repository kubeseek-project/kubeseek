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
  <a href="#features">Features</a> &nbsp;|&nbsp;
  <a href="#install">Install</a> &nbsp;|&nbsp;
  <a href="#usage">Usage</a> &nbsp;|&nbsp;
  <a href="#eks">EKS</a> &nbsp;|&nbsp;
  <a href="CONTRIBUTING.md">Contributing</a> &nbsp;|&nbsp;
  <a href="SECURITY.md">Security</a> &nbsp;|&nbsp;
  <a href="README.md">한국어</a>
</p>

KubeSeek reads a Kubernetes cluster's configuration and finds the attack paths that actually hold, and the points to fix first.

It does not just list weak settings one by one. It evaluates, path by path, how far an attacker can get when those settings chain together.

Example: a subject that can create privileged workloads → creates a privileged Pod → gets root on the node

## Features

| Capability | What it does |
|---|---|
| 🧭 Attack path evaluation | Matches 64 built-in scenarios (402 paths) against the cluster configuration and evaluates each path as holds, undetermined, or does not hold, with the evidence. For paths that hold, shows which subjects they start from and what they reach |
| 🛠️ Action recommendations | For each path that holds, ranks the places where a fix cuts it by risk, service impact, blocking effect, and ease of the fix. The summary starts with the fixes that cut the most paths |
| 🛡️ Posture checks | Checks 37 Pod security, RBAC, and network settings against PSS and the NSA/CISA Kubernetes Hardening Guide, mapped to ISMS-P and NIST SP 800-53 controls. Add your own rules in CEL |
| ☁️ EKS and cloud identity | Evaluates paths that reach IAM roles through IRSA, EKS Pod Identity, and node IMDS. Collects read-only EKS supplement data with the aws CLI |
| 🔎 Exploring results | Terminal result screen, path filters by namespace, severity, and text, and an inventory of collected assets with CSV |
| 🔄 Result comparison | Shows paths cut, paths that newly hold, checks that newly fail or got fixed, and changed objects between two scans |
| 📄 Reports and standard formats | JSON, CSV, OCSF, AWS Security Hub (ASFF), and an HTML report to open in a browser |
| 🖥️ Dashboard | Web dashboard on your computer (`kubeseek serve`) or in the cluster: paths, fixes, posture checks, identity chains, and trends |
| ☸️ In-cluster scheduled scan | `kubeseek install` sets up a daily scan, and `kubeseek settings` changes it without reinstalling |
| 🤖 AI clients (MCP) and detection rules | Ask about results from MCP clients such as Claude Desktop and Claude Code, and turn attack paths into Sigma, Splunk, Elastic, Sentinel, and Falco rules |
| 🚦 CI integration | Fails CI when a path holds or a check fails, while accepted risks are managed as exceptions with an expiry date |

## Architecture

```mermaid
flowchart LR
    K["Kubernetes API"] -->|GET only| C["Collector"]
    W["AWS API (optional)"] -->|read only| C
    C --> S["snapshot.json<br/>supplement.json<br/>aws-supplement.json"]
    S --> E["Scenario Engine"]
    E --> R["report.json<br/>checks.json"]
    R --> A["Action Recommendation"]
    R --> X["CSV · OCSF · ASFF · HTML"]
    R --> D["Server · Dashboard"]
    R --> M["MCP"]
```

The `kubeseek` CLI runs the collector, the evaluation engine, and action recommendations in order. Collection and evaluation can run separately, and the server, dashboard, and MCP read the same result files. Module boundaries are in [`docs/development.md`](docs/development.md).

## It only reads your cluster

- A scan sends only GET requests to the cluster API. It runs or changes nothing in the cluster. (With `--probe-admission` it also sends dry-run requests to measure Pod Security exemptions, which show up in the audit log.)
- It does not collect Secret values, ConfigMap data, or Pod logs.
- Evaluation runs offline on the collected data only. You can collect on one computer and evaluate on another.
- AWS supplement collection (`--aws`) also calls read-only APIs only, and keeps only the trust policy of IAM roles.
- Only install and management commands such as `install`, `settings`, and `uninstall` write to the cluster, plus a short-lived Pod that `results` uses to fetch results. Install and management commands show what they will change and ask first.

## Install

### Quick start

1. Install. One line downloads the latest release, checks it, and puts it on your PATH ([What the install script does](#what-the-install-script-does)).

   ~~~sh
   curl -fsSL https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/install.sh | sh
   # Linux, macOS
   ~~~

   ~~~powershell
   irm https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/install.ps1 | iex
   # Windows PowerShell, no administrator rights needed
   ~~~

2. Open a new terminal on a computer that has a kubeconfig for the cluster you want to scan, and run:

   ~~~sh
   kubeseek                # TUI home screen where you pick with the arrow keys
   kubeseek scan           # scan right away
   ~~~

3. Read the summary for the paths that hold and what to fix first. At a terminal a result screen opens next; later, `kubeseek report` shows it again. The results stay in `kubeseek-results/<cluster>-<time>/`.

If the connection fails or the results are empty, run `kubeseek doctor`. Connection and permissions are covered in [Connect to a cluster](#connect-to-a-cluster), and running scans in [First run](#first-run).

### Minimum requirements

| Item | Scan from your computer | In-cluster scheduled scan | In-cluster dashboard |
| --- | --- | --- | --- |
| OS / CPU architecture | Linux, macOS, Windows / amd64, arm64 | Linux nodes | Linux nodes |
| CPU | 1 core or more | Request 1 core | Request 0.25 core |
| Memory | 2 GB or more free | Request 1.5 GiB, limit 2 GiB | Request 1.5 GiB, limit 2.5 GiB |
| Disk | Tens of MB per results folder | 5 GiB results volume | 5 GiB data volume |

- The evaluation engine limits itself so that one process stays under 2 GB. If you set a memory limit below 2 GiB in the cluster, scans of large clusters end as OOMKilled without a report.
- The scheduled scan and the dashboard each use about 2 GB, so they are set to run on different nodes where possible.
- Disk: on real clusters, one `report.json` was 20–70 MB. A 5 GiB results volume holds dozens of results.

### Programs used alongside

Scanning and viewing results need only the KubeSeek release folder. The programs below are needed only for the features listed.

| Program | Needed for |
| --- | --- |
| kubectl | `install`, `access`, `settings`, `uninstall`, `dashboard`, `results`. Within one minor version of the cluster |
| The kubeconfig's login plugin | When your kubeconfig uses one: the `aws` CLI for EKS, `gke-gcloud-auth-plugin` for GKE, `kubelogin` for AKS |
| aws CLI | Collecting EKS supplement data yourself (`--aws`) |
| Docker | Building the image for an in-cluster install |
| Go 1.27.4, Node 22.18 or later and npm | Building from source (Node for the dashboard) |

If you run a command that needs kubectl and kubectl is missing, KubeSeek shows the install command for this computer's OS (`winget` on Windows, `brew` on macOS, `curl` from `dl.k8s.io` on Linux). It only shows the command; it does not install anything for you.

### Supported Kubernetes versions

| Version | Verified patches |
| --- | --- |
| 1.33 | 1.33.0 ~ 1.33.13 |
| 1.34 | 1.34.0 ~ 1.34.13 |
| 1.35 | 1.35.0 ~ 1.35.10 |
| 1.36 | 1.36.0 ~ 1.36.6 |
| 1.37 | 1.37.0 ~ 1.37.2 |

- You can also scan clusters outside this range. But evaluations that depend on the version (such as feature gate defaults) become undetermined.
- Pre-releases (for example `1.38.0-alpha.1`) count as outside the range.

### What the install script does

The install commands in [Quick start](#quick-start) download and run the repository's install script.

- Downloads the archive for this computer's OS and CPU from the latest release, checks it against the release's `checksums.txt`, and unpacks it into one folder.
- Install location: `~/.local/kubeseek` on Linux and macOS, `%LOCALAPPDATA%\kubeseek` on Windows.
- Puts that folder on your PATH: on Linux and macOS it adds one line to your shell's startup file (`~/.bashrc`, `~/.zshrc`, and so on); on Windows it adds the folder to the user PATH. `kubeseek` works from the next new terminal.
- Run it again to update to a new version. To remove KubeSeek, see [Remove KubeSeek](#remove-kubeseek).
- Environment variables change what it does: `KUBESEEK_VERSION` (version to install, for example `1.2.0`), `KUBESEEK_INSTALL_DIR` (install location), `KUBESEEK_NO_MODIFY_PATH=1` (leave PATH alone).
- To read the scripts first, see [`install.sh`](install.sh) and [`install.ps1`](install.ps1) in the repository.

### Remove KubeSeek

In this order:

1. If you put anything in a cluster with `kubeseek install`, remove it first. Once the program is gone, this command is gone too.

   ~~~sh
   kubeseek uninstall
   ~~~

   This is the same as the delete item on the first screen. It removes KubeSeek's resources in the cluster, and the kubeconfig files for scans and the settings on this computer. It does not remove the program.

2. Remove KubeSeek from this computer.

   ~~~sh
   curl -fsSL https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/uninstall.sh | sh   # Linux, macOS
   ~~~

   ~~~powershell
   irm https://raw.githubusercontent.com/kubeseek-project/kubeseek/main/uninstall.ps1 | iex       # Windows PowerShell
   ~~~

   What it removes:

   | Item | Linux | macOS | Windows |
   | --- | --- | --- | --- |
   | Install folder | `~/.local/kubeseek` | `~/.local/kubeseek` | `%LOCALAPPDATA%\kubeseek` (with the MCP cache) |
   | PATH | the line the install script added to your shell's startup file (the old file is kept as `<file>.kubeseek-bak`) | same | the install folder in the user PATH |
   | Settings | `~/.config/kubeseek` | `~/Library/Application Support/kubeseek` | `%APPDATA%\kubeseek` |
   | MCP cache | `~/.cache/kubeseek` | `~/Library/Caches/kubeseek` | in the install folder |

   - If you installed somewhere else, give the same `KUBESEEK_INSTALL_DIR` as when you installed.
   - Scan results (`kubeseek-results` folders) and the local dashboard's data (`kubeseek-server-data` folders) are often kept as records, so they stay. They are in the folders where you ran `kubeseek`: delete them yourself.
   - If another `kubeseek`, copied by hand or put there by `make install`, is still on PATH, the script tells you where. Delete that one yourself (for `make install`, `make uninstall` with the same PREFIX).
   - Open a new terminal afterwards: terminals that were already open keep the old PATH.
   - To read the scripts first, see [`uninstall.sh`](uninstall.sh) and [`uninstall.ps1`](uninstall.ps1) in the repository.

### Download a release file yourself

If you cannot use the script, download the one archive for your OS and CPU from [Releases](https://github.com/kubeseek-project/kubeseek/releases).

| OS | File |
| --- | --- |
| Linux | `kubeseek_<version>_linux_amd64.tar.gz`, `..._linux_arm64.tar.gz` |
| macOS | `kubeseek_<version>_darwin_amd64.tar.gz`, `..._darwin_arm64.tar.gz` |
| Windows | `kubeseek_<version>_windows_amd64.zip`, `..._windows_arm64.zip` |

You can verify the download with `checksums.txt` from the same release.

The archive unpacks into a single folder that holds everything.

| File | What it does |
| --- | --- |
| `kubeseek` | The CLI. It finds and runs the tools below from the same folder |
| `scenario-engine`, `kubeseek-collector`, `action-recommendation` | Evaluation, collection, action recommendations |
| `kubeseek-server`, `kubeseek-runner`, `dashboard/` | Dashboard on your own computer (`kubeseek serve`) |
| `kubeseek-mcp`, `MCP.md` | MCP server and detection rule generator, with its guide |

Do not split the folder or move only some of its files. Keep the folder whole and add it to your PATH.

Linux and macOS (`<version>` is the version of the file you downloaded, for example `1.2.0`):

~~~sh
mkdir -p ~/.local/kubeseek
tar -xzf kubeseek_<version>_linux_amd64.tar.gz -C ~/.local/kubeseek --strip-components=1
export PATH="$HOME/.local/kubeseek:$PATH"   # also add this to ~/.bashrc, ~/.zshrc, etc.
kubeseek version
~~~

- To upgrade, delete `~/.local/kubeseek` and unpack the new version again.
- You can also skip PATH and run `./kubeseek` from the unpacked folder.

Windows: unzip the file and run `.\kubeseek.exe version` in that folder. To keep using it, add that folder to your user PATH.

The binaries are not code-signed, so your OS may block them on first run.

- macOS: run the following in the unpacked folder.
  ~~~sh
  xattr -dr com.apple.quarantine .
  ~~~
- Windows: before unzipping, open the zip file's Properties and select "Unblock".

### Build from source

Requires Go 1.27.4.

Linux and macOS:

~~~sh
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
make                       # the 4 binaries into bin/
make build-server          # optional: dashboard server
make build-mcp             # optional: MCP detection rule generator
sudo make install
~~~

- `sudo make install` copies the binaries in `bin/` to `/usr/local/bin`. The server and MCP binaries are copied only if you built them.
- To install under your home directory without sudo, use `make install PREFIX=$HOME/.local`. To remove them, run `make uninstall` with the same PREFIX.
- Run `make` without sudo. Building as root leaves `bin/` and the Go cache owned by root.

Windows PowerShell:

~~~powershell
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
.\build.ps1                # -Server and -Mcp build the server and MCP too
~~~

The binaries are written to `bin\`. If the execution policy blocks the script, run `powershell -ExecutionPolicy Bypass -File .\build.ps1`.

If you cannot use `make` or `build.ps1`, run this from the repository root:

~~~sh
go build -o bin/ ./engine/cmd/scenario-engine ./collector/cmd/kubeseek-collector ./recommend/cmd/action-recommendation ./cli/cmd/kubeseek
~~~

When you build from source, the dashboard's web files are built separately with Node 22.18 or later and npm ([`dashboard/README.md`](dashboard/README.md)). Point `kubeseek serve --dashboard DIR` at that folder.

## Connect to a cluster

To scan from your own computer, you do not need to install anything in the cluster. You need three things.

1. **kubeconfig:** The collector reads the kubeconfig itself and connects to the API server over HTTPS. kubectl is not needed.
2. **Network:** This computer must reach the API server address (usually port 6443). If it cannot, use a VPN or an SSH tunnel, or collect only from a place that can ([Collect and evaluate in different places](#collect-and-evaluate-in-different-places)).
3. **Read access:** The kubeconfig's account must be able to read cluster objects. See [Prepare permissions](#prepare-permissions).

### kubeconfig selection order and authentication

- Order: the file given with `--kubeconfig` → the `KUBECONFIG` environment variable → (inside a Pod) the Pod's service account → `~/.kube/config`. Pick a context with `--context`; otherwise the current context is used.
- Supported authentication: token, token file, client certificate, and exec login plugins. Proxies are followed from the kubeconfig's `proxy-url` or from environment variables such as `HTTPS_PROXY`.
- Not accepted:
  - A kubeconfig with `insecure-skip-tls-verify` turned on. This avoids sending credentials to a server that was not verified. If you really need it, pass `--allow-insecure-tls`.
  - `auth-provider` and username/password authentication.
  - Exec plugins that need a login window. Log in first.
  - Plain http. It is accepted only for this computer's (loopback) address.
- If there is no kubeconfig at all (for example right after unpacking), the home screen shows "Get a kubeconfig" instead of a scan. There you can pick a file you were given, or read how to get one (an Agentless install by your admin, EKS, GKE, AKS, or a self-managed cluster).

### Prepare permissions

| Situation | What to do |
| --- | --- |
| You have an admin kubeconfig | Nothing. Run `kubeseek scan` right away |
| You want to keep scanning without handing over admin rights | Create read-only access once with Agentless, then get a kubeconfig for scans that has only that access |
| You scan EKS with an IAM role | [EKS](#eks) |
| You need a scheduled scan or an in-cluster dashboard | [In-cluster scheduled scan and dashboard](#in-cluster-scheduled-scan-and-dashboard) |

A cluster admin creates the read-only access once, using an admin kubeconfig.

~~~sh
kubeseek install --agentless             # create read-only access and write a kubeconfig for scans
kubeseek install --agentless --dry-run   # for admins who don't use kubeseek: hand over only the YAML for kubectl apply
~~~

- What it creates: a read-only ClusterRole, a ClusterRoleBinding that binds it to the group `kubeseek-readers` and the service account `kubeseek/kubeseek-reader`, that service account, and the namespace `kubeseek`. No Pods and no images.
- Whether to grant permission to list Secrets is asked, with no default. Without it, most attack paths stay undetermined. Where nothing can be asked, you must pass `--secrets` or `--no-secrets`.
- Then it writes the kubeconfig for scans. In a terminal it asks three questions; press Enter to accept the default.
  - The address the scanning computer uses to reach the API server (default: the current context's address). If you change the address, it also asks for the name in the API server certificate.
  - Token lifetime (default 30 days). The token is requested from the API server and expires, so it is not stored in the cluster.
  - File location (default `./kubeseek-reader-<context>.kubeconfig`).
- The file's permissions are locked so that only the user who wrote it can read it (ACL on Windows, 0600 on Linux and macOS). It is a key for reading the cluster, so move it only to the computer that will scan.
- Where nothing can be asked (`--yes`), pass `--server`, `--tls-server-name`, `--token-duration`, and `--output`; any value you leave out uses the default. If the current context's address is a local address such as `127.0.0.1`, you must pass `--server`.
- When the token expires, get a new one with `kubeseek access`. There is no reinstall, and the last address and certificate name are the defaults. To revoke every token issued, run `kubeseek uninstall --agentless`.
- Starting 7 days before expiry, `scan` and the home screen warn you. If the token has already expired, `scan` stops before collecting and shows the command to get a new one.
- Change the group and the Secret list permission later with `kubeseek settings --agentless`.
- The permissions are in [`deploy/rbac`](deploy/rbac): get and list on cluster objects, plus permission to list Secrets, which is asked about separately.
- The built-in Kubernetes role `view` is not enough. It cannot read RBAC objects or cluster-scoped resources such as nodes, so most paths become undetermined. An account that sees only some namespaces can still scan, but the parts it cannot see are undetermined.
- If the scanning computer cannot reach the API server directly (for example through an SSH tunnel), see [`deploy/README.md`](deploy/README.md#온프레미스에서-읽기-전용-kubeconfig-만들기).

## First run

### Home screen

Running just `kubeseek` in a terminal opens a home screen where you pick with the arrow keys. It shows the cluster, the last scan, what is installed, and your permissions, and from there you can Scan now, View results, Compare with an earlier result, Change cluster, Open the dashboard, Install and settings, Connect an AI client, Check the environment, and change the language. You do not need to know the commands.

- The scan options you pick are remembered per cluster, and Scan now uses them.
- To use a kubeconfig file you were given, pick it under "Change cluster"; KubeSeek keeps using it the next time too. Picking "Back to the usual kubeconfig", or the file going away, switches back.
- Without kubectl, only the context list and install status stay empty; scanning still works.
- Where there is no terminal, such as CI, use the commands and flags instead.

### Scan with a command

~~~sh
kubeseek scan
~~~

- Scans the cluster of the current kubeconfig context. Pick another cluster with `--kubeconfig` and `--context`.
- When it finishes it shows a short summary: how many paths hold, the fixes that cut the most paths, and the posture check results. In a terminal, a result screen follows where you page through paths and fixes with the arrow keys. `--full` prints the full summary.
- If the connection fails or the results are empty, run `kubeseek doctor`. In one pass it checks the binaries, the context, the credentials and their expiry, the API server response, and read access for each kind the scan reads (it GETs one object of each kind), and shows what to do for each problem. If a scan cannot run as things are, it exits with code 3.
- Results go to a new folder `kubeseek-results/<cluster>-<time>/`. Change the location with `-o DIR`.

| File | Contents |
| --- | --- |
| `report.html` | Report to open in a browser (with `--html`) |
| `report.json` | Verdicts per scenario and path |
| `action-recommendations.json` | What to fix first for each path that holds (turn off with `--no-recommend`) |
| `checks.json` | Posture check results: pass, fail, or undetermined for each check (turn off with `--no-checks`) |
| `snapshot.json`, `supplement.json` | The collected data |
| `aws-supplement.json` | EKS supplement data (with `--aws` or `--aws-input-dir`) |

You can view saved results without recomputing them. Without a folder, the newest result is read.

~~~sh
kubeseek report                                           # summary
kubeseek report kubeseek-results/<folder> --format html   # HTML report
~~~

List the built-in scenarios with `kubeseek scenarios`, and see one scenario with `kubeseek scenarios <ID>`. All commands are in `kubeseek --help`, and each command has `kubeseek <command> --help`.

### Language

The screens are in Korean and English. Switching on the home screen (Language · 언어) or with `lang ko` in the command shell keeps that language for the next start. Otherwise the language comes from `--lang`, `KUBESEEK_LANG`, the language picked, the locale (`LC_ALL`, `LC_MESSAGES`, `LANG`) and the Windows display language, in that order; with none of them, English.

## Reading the results

Attack paths (`report.json`):

| Verdict | Meaning |
| --- | --- |
| Holds | With the current configuration, this path connects. Action recommendations show where to fix it. |
| Does not hold | With the current configuration, the path is broken. |
| Undetermined | The path could not be evaluated from the collected data or the model. The summary shows why. |

Posture checks (`checks.json`):

| Result | Meaning |
| --- | --- |
| Fail | Some objects do not meet the check. The objects and the fix are shown with it. |
| Pass | All target objects meet the check. |
| Undetermined | The check could not be evaluated, for example because the list of targets could not be fully collected. |
| Not applicable | There are no objects to check. |
| Accepted | All failing objects are accepted in an exceptions file. If only some are accepted, the fail result shows the accepted count. |

- Results are evaluated from configuration only. KubeSeek never runs an actual attack on the cluster.
- Paths that start from node infrastructure components (host-access DaemonSets such as calico-node and kube-proxy, and control plane Pods) and their check failures are grouped separately. Pass `--include-infra` to mix them in.
- Without permission to list Secrets (`deploy/rbac/base/secrets.yaml`), undetermined results increase a lot, because KubeSeek cannot confirm where tokens are.
- Results contain cluster object names and settings. Share them only with people who can already see the cluster.

## Usage

### Explore results

~~~sh
kubeseek report <results folder> -n shop                    # only paths through this namespace
kubeseek report <results folder> --severity high            # filter by severity
kubeseek report <results folder> --search cluster-admin     # only paths that contain this text
kubeseek report <results folder> --path KubeSeek-015/p002   # one path in detail
kubeseek report <results folder> --criterion ease           # rank fixes by ease of the fix
~~~

- The detail of one path shows the evidence for each step, its start → target pairs with an example route, and the fixes to make first with `kubectl get` and `kubectl edit` commands for their targets.
- See the collected assets with `kubeseek assets`. Filter by kind, namespace, or text, and export a CSV with the same columns as the dashboard.

~~~sh
kubeseek assets <results folder> --kind Pod,Deployment -n shop
kubeseek assets <results folder> --format csv -o assets.csv
~~~

### View posture checks

`kubeseek scan` runs posture checks along with attack paths. View the results with `checks`.

~~~sh
kubeseek checks <results folder>                            # list failed and undetermined checks
kubeseek checks <results folder> pod.privileged             # failing objects and fix for one check
kubeseek checks <results folder> --group rbac -n shop       # narrow by group and namespace
kubeseek checks <results folder> --framework isms-p         # results per ISMS-P control
kubeseek checks <results folder> --framework nist-800-53    # results per NIST SP 800-53 control
~~~

- Control mappings are for reference. They do not decide certification or compliance.
- For results made before posture checks existed, add just the checks with `kubeseek checks <results folder> --run`.
- To skip posture checks, use `kubeseek scan --no-checks`.

### Custom posture checks

Write your organization's rules as CEL expressions in a YAML file, and they are evaluated with the built-in checks in the same result format. The rules use the same `object` syntax as Kubernetes ValidatingAdmissionPolicy.

~~~yaml
format: kubeseek.custom-checks.v1
checks:
  - id: custom.pod-label-team
    group: custom
    severity: MEDIUM
    target: [Pod]
    title: {ko: 팀 라벨 지정, en: Require team label}
    description: {ko: Pod에 team 라벨이 있어야 한다., en: Pods should define a team label.}
    remediation: {ko: metadata.labels.team을 추가한다., en: Add metadata.labels.team.}
    basis:
      - source: custom
        control: ORG-01
    rule:
      language: cel
      expression: has(object.metadata.labels) && ("team" in object.metadata.labels)
~~~

~~~sh
kubeseek scan --custom-checks org-checks.yaml                 # a file or a folder, repeatable
kubeseek checks <results folder> --run --custom-checks org-checks/
~~~

- Targets are Pods and the 13 kinds whose security settings are collected (Namespace, Service, ServiceAccount, Role, ClusterRole, RoleBinding, ClusterRoleBinding, Deployment, StatefulSet, DaemonSet, Job, CronJob, NetworkPolicy).
- A rule that reads fields KubeSeek does not collect (environment variable values, commands, and so on) is rejected when it is loaded. Format: [`scenarios/schemas/custom-checks-v1.json`](scenarios/schemas/custom-checks-v1.json)

### Compare results

~~~sh
kubeseek diff <older results folder> <newer results folder>
kubeseek diff OLD NEW --fail-on-new      # CI: exit 1 if a path that did not hold before now holds
~~~

- Compare before and after a fix to see paths cut and paths that newly hold. This comparison, not a "fixed" mark, is the evidence.
- Objects changed between the two snapshots are shown too, and if both results have posture checks, objects that newly fail or got fixed.
- `kubeseek diff` with no arguments compares the two most recent results of one cluster.

### Collect and evaluate in different places

Collect only, from a place that can reach the cluster, and evaluate (`kubeseek scan DIR`) on another computer.

~~~sh
kubeseek collect -o snap/
# after moving the snap/ folder
kubeseek scan snap/
~~~

### Custom scenarios

Built-in scenarios ship in the executables. Put your team's scenarios in a separate directory and add them with `--scenarios-dir`.

The [KubeSeek Scenario Template](https://github.com/kubeseek-project/kubeseek-scenario-template) is a GitHub Template repository with an example scenario, editor JSON Schema, and automatic validation workflow. Select **Use this template**, then edit the YAML under `scenarios/`.

~~~sh
kubeseek scenarios --scenarios-dir ./scenarios
kubeseek scan --scenarios-dir ./scenarios
~~~

### Blocking in CI and risk acceptance

~~~sh
kubeseek scan --fail-on-paths                 # exit 1 if any path holds
kubeseek scan --fail-on-checks high           # exit 1 if a HIGH check fails (medium: MEDIUM and above)
kubeseek scan --exceptions exceptions.yaml    # mark accepted paths and check failures
~~~

- Write risks you knowingly accept in an exceptions file. Paths can be narrowed down to a connection, and checks down to a failing object with `check:` entries. An expiry date is required.
- Paths and check failures covered by an exception do not disappear from the list; they show as Accepted.
- Accepted items are not counted by `--fail-on-paths` or `--fail-on-checks`. In OCSF and ASFF they are exported with the Suppressed status.
- File format: [`cli/README.md`](cli/README.md#위험-수용-파일-exceptionsyaml)

### Export to standard formats

~~~sh
kubeseek report <results folder> --format ocsf -o findings.json                  # attack paths, OCSF 1.3.0
kubeseek report <results folder> --format asff -o asff.json                      # attack paths, AWS Security Hub
kubeseek report <results folder> --format csv -o paths.csv                       # all paths
kubeseek checks <results folder> --result all --format asff -o checks-asff.json  # posture checks, AWS Security Hub
kubeseek checks <results folder> --result all --format csv -o checks.csv         # all checks and objects
aws securityhub batch-import-findings --cli-input-json file://asff.json --region ap-northeast-2  # import an ASFF file into Security Hub
~~~

- Attack paths export one finding per path that holds. Posture checks export one finding per check-and-object pair.
- When you export posture checks with `--result all`, objects fixed since the last export go out as passed (PASSED), so Security Hub marks them resolved.
- To leave node infrastructure objects out of the export, pass `--exclude-infra` to `checks`.
- ASFF files go into Security Hub as they are. It takes 100 findings at a time, so more than 100 are written as `asff.json`, `asff-2.json`, `asff-3.json`…, and KubeSeek prints the import command for each file. Counts such as the number exported are printed in the terminal.
- For ASFF, the AWS account and region are asked in the terminal on the first export and then saved. After that, KubeSeek only asks you to confirm the saved values.
- Where nothing can be asked, such as CI, pass the `--aws-account-id` and `--aws-region` flags or the environment variables `KUBESEEK_AWS_ACCOUNT_ID` and `KUBESEEK_AWS_REGION` (or `AWS_REGION`). If you do not give a product ARN, the account's default product is used.

### Dashboard on your computer

~~~sh
kubeseek serve      # http://127.0.0.1:8080
~~~

- Starts the dashboard server from the release folder. Scans started from the dashboard use the current kubeconfig context.
- The results of this cluster in `kubeseek-results/` are added to the dashboard too (`--no-import` turns this off).
- Offline, from a saved collection: `kubeseek serve --snapshot kubeseek-results/<folder>`
- The server has no login yet. Keep `--listen` on 127.0.0.1.

### In-cluster scheduled scan and dashboard

KubeSeek does not publish container images. Build one with the repository's `Dockerfile` and push it to a registry your cluster can pull from.

~~~sh
docker build -t registry.example.com/kubeseek:1 .
docker push registry.example.com/kubeseek:1
kubeseek install --image registry.example.com/kubeseek:1 --dashboard
~~~

- `install` uses kubectl to create the namespace, read access, a results volume, and a CronJob that runs daily. Before writing anything, it shows what it will create and asks. Running just `kubeseek install` in a terminal asks for the install type (In-cluster or Agentless) and the image address.
- The in-cluster scan connects to the API server with the installed service account. There is no kubeconfig and no other connection setup.
- Whether to grant permission to list Secrets has no default and is asked even with `--yes`. Outside a terminal (CI), you must pass `--secrets` or `--no-secrets`.
- When the install finishes, it asks whether to run the first scan now. Where nothing can be asked, pass `--scan-now`.
- With `--dashboard`, the dashboard server also runs in the cluster. It needs about 2GB of memory. Open it with `kubeseek dashboard` (port-forward to 127.0.0.1). The dashboard has no login yet.
- View the stored results with `kubeseek results`, and pull them into `kubeseek-results/` with `kubeseek results pull`.
- Without a default StorageClass, pass `--storage-class`; to pin to certain nodes, `--node-selector`; to let the scan reach only the API server, `--network-policy`.
- `--dry-run` prints the YAML without applying it (for review or GitOps).

After installing, view the settings with `kubeseek settings` and change them with flags of the same name. No reinstall is needed.

~~~sh
kubeseek settings                                   # current settings
kubeseek settings --schedule "0 2 * * *"            # scan time (UTC cron)
kubeseek settings --image registry.example.com/kubeseek:2 --no-dashboard
~~~

- Resources for a setting you turn off are deleted. On the home screen, pick and change them under "Install and settings"; if you enter the scan time in this computer's local time, it is converted to a UTC cron and saved.
- To remove KubeSeek, run `kubeseek uninstall`. In a terminal it shows the KubeSeek resources in the cluster and asks whether to delete all of them and return to the state before install, or to choose one by one. Where nothing can be asked, choose with `--yes` (in-cluster install only, volumes kept), `--delete-results` (volumes too), `--agentless` (read access only), or `--all` (everything).
- To write the manifests yourself, see [`deploy/README.md`](deploy/README.md).

### AI clients (MCP) and detection rules

You can ask about KubeSeek results from MCP clients such as Claude Desktop and Claude Code. They can answer which attack paths hold and why, what to fix first and how, posture checks, what changed since the last scan, and risk acceptance and fix progress. The tools only read.

~~~sh
kubeseek mcp install --client claude-code      # or claude-desktop, or print (prints the entry for other clients)
~~~

In Claude Code you can also install it as a plugin. Besides the MCP connection it has two skills: a summary of what the scan found (`/kubeseek:attack-paths`) and detection rules (`/kubeseek:siem-rules`). Its options are in [`plugins/kubeseek/README.md`](plugins/kubeseek/README.md).

~~~sh
claude plugin marketplace add kubeseek-project/kubeseek
claude plugin install kubeseek@kubeseek
~~~

- Use either the plugin or `kubeseek mcp install --client claude-code`, not both: with both, every tool shows up twice.
- After registration, the client runs `kubeseek mcp serve` itself. There is no separate server to keep running.
- If the cluster has a dashboard server, KubeSeek opens a port-forward to 127.0.0.1 with your kubeconfig and reads that server's latest scan results. Otherwise it reads the dashboard on this computer (`kubeseek serve`) that scans the same cluster, and without one this computer's `kubeseek-results/` (`--source`, `--context`, `--results`).
- Reading a dashboard gives the same tools as a server, risk acceptances and fix progress included. With agentless access, start `kubeseek serve` before the client: the dashboard is looked for when the client runs `kubeseek mcp serve`.
- With `--siem`, it also turns on tools that convert attack paths into detection rules: Sigma rules for Kubernetes audit logs, Splunk, Elastic, and Microsoft Sentinel queries, and Falco rules.
- To write detection rules to files only, use `kubeseek-mcp` in the release folder: [`mcp/README.md`](mcp/README.md)

## EKS

On EKS, scanning from outside the cluster (a PC, a CI runner, an EC2 instance in a security account, and so on) is recommended. It installs only a read-only RBAC group binding, with no container image.

~~~sh
# 1. Cluster admin: install the read-only ClusterRole and group binding (default group: kubeseek-readers)
kubeseek install --agentless

# 2. Cluster admin: bind the scanning IAM role to the group (when the authentication mode is API / API_AND_CONFIG_MAP)
aws eks create-access-entry --cluster-name <CLUSTER> --principal-arn <ROLE_ARN> --kubernetes-groups kubeseek-readers

# 3. Person running the scan: update the kubeconfig, then scan (with EKS supplement data)
aws eks update-kubeconfig --name <CLUSTER> --region <REGION> --role-arn <ROLE_ARN>
kubeseek scan --aws
~~~

- If the authentication mode is `CONFIG_MAP`, add the `kubeseek-readers` group to `mapRoles` in `kube-system/aws-auth` instead of using `create-access-entry`.
- `--aws` uses the aws CLI to collect, read-only, data that the Kubernetes API does not have: the cluster authentication mode and OIDC issuer, access entries and their access policies, Pod Identity associations, the IAM OIDC provider, metadata options (IMDS) and instance profiles of EC2 nodes, and the trust policies of IRSA and Pod Identity roles. With this data KubeSeek evaluates paths that reach IAM roles through IRSA, Pod Identity, and node IMDS.
- The cluster name, region, and profile come from the kubeconfig's `aws eks get-token` settings; override them with `--aws-cluster`, `--aws-region`, and `--aws-profile`. If the collected cluster endpoint differs from the API server that was scanned, collection stops.
- Scanning itself needs only the `eks:DescribeCluster` IAM permission for the kubeconfig. `--aws` needs a few more read permissions on EKS, EC2, and IAM; if some are missing, it does not fail but leaves those parts empty. An example policy is in [`deploy/README.md`](deploy/README.md#eks에서-밖에서-스캔하기-에이전트리스).
- Where the aws CLI cannot run, build the supplement from saved aws CLI output: `kubeseek scan snap/ --aws-input-dir aws-raw/`
- Cloud identity paths are turned on only when the cluster shows evidence for them (`--cloud-paths auto`). On clusters that are not EKS they are reported as not applicable.
- If the API endpoint is public, the IP of the machine running the scan must be allowed in `publicAccessCidrs`. If the endpoint is private only, collect from a place that reaches it, such as inside the VPC or over a VPN.
- To install a scheduled scan inside EKS, push the image to ECR, and check the EBS CSI driver and Fargate nodes (`--node-selector eks.amazonaws.com/compute-type=ec2`). The steps are in [`deploy/README.md`](deploy/README.md#eks-인클러스터-설치-ecrebsfargate).

## Further reading

| Document | Contents |
| --- | --- |
| [`cli/README.md`](cli/README.md) | CLI commands, exceptions file, output formats |
| [`deploy/README.md`](deploy/README.md) | Permissions, manifests, EKS, on-premises |
| [`collector/README.md`](collector/README.md) | Collector inputs and the data collected |
| [`engine/README.md`](engine/README.md) | Evaluation engine interfaces |
| [`recommend/README.md`](recommend/README.md) | Action recommendation input and policy |
| [`server/README.md`](server/README.md), [`dashboard/README.md`](dashboard/README.md) | Server API and dashboard development |
| [`mcp/README.md`](mcp/README.md) | MCP tools and detection rule outputs |
| [`contracts/README.md`](contracts/README.md) | JSON schemas and the OpenAPI contract |
| [`scenarios/README.md`](scenarios/README.md) | Scenario definition format |

Most of these documents are in Korean.

## Contributing and support

- Report bugs and suggest features in [GitHub Issues](https://github.com/kubeseek-project/kubeseek/issues).
- The process for code and documentation changes, coding rules, and tests are in [`CONTRIBUTING.md`](CONTRIBUTING.md). This project takes changes through GitHub pull requests.
- Do not report security vulnerabilities in public issues. Use the private reporting process in [`SECURITY.md`](SECURITY.md).
- Public changes and answers can be searched in GitHub issues and pull requests. Both English and Korean are welcome.
- Release notes are in [`CHANGELOG.md`](CHANGELOG.md).

## Development

The repository layout, dependency rules between modules, and test and verification commands are in [`docs/development.md`](docs/development.md).

## CI and releases

- Every pull request and push to `main` checks Go formatting and workspace metadata, module boundaries, build/vet/test for each Go module, the CLI quick start, dashboard tests and build, GoReleaser configuration, and a container build and smoke test.
- CodeQL analyzes Go and JavaScript/TypeScript on pull requests, pushes to `main`, and a weekly schedule.
- Pushing a `v*` tag runs the [release workflow](.github/workflows/release.yml), which publishes archives for each supported operating system and architecture plus `checksums.txt` to GitHub Releases. A manual run creates an unpublished snapshot artifact instead.

## License

[Apache License 2.0](LICENSE)

---

<p align="center">
  <sub>Copyright Ⓒ 2026 Team LGTM</sub><br>
  <sub>본 소스는 한국인터넷진흥원(KISA)이 주관하는 「차세대 보안리더 양성 프로그램(Best of the Best, BoB)」의 지원을 받아 수행된 결과물입니다.</sub><br>
  <sub>Developed with support from the Best of the Best (BoB) Program administered by the Korea Internet &amp; Security Agency (KISA).</sub>
</p>
