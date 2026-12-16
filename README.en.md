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
  <a href="#first-run">Quick start</a> &nbsp;|&nbsp;
  <a href="#features">Features</a> &nbsp;|&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;|&nbsp;
  <a href="#usage">Usage</a> &nbsp;|&nbsp;
  <a href="#custom-scenarios">Custom scenarios</a> &nbsp;|&nbsp;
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
| 🧭 Attack path evaluation | Matches 60 built-in scenarios (382 paths) against the cluster configuration and evaluates each path as holds, undetermined, or does not hold, with the evidence recorded |
| 🛠️ Action recommendations | For each path that holds, ranks the places where a fix cuts the path by risk, service impact, blocking effect, and ease of the fix |
| 🛡️ Posture checks | Checks 37 Pod security, RBAC, and network settings against PSS (Pod Security Standards) and the NSA/CISA Kubernetes Hardening Guide, mapped to ISMS-P and NIST SP 800-53 controls |
| 📄 Reports and standard formats | HTML report to open in a browser, plus JSON, CSV, OCSF, and AWS Security Hub (ASFF) |
| 🔄 Result comparison | Shows paths cut, paths that newly hold, and checks that newly fail or got fixed between two scans |
| ☸️ In-cluster scheduled scan and dashboard | `kubeseek install` installs a daily scan and a web dashboard in the cluster |
| 📡 Detection rules and MCP | Turns attack paths into Sigma rules, Splunk, Elastic, and Sentinel queries, and Falco rules, and works as a tool in MCP clients (Claude Desktop and others) |
| 🚦 CI integration | Fails CI when a path holds or a check fails, while accepted risks are managed as exceptions with an expiry date |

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

The `kubeseek` CLI runs the collector, the evaluation engine, and action recommendations in order. Collection and evaluation can run separately, and the server and dashboard use the same result contracts. Module boundaries are in [`docs/development.md`](docs/development.md).

## It only reads your cluster

- It sends only GET requests to the cluster API. It runs or changes nothing in the cluster.
- It does not collect Secret values, ConfigMap data, or Pod logs.
- Evaluation runs offline on the collected data only. You can collect on one computer and evaluate on another.

## Install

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

### Release files (recommended)

Download the file for your OS and CPU from [Releases](https://github.com/kubeseek-project/kubeseek/releases).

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
| `kubeseek-mcp`, `MCP.md` | MCP server and detection rule generator |

Do not split the folder or move only some of its files. Keep the folder whole and add it to your PATH.

Linux and macOS:

~~~sh
mkdir -p ~/.local/kubeseek
tar -xzf kubeseek_1.1.0_linux_amd64.tar.gz -C ~/.local/kubeseek --strip-components=1
export PATH="$HOME/.local/kubeseek:$PATH"   # also add this to ~/.bashrc, ~/.zshrc, etc.
kubeseek version
~~~

- To upgrade, delete `~/.local/kubeseek` and unpack the new version again.
- You can also skip PATH and run `./kubeseek` from the unpacked folder.

Windows: unzip the file and run `.\kubeseek.exe version` in that folder.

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
make
sudo make install
~~~

- `sudo make install` copies the 4 binaries to `/usr/local/bin`.
- To install under your home directory without sudo, use `make install PREFIX=$HOME/.local`.
- To remove them, run `make uninstall` with the same PREFIX.
- Run `make` without sudo. Building as root leaves `bin/` and the Go cache owned by root.

Windows PowerShell:

~~~powershell
git clone https://github.com/kubeseek-project/kubeseek.git
cd kubeseek
.\build.ps1
~~~

The binaries are written to `bin\`. If the execution policy blocks the script, run `powershell -ExecutionPolicy Bypass -File .\build.ps1`.

If you cannot use `make` or `build.ps1`, run this from the repository root:

~~~sh
go build -o bin/ ./engine/cmd/scenario-engine ./collector/cmd/kubeseek-collector ./recommend/cmd/action-recommendation ./cli/cmd/kubeseek
~~~

## Connect to a cluster

To scan from your own computer, you do not need to install anything in the cluster. You need three things.

1. **kubeconfig:** The collector reads the kubeconfig itself and connects to the API server over HTTPS.
2. **Network:** This computer must reach the API server address (usually port 6443). If it cannot, use a VPN or an SSH tunnel.
3. **Read access:** The kubeconfig's account must be able to read cluster objects. See [Prepare permissions](#prepare-permissions).

### Do you need kubectl?

Scanning and viewing results do not need kubectl. Only commands that write to the cluster or use something inside it call kubectl.

| Works without kubectl | Needs kubectl |
| --- | --- |
| `scan`, `collect`, `report`, `checks`, `diff`, `serve`, `doctor` | `install`, `access`, `settings`, `uninstall`, `dashboard`, `results`, `results pull` |

- If you run a command that needs kubectl and kubectl is missing, KubeSeek shows the install command for this PC's OS (`winget` on Windows, `brew` on macOS, `curl` from `dl.k8s.io` on Linux). It only shows the command; it does not install anything for you. Use a kubectl within one minor version of the cluster.
- If your kubeconfig uses a login plugin, that program must be installed: the `aws` CLI for EKS, `gke-gcloud-auth-plugin` for GKE, `kubelogin` for AKS.
- The home screen you get by running just `kubeseek` reads the context list and install status with kubectl. Without kubectl, only that part stays empty, and scans still use the current context. To use a kubeconfig file you were given, pick it under "Change cluster"; it is used for this time only.
- If there is no kubeconfig at all (for example right after unpacking), the home screen shows "Get a kubeconfig" instead of a scan. There you can pick a file you were given, save one to ~/.kube/config and search again, or read how to get one (an Agentless install by your admin, EKS, GKE, AKS, or a self-managed cluster).

### kubeconfig selection order and authentication

- Order: the file given with `--kubeconfig` → the `KUBECONFIG` environment variable → (inside a Pod) the Pod's service account → `~/.kube/config`. Pick a context with `--context`; otherwise the current context is used.
- Supported authentication: token, token file, client certificate, and exec login plugins. Proxies are followed from the kubeconfig's `proxy-url` or from environment variables such as `HTTPS_PROXY`.
- Not accepted:
  - A kubeconfig with `insecure-skip-tls-verify` turned on. This avoids sending credentials to a server that was not verified. If you really need it, pass `--allow-insecure-tls`.
  - `auth-provider` and username/password authentication.
  - Exec plugins that need a login window. Log in first.
  - Plain http. It is accepted only for this computer's (loopback) address.

### Prepare permissions

| Situation | What to do |
| --- | --- |
| You have an admin kubeconfig | Nothing. Run `kubeseek scan` right away |
| You want to keep scanning without handing over admin rights | Create read-only access once with Agentless, then get a kubeconfig for scans that has only that access |
| You need a scheduled scan or an in-cluster dashboard | [In-cluster scheduled scan and dashboard](#in-cluster-scheduled-scan-and-dashboard) |

A cluster admin creates the read-only access once, using an admin kubeconfig.

~~~sh
kubeseek install --agentless             # create read-only access and write a kubeconfig for scans
kubeseek install --agentless --dry-run   # for admins who don't use kubeseek: hand over only the YAML for kubectl apply
~~~

- What it creates: a read-only ClusterRole, a ClusterRoleBinding that binds it to the group `kubeseek-readers` and the service account `kubeseek/kubeseek-reader`, that service account, and the namespace `kubeseek`. No Pods and no images.
- Then it writes the kubeconfig for scans. In a terminal it asks three questions; press Enter to accept the default.
  - The address the scanning computer uses to reach the API server (default: the current context's address). If you change the address, it also asks for the name in the API server certificate.
  - Token lifetime (default 30 days). The token is requested from the API server and expires, so it is not stored in the cluster.
  - File location (default `./kubeseek-reader-<context>.kubeconfig`).
- The file's permissions are locked so that only the user who wrote it can read it (ACL on Windows, 0600 on Linux and macOS). It is a key for reading the cluster, so move it only to the computer that will scan.
- Where nothing can be asked (`--yes`), pass `--server`, `--tls-server-name`, `--token-duration`, and `--output`; any value you leave out uses the default. If the current context's address is a local address such as `127.0.0.1`, you must pass `--server`.
- When the token expires, get a new one with `kubeseek access`. There is no reinstall, and the last address and certificate name are the defaults. To revoke every token issued, run `kubeseek uninstall --agentless`.
- When `kubeseek uninstall --agentless` (or `--all`) removes the read access, it lists what is left on this computer: that cluster's kubeconfig files for scans in the current folder, KubeSeek's settings folder (language, ASFF export target, scan options) and that cluster's scan results in `kubeseek-results`. At a terminal it asks once whether to delete all of it but the scan results (default: delete); the scan results are never deleted. Last, it shows the commands that delete what is left.
- Starting 7 days before expiry, `scan` and the home screen warn you. If the token has already expired, `scan` stops before collecting and shows the command to get a new one. The expiry time is read from the token and certificate; the cluster is not asked.
- The permissions are in [`deploy/rbac`](deploy/rbac): get and list on cluster objects, plus permission to list Secrets, which is asked about separately.
- The built-in Kubernetes role `view` is not enough. It cannot read RBAC objects or cluster-scoped resources such as nodes, so most paths become undetermined. An account that sees only one namespace also gets undetermined for the parts it cannot see.
- On EKS, a context that logs in with `aws eks get-token` does not get a kubeconfig file; access is bound through a group and an IAM role: [Scan EKS from outside](#scan-eks-from-outside-agentless-unverified)
- If the scanning computer cannot reach the API server directly (for example through an SSH tunnel), see [`deploy/README.md`](deploy/README.md#온프레미스에서-읽기-전용-kubeconfig-만들기).

## First run

What you need: a kubeconfig and read access for the cluster you want to scan ([Connect to a cluster](#connect-to-a-cluster)).

~~~sh
kubeseek scan --html
~~~

- Scans the cluster of the current kubeconfig context. Pick another cluster with `--kubeconfig` and `--context`.
- If the connection fails or the results are empty, run `kubeseek doctor`. In one pass it checks the binaries, the context, the credentials and their expiry, the API server response, and read access for each kind the scan reads (it GETs one object of each kind), and shows what to do for each problem. If kubectl is installed, it also checks version skew and install status. If a scan cannot run as things are, it exits with code 3.
- Results go to a new folder `kubeseek-results/<cluster>-<time>/`. Change the location with `-o DIR`.

| File | Contents |
| --- | --- |
| `report.html` | Report to open in a browser (with `--html`) |
| `report.json` | Verdicts per scenario and path |
| `action-recommendations.json` | What to fix first for each path that holds (turn off with `--no-recommend`) |
| `checks.json` | Posture check results: pass, fail, or undetermined for each check on Pod security, RBAC, network, and more (turn off with `--no-checks`) |
| `snapshot.json`, `supplement.json` | The collected data |

You can view saved results without recomputing them.

~~~sh
kubeseek report kubeseek-results/<folder>                 # summary
kubeseek report kubeseek-results/<folder> --format html   # HTML report
~~~

List the built-in scenarios with `kubeseek scenarios`, and see one scenario with `kubeseek scenarios <ID>`. All commands are in `kubeseek --help`.

The screens are in Korean and English. Switching on the first screen (Language · 언어) or with `lang ko` in Type commands keeps that language for the next start. Otherwise the language comes from `--lang`, `KUBESEEK_LANG`, the language picked, the locale (`LC_ALL`, `LC_MESSAGES`, `LANG`) and the Windows display language, in that order; with none of them, English.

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
- Without permission to list Secrets (`deploy/rbac/base/secrets.yaml`), undetermined results increase a lot, because KubeSeek cannot confirm where tokens are.
- Results contain cluster object names and settings. Share them only with people who can already see the cluster.

## Usage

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
- Failures from node infrastructure components (DaemonSets such as calico-node and kube-proxy) are listed separately. Pass `--include-infra` to mix them in. The numbers count all objects.
- For results made before posture checks existed, add just the checks with `kubeseek checks <results folder> --run`.
- To skip posture checks, use `kubeseek scan --no-checks`.

### Compare results

~~~sh
kubeseek diff <older results folder> <newer results folder>
~~~

- Compare before and after a fix to see paths cut and paths that newly hold.
- If both results have posture checks, objects that newly fail or got fixed are shown too.
- `kubeseek diff` with no arguments compares the two most recent results of one cluster.

### Collect and evaluate in different places

Collect only, from a place that can reach the cluster, and evaluate (`kubeseek scan DIR`) on another computer.

~~~sh
kubeseek collect -o snap/
# after moving the snap/ folder
kubeseek scan snap/ --html
~~~

### Custom scenarios

Built-in scenarios ship in the executables. Put your team's scenarios in a separate directory and add them with `--scenarios-dir`.

The [KubeSeek Scenario Template](https://github.com/kubeseek-project/kubeseek-scenario-template) is a GitHub Template repository with an example scenario, editor JSON Schema, and automatic validation workflow. Select **Use this template**, then edit the YAML under `scenarios/`.

~~~sh
kubeseek scenarios --scenarios-dir ./scenarios
kubeseek scan --scenarios-dir ./scenarios --html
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
~~~

- Attack paths export one finding per path that holds. Posture checks export one finding per check-and-object pair.
- When you export posture checks with `--result all`, objects fixed since the last export go out as passed (PASSED), so Security Hub marks them resolved.
- For ASFF, the AWS account and region are asked in the terminal on the first export and then saved. After that, KubeSeek only asks you to confirm the saved values.
- Where nothing can be asked, such as CI, pass the `--aws-account-id` and `--aws-region` flags or the environment variables `KUBESEEK_AWS_ACCOUNT_ID` and `KUBESEEK_AWS_REGION` (or `AWS_REGION`).
- If you do not give a product ARN, the account's default product is used.

### Scan EKS from outside (Agentless, unverified)

> This stays unverified until it is tested on a real Amazon EKS cluster.

On Amazon EKS you can scan from outside by installing only a read-only RBAC group binding, without pushing a container image.

~~~sh
# 1. Cluster admin: install the read-only ClusterRole and group binding (default group: kubeseek-readers)
kubeseek install --agentless

# 2. Cluster admin: bind the scanning IAM role to the group (when the authentication mode is API / API_AND_CONFIG_MAP)
aws eks create-access-entry --cluster-name <CLUSTER> --principal-arn <ROLE_ARN> --kubernetes-groups kubeseek-readers

# 3. Person running the scan: update the kubeconfig, then scan remotely (needs only the eks:DescribeCluster IAM permission)
aws eks update-kubeconfig --name <CLUSTER> --region <REGION> --role-arn <ROLE_ARN>
kubeseek scan --html
~~~

- If the cluster authentication mode is `CONFIG_MAP`, add the `kubeseek-readers` group to `mapRoles` in `kube-system/aws-auth` instead of using `create-access-entry`.
- If the API endpoint is public, the IP of the machine running the scan must be allowed in `publicAccessCidrs`. If the endpoint is private only, run the scan from a place that reaches it, such as inside the VPC or over a VPN.
- For a context that logs in with `aws eks get-token`, no kubeconfig file for scans is written. If you need a service account token, pass a flag such as `--output` or run `kubeseek access`.
- Remove the group binding with `kubeseek uninstall --agentless`. The detailed steps are in [`deploy/README.md`](deploy/README.md#eks에서-밖에서-스캔하기-에이전트리스-미검증).

### In-cluster scheduled scan and dashboard

KubeSeek does not publish container images. Build one with the repository's `Dockerfile` and push it to a registry your cluster can pull from.

~~~sh
docker build -t registry.example.com/kubeseek:1 .
docker push registry.example.com/kubeseek:1
kubeseek install --image registry.example.com/kubeseek:1 --dashboard
~~~

- `install` uses kubectl to create the namespace, read access, a results volume, and a CronJob that runs daily. Before writing anything, it shows what it will create and asks.
- Running just `kubeseek install` in a terminal asks for the install type (In-cluster or Agentless) and the image address.
- The in-cluster scan connects to the API server with the installed service account. There is no kubeconfig and no other connection setup.
- Whether to grant permission to list Secrets has no default and is asked even with `--yes`. Without it, most attack paths stay undetermined, and paths that hold may go undetected. Outside a terminal (CI), you must pass `--secrets` or `--no-secrets`.
- When the install finishes, it asks whether to run the first scan now. Where nothing can be asked (`--yes`), pass `--scan-now` to run it right away.
- With `--dashboard`, the dashboard server also runs in the cluster. It needs about 2GB of memory.
- Open the dashboard with `kubeseek dashboard` (port-forward to 127.0.0.1).
- View the stored results with `kubeseek results`, and pull them into `kubeseek-results/` with `kubeseek results pull`.
- After installing, view the settings with `kubeseek settings` and change them with flags of the same name. No reinstall is needed (for example `kubeseek settings --no-secrets`, `--schedule`, `--image`, `--no-dashboard`). Resources for a setting you turn off are deleted. For Agentless, use `kubeseek settings --agentless`. On the home screen you get by running just `kubeseek`, pick and change them under "Install and settings → In-cluster settings" ("Agentless settings" for Agentless). If you enter the scan time in this computer's local time, it is converted to a UTC cron and saved (`--schedule` takes a UTC cron).
- To remove KubeSeek, run `kubeseek uninstall`. In a terminal it shows the KubeSeek resources in the cluster and first asks whether to delete all of them and return to the state before install (including scan results and the namespace). If you say no, it asks about each one in turn: the scheduled scan, the dashboard, the read access for outside scans, the scan results volume, the dashboard data volume, and the namespace.
- Where nothing can be asked, choose with `--yes` (in-cluster install only, volumes kept), `--delete-results` (volumes too), `--agentless` (read access only), or `--all` (everything).
- To write the manifests yourself, see [`deploy/README.md`](deploy/README.md).

To run the dashboard on your own computer, run `kubeseek serve` from the release folder and open `http://127.0.0.1:8080`. Scans use the current kubeconfig context. On start it puts that cluster's CLI scan results (`kubeseek-results`) that the dashboard does not have yet into it, up to the newest 10, so scans made agentless show on the dashboard too (`--no-import` turns this off). When building from source, see [`server/README.md`](server/README.md) and [`dashboard/README.md`](dashboard/README.md) (requires Node 22.18 or later and npm).

### AI clients (MCP) and detection rules

You can ask about KubeSeek results from MCP clients such as Claude Desktop and Claude Code. They can answer which attack paths hold and why, what to fix first and how, posture checks, what changed since the last scan, and risk acceptance and fix progress. The tools only read.

~~~sh
kubeseek mcp install --client claude-code      # or claude-desktop, or print (prints the entry for other clients)
~~~

- After registration, the client runs `kubeseek mcp serve` itself. There is no separate server to keep running.
- If the cluster has a dashboard server, KubeSeek opens a port-forward to 127.0.0.1 with your kubeconfig and reads that server's latest scan results. Otherwise it reads the dashboard on this computer (`kubeseek serve`) that scans the same cluster, and without one this computer's `kubeseek-results/` (`--source`, `--context`, `--results`).
- Reading a dashboard gives the same tools as a server, risk acceptances and fix progress included. With agentless access, start `kubeseek serve` before the client: the dashboard is looked for when the client runs `kubeseek mcp serve`.
- With `--siem`, it also turns on tools that convert attack paths into detection rules: Sigma rules for Kubernetes audit logs, Splunk, Elastic, and Microsoft Sentinel queries, and Falco rules.

- Release files: `kubeseek-mcp` in the `kubeseek` release folder
- Build from source: `make build-mcp` or `.\build.ps1 -Mcp`
- Usage: [`mcp/README.md`](mcp/README.md)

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
