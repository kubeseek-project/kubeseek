# KubeSeek plugin for Claude Code

Runs the `kubeseek` CLI's MCP server (`kubeseek mcp serve`) inside Claude Code, with two skills:

- `/kubeseek:attack-paths`: what the newest scan found, riskiest first, and how to cut a path.
- `/kubeseek:siem-rules`: Sigma, Splunk, Elastic and Sentinel rules for the paths that hold, written to a folder.

The plugin ships no binary. Install the `kubeseek` CLI first (see the repository README).

## Install

```bash
claude plugin marketplace add kubeseek-project/kubeseek    # or a local clone: claude plugin marketplace add ./kubeseek
claude plugin install kubeseek@kubeseek
```

In a session: `/plugin marketplace add kubeseek-project/kubeseek`, then `/plugin install kubeseek@kubeseek`.

Claude Code asks for the options below when the plugin is enabled. Change them later in `/plugin` (Configure options) or with `claude plugin configure kubeseek@kubeseek`.

| Option | Default | Meaning |
| --- | --- | --- |
| `kubeseek_path` | `kubeseek` | The CLI; a full path when it is not on PATH (on Windows with `.exe`) |
| `source` | `auto` | `auto`, `server` or `local`, as `kubeseek mcp serve --source` |
| `kubeconfig` | empty | kubeconfig file; empty means `KUBECONFIG`, else `~/.kube/config` |
| `context` | empty | kubeconfig context; empty means the current one |
| `results` | empty | scan results folder for local mode; empty means kubeseek's default |
| `siem` | `true` | also offer the detection rule tools |
| `lang` | empty | `ko` or `en`; empty means kubeseek's own choice |

Reading the KubeSeek server in the cluster needs `kubectl` on PATH (the CLI opens a port-forward with it).

If you registered the server before with `kubeseek mcp install --client claude-code`, remove that entry (`claude mcp remove --scope user kubeseek`) so the tools are not offered twice.

The plugin's tools are named `mcp__plugin_kubeseek_kubeseek__<tool>`.
