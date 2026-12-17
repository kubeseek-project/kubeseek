---
description: Summarize what the newest KubeSeek scan found in a Kubernetes cluster (attack paths that hold, riskiest first, and how to cut them) from the kubeseek MCP server. Use when the user asks what KubeSeek found, which paths are dangerous, or how to fix one.
argument-hint: "[namespace, scenario id or path]"
---

Answer from the `kubeseek` MCP server's results only; do not rank or judge paths yourself.

1. `kubeseek_list_results` to see which evaluation is newest and whether it succeeded. Mention its time and any warnings it carries.
2. `kubeseek_scan_summary` (narrow with `namespace`, `scenario` or `search` when $ARGUMENTS gives one). It lists TRUE paths riskiest first, then UNKNOWN ones.
3. For the paths the user cares about (by default the top few TRUE ones), `kubeseek_explain_path`: route, assumptions it relies on, where to cut it and the recommended action with its kubectl commands and limits.
4. Tell the user:
   - per path: where it starts, what it reaches, risk and severity, the assumptions it relies on;
   - for UNKNOWN paths, what data was missing;
   - the recommended cut with its commands, presented as commands for the user to review and run, never as done;
   - residual limits and limitations of each recommendation;
   - paths starting only from node infrastructure are left out by default; say how many when the summary counts them.

A TRUE path means reachable with the collected configuration and permissions, not an attack that happened. A fix reported done or an accepted exception does not cut a path; only a new evaluation shows that.
