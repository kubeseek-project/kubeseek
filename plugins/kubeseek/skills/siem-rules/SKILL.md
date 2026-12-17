---
description: Draft SIEM detection rules (Sigma, Splunk SPL, Elastic ES|QL/Lucene, Microsoft Sentinel KQL) for the attack paths of the newest KubeSeek scan and write them to a folder. Use when the user asks for detection rules, SIEM queries or audit-log alerts from KubeSeek results.
argument-hint: "[scenario ids or output folder]"
---

Build detection rules for the attack paths that hold in the newest KubeSeek evaluation, with the `kubeseek` MCP server's tools only. Never write or edit Sigma YAML yourself.

1. `kubeseek_list_results`, then `kubeseek_scan_summary` with `value: ["true"]`: these are the paths to cover. If the user named scenarios in $ARGUMENTS, keep only those.
2. For each path: `kubeseek_draft_sigma_rule` with `rule_date` today and `scope_to_cluster_context: true`. Leave `report_path` out: the tools read the newest evaluation's report. If a result carries the warning that no engine report was used, stop and tell the user the rules would not be tied to this cluster.
   - A draft refused with "has no observable step" is a path no audit-log rule can see: run `kubeseek_extract_detection_ir` for its coverage gaps and move on.
3. `kubeseek_test_sigma_rule` for each rule of the bundle, passing the bundle exactly as returned.
4. `kubeseek_export_rule_bundle` with the bundle exactly as returned, `targets: ["splunk","elastic","sentinel"]` and one output folder for the run (default `siem-rules-<date>`, or the folder the user gave). Never set `overwrite` unless the user confirmed replacing files.
5. Report to the user:
   - where the files are and, per path, the rules (title, level, what they match);
   - the coverage gaps: steps no audit-log rule can see, and the telemetry they need (Falco, Tetragon, network flow logs ...);
   - paths with no rule at all;
   - test results. A positive fixture can fail only because the rule is scoped to this cluster's namespaces; say so when the failed case missed only the scope selection, and name the rules that have no built-in fixture (not tested);
   - that several paths can share the same query (same step), so loading every file gives duplicate alerts;
   - that rules match the namespace, not the identity on the path, so other workloads there can trigger them. Offer tuning patches (`kubeseek_apply_tuning_patch`) instead of hand edits.

A TRUE path means reachable with the collected configuration and permissions, not an attack that happened. The rules are experimental and watch for the behaviour; they confirm nothing.

When many paths are in scope, run the per-path loop in subagents and keep only their summaries.
