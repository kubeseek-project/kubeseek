# Security policy

## Supported versions

Security fixes are made on `main` and released in the newest supported release
line. Users should upgrade to the latest release. Older releases may not
receive a backport unless the maintainers explicitly announce one.

## Reporting a vulnerability

Do not disclose a suspected vulnerability in a public issue, pull request, or
discussion. Use GitHub's
[private vulnerability reporting form](https://github.com/kubeseek-project/kubeseek/security/advisories/new)
instead. The form creates a private security advisory visible only to the
reporter and repository maintainers.

Include, when available:

- the affected version or commit;
- the affected component and deployment mode;
- reproduction steps or a minimal proof of concept;
- the security impact and likely attack prerequisites;
- suggested mitigations; and
- whether the issue has been disclosed anywhere else.

Remove real credentials, kubeconfig data, cluster snapshots, customer data,
and other secrets. A synthetic reproducer is preferred.

The maintainers will acknowledge a report within 14 calendar days. They will
then validate the report, agree on a disclosure plan with the reporter where
practical, prepare a fix and regression test, and publish an advisory and
release when the issue is confirmed. Remediation time depends on severity and
complexity; critical issues are prioritized for the fastest safe release.

If the report is not a vulnerability, the maintainers may ask the reporter to
open a public issue after sensitive details have been removed.

## Scope and security assumptions

KubeSeek is intended to read Kubernetes configuration and evaluate it offline.
The collector sends GET requests only, does not collect Secret values,
ConfigMap data, or Pod logs, and writes collected documents with restrictive
file permissions. Reports can still contain cluster object names and
configuration, so they should be shared only with people authorized to view
that cluster.

Certificate verification is enabled by default and TLS 1.2 or newer is
required for Kubernetes API connections. The explicit `--allow-insecure-tls`
override weakens server authentication and should be limited to controlled
test environments. Plain HTTP is accepted only for a loopback API endpoint.

See the [README security notes](README.md#클러스터를-읽기만-합니다) and
[collector implementation](collector/internal/kubeapi/client.go) for the
enforced transport and credential-handling behavior.
