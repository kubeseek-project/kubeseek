# Contributing to KubeSeek

KubeSeek welcomes bug reports, design discussion, documentation improvements,
tests, and code changes in Korean or English. Please use GitHub issues and pull
requests so that proposals, decisions, and responses remain public and
searchable.

## Before opening a change

- Search the [issue tracker](https://github.com/kubeseek-project/kubeseek/issues)
  and existing pull requests first.
- Open an issue before a large or compatibility-breaking change so the scope
  can be agreed before substantial work begins.
- Do not open a public issue for a suspected vulnerability. Follow
  [SECURITY.md](SECURITY.md) instead.

A useful bug report includes the KubeSeek version, operating system and CPU,
Kubernetes version, the command that was run, the expected and actual result,
and a minimal reproduction when one can be shared safely. Remove cluster
names, object names, credentials, and other sensitive data before attaching
reports or snapshots.

## Contribution process

1. Fork the repository and create a focused branch from `main`.
2. Make the smallest coherent change and add or update documentation.
3. Add automated tests for new behavior and for fixed regressions.
4. Run the relevant checks below.
5. Open a pull request and explain the problem, the approach, security impact,
   compatibility impact, and tests performed.
6. Address review and CI feedback. A maintainer merges accepted changes after
   the required checks pass.

By submitting a contribution, you agree that it is licensed under this
repository's [Apache License 2.0](LICENSE).

## Requirements for acceptable changes

- Format Go with `gofmt` and follow ordinary Go naming and error-handling
  conventions. `go vet` must pass for every affected Go module.
- Keep the module boundaries described in
  [docs/development.md](docs/development.md). Only `contracts` and `scenarios`
  are shared import targets; `tools/importcheck.sh` enforces the rule.
- Keep TypeScript type checking, frontend tests, and the production build
  passing. Do not edit generated `dashboard/frontend/src/api/schema.d.ts`
  without also updating its OpenAPI source.
- Preserve the collector's read-only behavior. New Kubernetes API operations
  must remain GET-only unless the project's documented security model and
  user consent flow are deliberately revised.
- Never commit credentials, private cluster data, generated scan results, or
  executable build artifacts.
- Maintain backward compatibility for documented file formats and command-line
  behavior unless the change is explicitly planned as breaking.
- Major new functionality and behavior changes must include automated tests.
  A bug fix should include a regression test when practical.

## Tests and static checks

The root `go.work` contains eight Go modules. Run the checks for every module
you changed; run all of them before a broad change or release.

```sh
bash tools/importcheck.sh
for module in scenarios contracts engine collector recommend cli server mcp; do
  go -C "$module" build ./...
  go -C "$module" vet ./...
  go -C "$module" test -timeout 45m ./...
done
```

The engine includes whole-catalog tests and can take several minutes. The
frontend checks are:

```sh
cd dashboard/frontend
npm ci --no-audit --no-fund
npm test
npm run build
```

The same core checks run in GitHub Actions for every pull request and every
push to `main`. CodeQL performs security-focused static analysis for Go and
JavaScript/TypeScript.

See [docs/development.md](docs/development.md) for component-specific commands,
scenario source-lock maintenance, and architecture details.

## Review expectations

Reviewers check correctness, security boundaries, tests, documentation,
compatibility, and whether the change is narrowly scoped. CI passing is
necessary but does not replace review. A maintainer may ask for a change to be
split when independent concerns would be easier to review separately.

## Releases

Releases use Semantic Versioning and `vMAJOR.MINOR.PATCH` git tags. Each release
must include a human-readable summary of user-visible changes and must identify
any publicly known vulnerability fixed by the release. If none were fixed, the
release notes should say so. The release workflow publishes archives and a
`checksums.txt` file over HTTPS through GitHub Releases.
