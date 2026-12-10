#!/usr/bin/env bash
# 모듈 간 import 규칙 검사: 각 워크스페이스 모듈은 ALLOW 에 적힌 내부 모듈만 import 한다.
# 모듈은 go.work 의 디렉터리로 식별한다.
set -euo pipefail
cd "$(dirname "$0")/.."

declare -A ALLOW=(
  [scenarios]=""
  [contracts]=""
  [engine]="contracts scenarios"
  [collector]="contracts"
  [recommend]="contracts scenarios"
  [cli]="contracts"
  [server]="contracts"
  [mcp]="contracts scenarios"
)

if ! grep -Eq '^[[:space:]]*use[[:space:]]|^[[:space:]]*\./' <(sed 's#//.*##' go.work); then
  echo "importcheck: go.work 에 모듈이 없어 건너뜀"
  exit 0
fi

root="$(pwd)"
mods="$(go list -m -f '{{.Dir}} {{.Path}}')"   # 실패하면 set -e 로 즉시 중단
declare -A PATH2DIR=()
while read -r dir path; do
  [[ -z "$dir" ]] && continue
  rel="${dir#"$root"/}"
  PATH2DIR["$path"]="$rel"
done <<<"$mods"
if (( ${#PATH2DIR[@]} == 0 )); then echo "FAIL: go.work 에 use 가 있는데 모듈을 찾지 못함"; exit 1; fi

fail=0
for path in "${!PATH2DIR[@]}"; do
  rel="${PATH2DIR[$path]}"
  allowed="${ALLOW[$rel]-__unknown__}"
  if [[ "$allowed" == "__unknown__" ]]; then
    echo "FAIL $rel: ALLOW 표에 없는 모듈 (tools/importcheck.sh 와 docs/development.md 를 함께 갱신)"; fail=1; continue
  fi
  if ! deps="$(cd "$rel" && go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./...)"; then
    echo "FAIL $rel: go list 실패"; fail=1; continue
  fi
  while read -r imp; do
    [[ -z "$imp" ]] && continue
    best=""
    for p in "${!PATH2DIR[@]}"; do
      if [[ "$imp" == "$p" || "$imp" == "$p"/* ]] && (( ${#p} > ${#best} )); then best="$p"; fi
    done
    [[ -z "$best" || "$best" == "$path" ]] && continue
    target="${PATH2DIR[$best]}"
    if [[ " $allowed " != *" $target "* ]]; then
      echo "FAIL $rel -> $target ($imp): 허용되지 않은 내부 import"; fail=1
    fi
  done <<<"$deps"
done

if (( fail )); then exit 1; fi
echo "importcheck: OK (${#PATH2DIR[@]} modules)"
