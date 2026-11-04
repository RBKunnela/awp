#!/usr/bin/env bash
set -uo pipefail
export GIT_DIR="$PWD/.r5-git"
export npm_config_userconfig="$PWD/artifacts/v3/empty-user.npmrc"
export npm_config_globalconfig="$PWD/artifacts/v3/empty-global.npmrc"
export npm_config_cache="$PWD/.r5-git/npm-cache"
export npm_config_fetch_retries=0
export npm_config_fetch_timeout=15000
failed=0

run_gate() {
  local name=$1
  shift
  "$@" 2>&1 | tee "artifacts/v3/$name.log"
  local result=${PIPESTATUS[0]}
  printf '%s\n' "$result" > "artifacts/v3/$name.exit"
  if [ "$result" -ne 0 ]; then failed=1; fi
}

run_gate type-check npm run type-check
run_gate lint npm run lint
run_gate build npm run build
run_gate test npm test
run_gate test-coverage npm run test:coverage
exit "$failed"
