#!/usr/bin/env bash
set -euo pipefail
export npm_config_userconfig="$PWD/artifacts/v3/empty-user.npmrc"
export npm_config_globalconfig="$PWD/artifacts/v3/empty-global.npmrc"
export npm_config_cache="$PWD/.r5-git/npm-cache"

mkdir -p .r5-git/v3-pack-repeat
cp artifacts/agent-witness-protocol-0.3.0.tgz .r5-git/v3-before/agent-witness-protocol-0.3.0.tgz
mv dist .r5-git/v3-before/dist
npm run build 2>&1 | tee artifacts/v3/package-build-first.log
npm pack --ignore-scripts --json --pack-destination artifacts > artifacts/v3/npm-pack-first.json
mv dist .r5-git/v3-pack-repeat/dist-first
npm run build 2>&1 | tee artifacts/v3/package-build-second.log
npm pack --ignore-scripts --json --pack-destination .r5-git/v3-pack-repeat > artifacts/v3/npm-pack-second.json
cmp artifacts/agent-witness-protocol-0.3.0.tgz .r5-git/v3-pack-repeat/agent-witness-protocol-0.3.0.tgz
sha256sum artifacts/agent-witness-protocol-0.3.0.tgz | tee artifacts/v3/tarball.sha256
