// Use npm's supported Arborist/pacote/cacache APIs with cached registry data.
// The probe supplies package names for cache discovery, never lockfile entries.
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';

const require = createRequire(resolve(dirname(process.execPath), '../lib/node_modules/npm/package.json'));
const Arborist = require('@npmcli/arborist');
const cacache = require('cacache');
const cache = resolve('.r5-git/npm-cache');
const probe = JSON.parse(readFileSync(`${process.env.TMPDIR}/awp-dep-probe2/package-lock.json`));
const project = JSON.parse(readFileSync('package.json'));
const names = new Set([...Object.keys(project.dependencies), ...Object.keys(project.devDependencies)]);
for (const [path, entry] of Object.entries(probe.packages)) {
  if (path) names.add(path.split('node_modules/').at(-1));
  for (const name of Object.keys(entry.peerDependencies ?? {})) names.add(name);
}
const entries = await cacache.ls(`${cache}/_cacache`);
const packumentCache = new Map();
const provenance = [];
for (const [key, info] of Object.entries(entries)) {
  const prefix = 'make-fetch-happen:request-cache:';
  if (!key.startsWith(prefix)) continue;
  const url = key.slice(prefix.length);
  if (!url.startsWith('https://registry.npmjs.org/') || url.includes('/-/')) continue;
  const name = decodeURIComponent(url.slice('https://registry.npmjs.org/'.length));
  if (!names.has(name)) continue;
  const { data } = await cacache.get(`${cache}/_cacache`, key);
  const packument = JSON.parse(data);
  if (!packument.versions || !packument['dist-tags']) continue;
  packumentCache.set(`full:${url}`, packument);
  packumentCache.set(`corgi:${url}`, packument);
  provenance.push({ name, cacheIntegrity: info.integrity, bytes: data.length });
}
console.log(`Loaded ${provenance.length} integrity-checked registry packuments`);
const arb = new Arborist({ path: process.cwd(), cache: `${cache}/_cacache`, offline: true,
  audit: false, ignoreScripts: true, packageLockOnly: true, packumentCache });
await arb.reify();
writeFileSync('artifacts/v3/lock-cache-provenance.json', JSON.stringify({
  method: 'Arborist.reify from project package.json; integrity-checked cached packuments through pacote packumentCache Map',
  copiedProbeLockEntries: 0, registryPackuments: provenance,
}, null, 2) + '\n');
console.log('Generated project package-lock.json');
