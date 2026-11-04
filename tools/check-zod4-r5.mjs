// Local evidence check; no network, credentials, publication or fixture writes.
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';

const base = '45080e12f157b0e25ad3676004473cc4cf2505c2';
const run = promisify(execFile);
const git = async (...args) => (await run('git', args, { encoding: 'utf8' })).stdout;
const readJson = path => JSON.parse(readFileSync(path, 'utf8'));
const pkg = readJson('package.json');
const lock = readJson('package-lock.json');
const zod = Object.entries(lock.packages)
  .filter(([path]) => /(?:^|\/)node_modules\/zod$/.test(path))
  .map(([path, entry]) => ({ path, version: entry.version, resolved: entry.resolved, integrity: entry.integrity }));
const patched = version => {
  const [major, minor, patch] = version.split('.').map(Number);
  return major === 4 && (minor > 6 || (minor === 6 && patch >= 6)) && !version.includes('-');
};
const lockPassed = pkg.version === lock.version && pkg.version === lock.packages[''].version &&
  pkg.dependencies.zod === '4.6.7' && lock.packages[''].dependencies.zod === pkg.dependencies.zod &&
  zod.length === 1 && zod.every(entry => patched(entry.version) && entry.integrity?.startsWith('sha512-'));

const pinned = readJson('test/compatibility/historical-json-sha256.json');
const fixtureFailures = pinned.filter(({ path, sha256 }) => {
  const current = readFileSync(path);
  return createHash('sha256').update(current).digest('hex') !== sha256;
}).map(entry => entry.path);
const fixtureDiff = (await git('diff', '--name-only', base, '--', ...pinned.map(entry => entry.path))).trim();
if (fixtureDiff) fixtureFailures.push(...fixtureDiff.split('\n'));

const files = [...new Set([
  ...(await git('diff', '--name-only', base, '--')).trim().split('\n'),
  ...(await git('ls-files', '--others', '--exclude-standard')).trim().split('\n'),
])].filter(Boolean).sort();
// Focused mechanical scan. No gitleaks binary is assumed or claimed.
const rules = [
  ['private-key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g],
  ['github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g],
  ['aws-access-key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g],
  ['openai-token', /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g],
  ['slack-token', /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g],
  ['credential-assignment', /(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|aws_secret_access_key)["']?\s*[:=]\s*["'][^\s"']{12,}["']/gi],
];
const findings = [];
for (const path of files) {
  const content = readFileSync(path, 'utf8');
  for (const [rule, pattern] of rules) {
    pattern.lastIndex = 0;
    if (pattern.test(content)) findings.push({ path, rule });
  }
}
await git('diff', '--check', base, '--');
const report = {
  baseCommit: base,
  lockfile: { passed: lockPassed, declaredZod: pkg.dependencies.zod, zod,
    scope: 'Mechanical GHSA-mrhx-c7xc-m3w5 version-floor check only; no live High/Critical count inferred.' },
  historicalJson: { checked: pinned.length, failures: fixtureFailures },
  changedFileSecretScan: { scanner: 'six focused mechanical rules in tools/check-zod4-r5.mjs',
    files: files.length, paths: files, findings },
  diffCheck: 'passed',
};
mkdirSync('artifacts', { recursive: true });
writeFileSync('artifacts/security-checks.json', JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));
if (!lockPassed || fixtureFailures.length || findings.length) process.exitCode = 1;
