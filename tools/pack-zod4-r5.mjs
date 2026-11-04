// Run after the normal build and source commit. npm creates both archives.
import { createHash } from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { gunzipSync } from 'node:zlib';

const run = promisify(execFile);
const sourceCommit = (await run('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' })).stdout.trim();
const sourceDirty = (await run('git', ['diff', '--name-only', 'HEAD', '--',
  'src', 'package.json', 'package-lock.json', 'bin', 'samples', 'LICENSE', 'NOTICE', 'README.md', 'SECURITY.md', 'CHANGELOG.md'],
{ encoding: 'utf8' })).stdout.trim();
if (sourceDirty) throw new Error('Commit package source before packing');
const destination = resolve('artifacts');
mkdirSync(destination, { recursive: true });
const repeatDir = mkdtempSync(join(destination, '.repeat-pack-'));
const pack = async path => {
  const metadataPath = join(path, 'npm-pack.json');
  const output = openSync(metadataPath, 'w');
  try {
    const child = spawn('npm', ['pack', '--ignore-scripts', '--json', '--pack-destination', path,
      '--cache', '/tmp/awp-zod4-npm-cache'], { stdio: ['ignore', output, 'pipe'] });
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    await new Promise((resolve, reject) => {
      child.on('error', reject);
      child.on('close', code => code === 0 ? resolve() : reject(new Error(`npm pack exited ${code}: ${stderr}`)));
    });
  } finally {
    closeSync(output);
  }
  return JSON.parse(readFileSync(metadataPath, 'utf8'))[0];
};
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
try {
  await run('npm', ['run', 'build']);
  const first = await pack(destination);
  await run('npm', ['run', 'build']);
  const second = await pack(repeatDir);
  const path = join(destination, first.filename);
  const bytes = readFileSync(path);
  const digest = sha256(bytes);
  if (digest !== sha256(readFileSync(join(repeatDir, second.filename)))) throw new Error('npm pack is not reproducible');
  const paths = first.files.map(file => file.path);
  for (const required of ['dist/index.js', 'dist/index.d.ts', 'dist/schema/limits.js',
    'dist/schema/witness-record.d.ts', 'src/schema/witness-record.schema.json', 'LICENSE', 'NOTICE', 'SECURITY.md', 'CHANGELOG.md']) {
    if (!paths.includes(required)) throw new Error(`Missing package entry: ${required}`);
  }
  const unexpected = paths.filter(path => !/^(dist\/|bin\/|samples\/|src\/schema\/witness-record\.schema\.json$|(?:package\.json|README\.md|LICENSE|NOTICE|SECURITY\.md|CHANGELOG\.md)$)/.test(path));
  if (unexpected.length) throw new Error(`Unexpected package entries: ${unexpected.join(', ')}`);
  const forbidden = paths.filter(path => /(?:^|\/)(?:node_modules|test|coverage|artifacts|\.cache|\.git|\.env)(?:\/|$)|(?:^|\/)\.env(?:\.|$)|private.?key|\.pem$|\.log$/.test(path));
  if (forbidden.length) throw new Error(`Forbidden package entries: ${forbidden.join(', ')}`);
  if (/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/.test(gunzipSync(bytes).toString('utf8'))) {
    throw new Error('Private key material found in package');
  }
  const declaration = readFileSync('dist/schema/witness-record.d.ts', 'utf8');
  if (/ZodEffects|ZodTypeDef|zod\/v3/.test(declaration) || !declaration.includes('z.ZodObject')) {
    throw new Error('Unexpected public Zod declaration surface');
  }
  const report = { sourceCommit, package: `${first.name}@${first.version}`, path, sha256: digest,
    deterministic: { builds: 2, packs: 2, identicalBytes: true }, size: first.size, unpackedSize: first.unpackedSize,
    entryCount: first.entryCount, npmIntegrity: first.integrity, files: first.files,
    checks: { requiredEntries: 'passed', contentAllowlist: 'passed', privateKeyScan: 'passed', publicZod4Declarations: 'passed' } };
  writeFileSync(join(destination, 'package-manifest.json'), JSON.stringify(report, null, 2) + '\n');
  writeFileSync(join(destination, 'SHA256SUMS'), `${digest}  ${first.filename}\n`);
  console.log(JSON.stringify({ sourceCommit, path, sha256: digest, entryCount: first.entryCount }, null, 2));
} finally {
  rmSync(repeatDir, { recursive: true, force: true });
}
