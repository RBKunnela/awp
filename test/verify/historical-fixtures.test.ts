import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { verify } from '../../src/verify/index.js';
import { verifyNote } from '../../src/log/index.js';

const root = fileURLToPath(new URL('../../', import.meta.url));
const manifest = JSON.parse(readFileSync(join(root, 'test/compatibility/historical-json-sha256.json'), 'utf8')) as
  { path: string; sha256: string }[];

function load(path: string): Record<string, unknown> {
  return JSON.parse(readFileSync(join(root, path), 'utf8')) as Record<string, unknown>;
}

function jsonFiles(path: string): string[] {
  return readdirSync(join(root, path), { withFileTypes: true }).flatMap(entry => {
    const child = `${path}/${entry.name}`;
    return entry.isDirectory() ? jsonFiles(child) : entry.name.endsWith('.json') ? [child] : [];
  });
}

describe('pre-migration JSON bytes pinned at source commit 45080e12', () => {
  it.each(manifest)('$path remains byte-for-byte unchanged', ({ path, sha256 }) => {
    expect(createHash('sha256').update(readFileSync(join(root, path))).digest('hex')).toBe(sha256);
  });
});

const signed = [...jsonFiles('test'), ...jsonFiles('samples')].filter(path => {
  const value = load(path);
  const envelope = value['envelope'] as Record<string, unknown> | undefined;
  return envelope !== undefined && Array.isArray(envelope['signatures']);
});

describe('every historical signed envelope and receipt', () => {
  it('discovers all 12 original envelope/receipt fixtures', () => {
    expect(signed).toHaveLength(12);
    expect(signed.every(path => manifest.some(entry => entry.path === path))).toBe(true);
  });

  it.each(signed)('%s keeps its historical verification verdict', path => {
    const value = load(path);
    const badKey = path.endsWith('wrong-key.json');
    const publicKey = value[badKey ? 'wrong_public_key_pem' : 'public_key_pem'] as string;
    const negative = badKey || path.includes('tampered');
    const report = verify(value, { publicKey });
    expect(report.ok).toBe(!negative);
    if (!negative) expect(report.checks.every(c => c.ok)).toBe(true);
  });

  it('keeps the standalone historical signed checkpoint valid', () => {
    const value = load('test/log/vectors/checkpoint-signed-note.json');
    const result = verifyNote(value['signedNote'] as string, {
      name: value['origin'] as string,
      publicKey: Buffer.from(value['publicKeyHex'] as string, 'hex'),
    });
    expect(result.ok).toBe(true);
  });
});
