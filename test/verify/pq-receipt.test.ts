/**
 * End-to-end tests for post-quantum HYBRID receipts through `verify()` and the
 * `awp verify` CLI, using the committed sample in samples/pq-hybrid/ (hybrid
 * envelope + hybrid checkpoint + inclusion proof + OTS anchor).
 *
 * Every runtime: Ed25519-only pinning PASSES (backward compatible) and
 * `--require-alg ml-dsa-87` without an ML-DSA key FAILS. Node ≥ 24.7: pinning
 * all four keys PASSES with ML-DSA-87 required; stripping either ML-DSA
 * signature FAILS. Older Node: pinning an ML-DSA key FAILS with the runtime
 * requirement named (never a silent pass).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { verify, type VerifyReport } from '../../src/verify/index.js';
import { run, parseArgs, USAGE, type CliIo } from '../../src/cli/awp.js';
import { mlDsaSupported } from '../../src/crypto/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const DIR = join(here, '..', '..', 'samples', 'pq-hybrid');
const RECEIPT = join(DIR, 'receipt.json');
const ISSUER_ED = join(DIR, 'issuer-ed25519.pub.pem');
const ISSUER_PQ = join(DIR, 'issuer-ml-dsa-87.pub.pem');
const LOG_ED = join(DIR, 'log-ed25519.pub.b64');
const LOG_PQ = join(DIR, 'log-ml-dsa-87.pub.pem');
const PQ = mlDsaSupported();

const read = (p: string): string => readFileSync(p, 'utf8');
const receipt = (): Record<string, unknown> => JSON.parse(read(RECEIPT)) as Record<string, unknown>;
const logEdRaw = (): Uint8Array => new Uint8Array(Buffer.from(read(LOG_ED).trim(), 'base64'));
const check = (r: VerifyReport, name: string) => r.checks.find((c) => c.name === name)!;

function capturingIo(files: Record<string, string> = {}): CliIo & { stdout: string[]; stderr: string[] } {
  const stdout: string[] = [];
  const stderr: string[] = [];
  return {
    readFile: (p: string) => (p in files ? files[p]! : readFileSync(p, 'utf8')),
    out: (l: string) => stdout.push(l),
    err: (l: string) => stderr.push(l),
    stdout,
    stderr,
  };
}

/** Remove the ML-DSA signature from the envelope. */
function stripEnvelopePq(r: Record<string, unknown>): Record<string, unknown> {
  const env = r['envelope'] as { signatures: unknown[] };
  return { ...r, envelope: { ...env, signatures: [env.signatures[0]] } };
}

/** Remove the ML-DSA line from the checkpoint note. */
function stripCheckpointPq(r: Record<string, unknown>): Record<string, unknown> {
  const cp = r['checkpoint'] as { note: string };
  const lines = cp.note.split('\n');
  return { ...r, checkpoint: { ...cp, note: lines.filter((_, i) => i !== lines.length - 2).join('\n') } };
}

describe('verify() — hybrid sample, every runtime', () => {
  it('Ed25519-only pinning PASSES end to end (backward compatible)', () => {
    const r = verify(receipt(), { publicKey: read(ISSUER_ED), pinnedLogKey: logEdRaw() });
    expect(r.ok).toBe(true);
    expect(check(r, 'signature').reason).toBe('Ed25519 signature verified over DSSE PAE');
  });

  it('requireAlgs ml-dsa-87 with only Ed25519 keys FAILS (policy)', () => {
    const r = verify(receipt(), { publicKey: read(ISSUER_ED), pinnedLogKey: logEdRaw(), requireAlgs: ['ml-dsa-87'] });
    expect(r.ok).toBe(false);
    expect(check(r, 'signature').ok).toBe(false);
  });

  it('a pinned log key list must contain the embedded primary log key', () => {
    const r = verify(receipt(), { publicKey: read(ISSUER_ED), pinnedLogKey: [new Uint8Array(32).fill(1)] });
    expect(check(r, 'checkpoint').ok).toBe(false);
    expect(check(r, 'checkpoint').reason).toMatch(/does not match the pinned log key/);
  });

  it.skipIf(PQ)('pinning ML-DSA keys on a runtime without ML-DSA FAILS, naming the runtime', () => {
    const r = verify(receipt(), {
      publicKey: [read(ISSUER_ED), read(ISSUER_PQ)],
      pinnedLogKey: [logEdRaw(), read(LOG_PQ)],
    });
    expect(r.ok).toBe(false);
    expect(check(r, 'signature').reason).toMatch(/ML-DSA needs Node\.js >= 24\.7/);
  });
});

describe.skipIf(!PQ)('verify() — hybrid sample with native ML-DSA', () => {
  const allKeys = () => ({
    publicKey: [read(ISSUER_ED), read(ISSUER_PQ)],
    pinnedLogKey: [logEdRaw(), read(LOG_PQ)],
    requireAlgs: ['ml-dsa-87'] as const,
  });

  it('all four keys + requireAlgs ml-dsa-87 PASSES', () => {
    const r = verify(receipt(), allKeys());
    expect(r.ok).toBe(true);
    expect(check(r, 'signature').reason).toMatch(/Ed25519 \+ ML-DSA-87 \(hybrid: classical \+ post-quantum\)/);
    expect(check(r, 'checkpoint').reason).toMatch(/\(signed by Ed25519 \+ ML-DSA-87\)$/);
  });

  it('envelope ML-DSA signature stripped → signature FAILS', () => {
    const r = verify(stripEnvelopePq(receipt()), allKeys());
    expect(r.ok).toBe(false);
    expect(check(r, 'signature').reason).toMatch(/stripped signature/);
  });

  it('checkpoint ML-DSA line stripped → checkpoint FAILS', () => {
    const r = verify(stripCheckpointPq(receipt()), allKeys());
    expect(r.ok).toBe(false);
    expect(check(r, 'signature').ok).toBe(true);
    expect(check(r, 'checkpoint').reason).toMatch(/key-id.*ML-DSA-87 key/);
  });

  it('only the ML-DSA log key pinned → checkpoint FAILS (the block names the Ed25519 log key)', () => {
    const r = verify(receipt(), { ...allKeys(), pinnedLogKey: read(LOG_PQ) });
    expect(r.ok).toBe(false);
    expect(check(r, 'signature').ok).toBe(true);
    expect(check(r, 'checkpoint').reason).toMatch(/does not match the pinned log key/);
  });

  it('ML-DSA envelope key pinned but no ML-DSA LOG key → requireAlgs fails the checkpoint', () => {
    const r = verify(receipt(), { ...allKeys(), pinnedLogKey: logEdRaw() });
    expect(r.ok).toBe(false);
    expect(check(r, 'checkpoint').reason).toBe(
      'policy requires an ML-DSA-87 checkpoint signature but no ML-DSA-87 log key is pinned',
    );
  });
});

describe('awp verify CLI — repeatable keys and --require-alg', () => {
  it('parseArgs collects repeated --pubkey / --log-pubkey / --require-alg in order', () => {
    const p = parseArgs([
      'r.json', '--pubkey', 'a', '--pubkey', 'b', '--log-pubkey', 'c', '--log-pubkey', 'd',
      '--require-alg', 'ml-dsa-87', '--require-alg', 'ed25519',
    ]);
    expect(p.pubkey).toBe('a');
    expect(p.pubkeys).toEqual(['a', 'b']);
    expect(p.logPubkey).toBe('c');
    expect(p.logPubkeys).toEqual(['c', 'd']);
    expect(p.requireAlgs).toEqual(['ml-dsa-87', 'ed25519']);
  });

  it.each([
    [['--require-alg'], /--require-alg needs a value/],
    [['--pubkey', ISSUER_ED, '--pubkey'], /--pubkey needs a value/],
    [['--pubkey', ISSUER_ED, '--log-pubkey'], /--log-pubkey needs a value/],
    [['--pubkey', ISSUER_ED, '--require-alg', '--json'], /--require-alg needs a value/],
  ])('a value flag with no operand is a usage error (exit 2), not a dropped option: %j', (extra, msg) => {
    const io = capturingIo();
    expect(run(['verify', RECEIPT, ...(extra as string[])], io)).toBe(2);
    expect(io.stderr.join('\n')).toMatch(msg as RegExp);
  });

  it('parseArgs records the error and still sees the flag that followed', () => {
    const p = parseArgs(['r.json', '--require-alg', '--json']);
    expect(p.errors).toEqual(['--require-alg needs a value']);
    expect(p.requireAlgs).toEqual([]);
    expect(p.json).toBe(true);
  });

  it('accepts an inline PEM as a --pubkey value (it starts with dashes but is not a flag)', () => {
    const io = capturingIo();
    expect(run(['verify', RECEIPT, '--pubkey', read(ISSUER_ED), '--log-pubkey', LOG_ED], io)).toBe(0);
  });

  it('usage documents the post-quantum flags', () => {
    expect(USAGE).toMatch(/--require-alg/);
    expect(USAGE).toMatch(/REPEATABLE/);
    expect(USAGE).toMatch(/ML-DSA needs Node\.js >= 24\.7/);
  });

  it('an unknown --require-alg is a usage error (exit 2)', () => {
    const io = capturingIo();
    expect(run(['verify', RECEIPT, '--pubkey', ISSUER_ED, '--require-alg', 'rsa'], io)).toBe(2);
    expect(io.stderr.join('\n')).toMatch(/unknown --require-alg "rsa"/);
  });

  it('Ed25519-only keys PASS (exit 0) on every runtime', () => {
    const io = capturingIo();
    expect(run(['verify', RECEIPT, '--pubkey', ISSUER_ED, '--log-pubkey', LOG_ED], io)).toBe(0);
  });

  it('--require-alg ml-dsa-87 without an ML-DSA key FAILS (exit 1)', () => {
    const io = capturingIo();
    expect(run(['verify', RECEIPT, '--pubkey', ISSUER_ED, '--log-pubkey', LOG_ED, '--require-alg', 'ml-dsa-87'], io)).toBe(1);
  });

  const fullArgs = [
    '--pubkey', ISSUER_ED, '--pubkey', ISSUER_PQ,
    '--log-pubkey', LOG_ED, '--log-pubkey', LOG_PQ,
    '--require-alg', 'ml-dsa-87',
  ];

  it.skipIf(!PQ)('all four keys + --require-alg ml-dsa-87 PASS (exit 0)', () => {
    const io = capturingIo();
    expect(run(['verify', RECEIPT, ...fullArgs], io)).toBe(0);
    expect(io.stdout.join('\n')).toMatch(/hybrid: classical \+ post-quantum/);
  });

  it.skipIf(!PQ)('a stripped ML-DSA envelope signature FAILS (exit 1)', () => {
    const stripped = 'stripped.json';
    const io = capturingIo({ [stripped]: JSON.stringify(stripEnvelopePq(receipt())) });
    expect(run(['verify', stripped, ...fullArgs], io)).toBe(1);
  });

  it.skipIf(PQ)('ML-DSA keys on a runtime without ML-DSA FAIL (exit 1), not pass', () => {
    const io = capturingIo();
    expect(run(['verify', RECEIPT, ...fullArgs], io)).toBe(1);
    expect(io.stdout.join('\n')).toMatch(/ML-DSA needs Node\.js >= 24\.7/);
  });
});
