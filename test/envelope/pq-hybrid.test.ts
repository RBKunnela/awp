/**
 * Tests for post-quantum HYBRID DSSE envelopes (AWP PQ profile): one Ed25519
 * and one ML-DSA signature over the same PAE, verified with every pinned key.
 *
 * Threats covered:
 *  - signature STRIPPING (downgrade): drop the ML-DSA signature → a verifier that
 *    pinned the ML-DSA key FAILS;
 *  - signature TRANSPLANT: an ML-DSA signature from another envelope → FAILS;
 *  - payload TAMPER → every pinned key fails;
 *  - POLICY: `requireAlgs: ['ml-dsa-87']` refuses classical-only assurance;
 *  - backward compatibility: an Ed25519-only verifier still PASSES a hybrid
 *    envelope (and the report says only "Ed25519" — no PQ claim);
 *  - hostile envelopes: more than MAX_ENVELOPE_SIGNATURES signatures are refused.
 *
 * ML-DSA cases need Node ≥ 24.7 (skipped elsewhere; CI runs Node 24). The
 * committed hybrid sample is checked on EVERY runtime: Ed25519-only passes, and
 * pinning the ML-DSA key on an old runtime FAILS with the runtime named.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  signEnvelope,
  verifyEnvelope,
  createTestSigner,
  signerFromPrivateKey,
  MAX_ENVELOPE_SIGNATURES,
  type DsseEnvelope,
} from '../../src/envelope/index.js';
import { mlDsaSupported } from '../../src/crypto/index.js';
import type { WitnessRecord } from '../../src/schema/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const schemaVectors = join(here, '..', 'schema', 'vectors');
const SAMPLE_DIR = join(here, '..', '..', 'samples', 'pq-hybrid');
const PQ = mlDsaSupported();

const record = (name = 'valid-pay.json'): WitnessRecord =>
  JSON.parse(readFileSync(join(schemaVectors, name), 'utf8')) as WitnessRecord;
const sampleFile = (name: string): string => readFileSync(join(SAMPLE_DIR, name), 'utf8');
const sigLen = (env: DsseEnvelope, i: number): number => Buffer.from(env.signatures[i]!.sig, 'base64').length;
const reasonOf = (r: ReturnType<typeof verifyEnvelope>, name: string): string =>
  r.checks.find((c) => c.name === name)?.reason ?? '';

describe('single Ed25519 key — unchanged behaviour (every runtime)', () => {
  it('keeps the exact pre-PQ report wording', () => {
    const { signer, publicKey } = createTestSigner('k1');
    const env = signEnvelope(record(), signer);
    const r = verifyEnvelope(env, publicKey);
    expect(r.ok).toBe(true);
    expect(reasonOf(r, 'signature')).toBe('Ed25519 signature verified over DSSE PAE');
  });

  it('accepts a list of one key exactly like a single key', () => {
    const { signer, publicKey } = createTestSigner();
    expect(verifyEnvelope(signEnvelope(record(), signer), [publicKey]).ok).toBe(true);
  });

  it('fails with an empty key list', () => {
    const { signer } = createTestSigner();
    const r = verifyEnvelope(signEnvelope(record(), signer), []);
    expect(r.ok).toBe(false);
    expect(reasonOf(r, 'signature')).toMatch(/no public key supplied/);
  });

  it('two Ed25519 keys: both must verify (multi-signer, not PQ)', () => {
    const a = createTestSigner('a');
    const b = createTestSigner('b');
    const env = signEnvelope(record(), [a.signer, b.signer]);
    const r = verifyEnvelope(env, [a.publicKey, b.publicKey]);
    expect(r.ok).toBe(true);
    expect(reasonOf(r, 'signature')).toBe('all 2 pinned keys verified over DSSE PAE: Ed25519 + Ed25519');
    const onlyA = { ...env, signatures: [env.signatures[0]!] };
    expect(verifyEnvelope(onlyA, [a.publicKey, b.publicKey]).ok).toBe(false);
  });

  it('refuses more than MAX_ENVELOPE_SIGNATURES signatures (hostile envelope)', () => {
    const { signer, publicKey } = createTestSigner();
    const env = signEnvelope(record(), signer);
    const bloated = { ...env, signatures: Array.from({ length: MAX_ENVELOPE_SIGNATURES + 1 }, () => env.signatures[0]!) };
    const r = verifyEnvelope(bloated, publicKey);
    expect(r.ok).toBe(false);
    expect(r.checks[0]).toMatchObject({ name: 'envelope-shape', ok: false });
  });

  it('signEnvelope refuses an empty signer list and too many signers', () => {
    const { signer } = createTestSigner();
    expect(() => signEnvelope(record(), [])).toThrow(/at least one signer/);
    expect(() => signEnvelope(record(), Array.from({ length: MAX_ENVELOPE_SIGNATURES + 1 }, () => signer))).toThrow(
      /at most/,
    );
  });

  it('signEnvelope catches a signer whose output does not match its declared alg', () => {
    const { signer } = createTestSigner();
    expect(() => signEnvelope(record(), { ...signer, alg: 'ml-dsa-87' })).toThrow(/ML-DSA-87 signer returned 64 bytes/);
  });

  it('requireAlgs with no key of that algorithm FAILS (policy)', () => {
    const { signer, publicKey } = createTestSigner();
    const r = verifyEnvelope(signEnvelope(record(), signer), publicKey, { requireAlgs: ['ml-dsa-87'] });
    expect(r.ok).toBe(false);
    expect(reasonOf(r, 'signature')).toBe(
      'policy requires an ML-DSA-87 signature but no ML-DSA-87 public key was pinned',
    );
  });
});

describe('committed hybrid sample (every runtime)', () => {
  const receipt = JSON.parse(sampleFile('receipt.json')) as { envelope: DsseEnvelope };
  const edPem = sampleFile('issuer-ed25519.pub.pem');
  const pqPem = sampleFile('issuer-ml-dsa-87.pub.pem');

  it('carries an Ed25519 and an ML-DSA-87 signature', () => {
    expect(receipt.envelope.signatures).toHaveLength(2);
    expect(sigLen(receipt.envelope, 0)).toBe(64);
    expect(sigLen(receipt.envelope, 1)).toBe(4627);
  });

  it('an Ed25519-only verifier still PASSES it, claiming only Ed25519 (backward compatible)', () => {
    const r = verifyEnvelope(receipt.envelope, edPem);
    expect(r.ok).toBe(true);
    expect(reasonOf(r, 'signature')).toBe('Ed25519 signature verified over DSSE PAE');
  });

  it.skipIf(PQ)('pinning the ML-DSA key on a runtime without ML-DSA FAILS, naming the runtime', () => {
    const r = verifyEnvelope(receipt.envelope, [edPem, pqPem]);
    expect(r.ok).toBe(false);
    expect(reasonOf(r, 'signature')).toMatch(/cannot use ML-DSA-87: ML-DSA needs Node\.js >= 24\.7/);
  });

  it.skipIf(!PQ)('pinning both keys PASSES and reports hybrid assurance', () => {
    const r = verifyEnvelope(receipt.envelope, [edPem, pqPem], { requireAlgs: ['ml-dsa-87'] });
    expect(r.ok).toBe(true);
    expect(reasonOf(r, 'signature')).toBe(
      'all 2 pinned keys verified over DSSE PAE: Ed25519 + ML-DSA-87 (hybrid: classical + post-quantum)',
    );
  });
});

describe.skipIf(!PQ)('hybrid Ed25519 + ML-DSA-87 envelopes (native ML-DSA)', () => {
  // Keys are made in beforeAll: a skipped describe still runs its body at collection.
  let ed: ReturnType<typeof createTestSigner>;
  let pq: ReturnType<typeof createTestSigner>;
  beforeAll(() => {
    ed = createTestSigner('issuer-ed25519');
    pq = createTestSigner('issuer-ml-dsa-87', 'ml-dsa-87');
  });
  const hybrid = (): DsseEnvelope => signEnvelope(record(), [ed.signer, pq.signer]);

  it('signs the same PAE twice: 64-byte Ed25519 + 4627-byte ML-DSA-87, keyids kept', () => {
    const env = hybrid();
    expect(env.signatures.map((s) => s.keyid)).toEqual(['issuer-ed25519', 'issuer-ml-dsa-87']);
    expect(sigLen(env, 0)).toBe(64);
    expect(sigLen(env, 1)).toBe(4627);
  });

  it('PASSES with both keys pinned, in either order (happy)', () => {
    const env = hybrid();
    expect(verifyEnvelope(env, [ed.publicKey, pq.publicKey]).ok).toBe(true);
    expect(verifyEnvelope(env, [pq.publicKey, ed.publicKey]).ok).toBe(true);
  });

  it('PASSES with only the ML-DSA key pinned (post-quantum only)', () => {
    const r = verifyEnvelope(hybrid(), pq.publicKey);
    expect(r.ok).toBe(true);
    expect(reasonOf(r, 'signature')).toBe('ML-DSA-87 signature verified over DSSE PAE');
  });

  it('STRIPPED ML-DSA signature FAILS when the ML-DSA key is pinned (downgrade attack)', () => {
    const env = hybrid();
    const stripped = { ...env, signatures: [env.signatures[0]!] };
    const r = verifyEnvelope(stripped, [ed.publicKey, pq.publicKey]);
    expect(r.ok).toBe(false);
    expect(reasonOf(r, 'signature')).toBe(
      'pinned ML-DSA-87 key verified no signature (tampered payload, wrong key, or a stripped signature); verified: Ed25519',
    );
  });

  it('STRIPPED ML-DSA signature still passes an Ed25519-only verifier — unless it requires ML-DSA-87', () => {
    const env = hybrid();
    const stripped = { ...env, signatures: [env.signatures[0]!] };
    expect(verifyEnvelope(stripped, ed.publicKey).ok).toBe(true);
    expect(verifyEnvelope(stripped, ed.publicKey, { requireAlgs: ['ml-dsa-87'] }).ok).toBe(false);
  });

  it('a TRANSPLANTED ML-DSA signature from another envelope FAILS', () => {
    const env = hybrid();
    const other = signEnvelope(record('valid-doc.json'), [ed.signer, pq.signer]);
    const transplanted = { ...env, signatures: [env.signatures[0]!, other.signatures[1]!] };
    expect(verifyEnvelope(transplanted, [ed.publicKey, pq.publicKey]).ok).toBe(false);
  });

  it('a TAMPERED payload fails both keys', () => {
    const env = hybrid();
    const bytes = Buffer.from(env.payload, 'base64');
    bytes[10] = bytes[10]! ^ 0x01;
    const r = verifyEnvelope({ ...env, payload: bytes.toString('base64') }, [ed.publicKey, pq.publicKey]);
    expect(r.ok).toBe(false);
    expect(reasonOf(r, 'signature')).toMatch(/^pinned Ed25519 \+ ML-DSA-87 keys verified no signature/);
  });

  it('a WRONG ML-DSA key FAILS', () => {
    const stranger = createTestSigner(undefined, 'ml-dsa-87');
    expect(verifyEnvelope(hybrid(), [ed.publicKey, stranger.publicKey]).ok).toBe(false);
  });

  it('accepts the ML-DSA key as raw bytes, base64-decoded raw bytes, DER, PEM', () => {
    const env = hybrid();
    const der = pq.publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
    const raw = new Uint8Array(der.subarray(22));
    const pem = pq.publicKey.export({ format: 'pem', type: 'spki' }) as string;
    for (const k of [raw, new Uint8Array(Buffer.from(Buffer.from(raw).toString('base64'), 'base64')), new Uint8Array(der), pem]) {
      expect(verifyEnvelope(env, [ed.publicKey, k]).ok).toBe(true);
    }
  });

  it('signerFromPrivateKey takes an ML-DSA PEM and stamps alg', () => {
    const pem = pq.privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
    const s = signerFromPrivateKey(pem, 'from-pem');
    expect(s.alg).toBe('ml-dsa-87');
    expect(verifyEnvelope(signEnvelope(record(), s), pq.publicKey).ok).toBe(true);
  });

  it.each(['ml-dsa-44', 'ml-dsa-65'] as const)('%s also round-trips (hybrid with Ed25519)', (alg) => {
    const p = createTestSigner(undefined, alg);
    const env = signEnvelope(record(), [ed.signer, p.signer]);
    expect(verifyEnvelope(env, [ed.publicKey, p.publicKey], { requireAlgs: [alg] }).ok).toBe(true);
    expect(verifyEnvelope(env, [ed.publicKey, p.publicKey], { requireAlgs: ['ml-dsa-87'] }).ok).toBe(false);
  });
});
