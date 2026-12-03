/**
 * Tests for post-quantum HYBRID C2SP signed-note checkpoints (AWP PQ profile):
 * one Ed25519 line (C2SP type 0x01) and one ML-DSA line (C2SP 0xFF + AWP type
 * id) over the same note text, under the same key name.
 *
 * Covers the AWP ML-DSA key-ID derivation byte-for-byte, hybrid sign/verify,
 * stripping and corrupting the ML-DSA line, C2SP's "ignore unknown keys" rule
 * for Ed25519-only verifiers, and the signature-line cap. ML-DSA cases need
 * Node ≥ 24.7; the committed sample is checked on every runtime.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  merkleTreeHash,
  encodeCheckpoint,
  keyId,
  noteSignatureType,
  signNote,
  addSignature,
  splitNote,
  verifyNote,
  createTestNoteSigner,
  AWP_NOTE_SIGTYPE_PREFIX,
  MAX_NOTE_SIGNATURES,
} from '../../src/log/index.js';
import { mlDsaSupported } from '../../src/crypto/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const SAMPLE_DIR = join(here, '..', '..', 'samples', 'pq-hybrid');
const PQ = mlDsaSupported();
const ORIGIN = 'awp.example/pq-log';
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const body = (): string =>
  encodeCheckpoint({ origin: ORIGIN, size: 3, root: merkleTreeHash([enc('a'), enc('b'), enc('c')]) });
const reasonOf = (r: ReturnType<typeof verifyNote>, name: string): string =>
  r.checks.find((c) => c.name === name)?.reason ?? '';

describe('signature type + key ID (every runtime)', () => {
  it('Ed25519 keeps the C2SP 0x01 type byte', () => {
    expect([...noteSignatureType('ed25519')]).toEqual([0x01]);
  });

  it('ML-DSA uses 0xFF followed by the AWP type id', () => {
    const t = noteSignatureType('ml-dsa-87');
    expect(t[0]).toBe(0xff);
    expect(Buffer.from(t.subarray(1)).toString('utf8')).toBe(`${AWP_NOTE_SIGTYPE_PREFIX}ml-dsa-87`);
    expect(AWP_NOTE_SIGTYPE_PREFIX).toBe('https://awp.paybotfin.com/signed-note/v1/');
  });

  it('ML-DSA-87 key ID = SHA-256(name || 0x0A || 0xFF || type id || raw pubkey)[:4]', () => {
    const pub = new Uint8Array(2592).fill(7); // any 2592 bytes: key IDs need no key parsing
    const expected = createHash('sha256')
      .update(Buffer.from(ORIGIN, 'utf8'))
      .update(Uint8Array.of(0x0a, 0xff))
      .update(Buffer.from('https://awp.paybotfin.com/signed-note/v1/ml-dsa-87', 'utf8'))
      .update(pub)
      .digest()
      .subarray(0, 4);
    expect(Buffer.from(keyId(ORIGIN, pub)).equals(expected)).toBe(true);
    expect(Buffer.from(keyId(ORIGIN, pub, 'ml-dsa-87')).equals(expected)).toBe(true);
  });

  it('rejects a declared alg that disagrees with the key length', () => {
    expect(() => keyId(ORIGIN, new Uint8Array(32), 'ml-dsa-87')).toThrow(RangeError);
    expect(() => keyId(ORIGIN, new Uint8Array(2592), 'ed25519')).toThrow(RangeError);
  });

  it('splitNote refuses more than MAX_NOTE_SIGNATURES lines', () => {
    const { signer } = createTestNoteSigner(ORIGIN);
    const note = signNote(body(), signer);
    const line = note.slice(note.indexOf('\n\n') + 2);
    const bloated = body() + '\n' + line.repeat(MAX_NOTE_SIGNATURES + 1);
    const r = splitNote(bloated);
    expect(r.ok).toBe(false);
  });

  it('producers respect MAX_NOTE_SIGNATURES: signNote and addSignature', () => {
    const { signer, verifier } = createTestNoteSigner(ORIGIN);
    const max = Array.from({ length: MAX_NOTE_SIGNATURES }, () => signer);
    const full = signNote(body(), max);
    expect(verifyNote(full, verifier).ok).toBe(true);
    expect(() => signNote(body(), [...max, signer])).toThrow(/at most 100 signers/);
    expect(() => addSignature(full, signer)).toThrow(/already has 100 signature lines/);
    const almost = signNote(body(), max.slice(1));
    const split = splitNote(addSignature(almost, signer));
    expect(split.ok && split.signatures.length).toBe(MAX_NOTE_SIGNATURES);
  });

  it('signNote with several Ed25519 signers emits one line each; all must verify', () => {
    const a = createTestNoteSigner(ORIGIN);
    const b = createTestNoteSigner('awp.example/witness');
    const note = signNote(body(), [a.signer, b.signer]);
    const split = splitNote(note);
    expect(split.ok && split.signatures.length).toBe(2);
    expect(verifyNote(note, [a.verifier, b.verifier]).ok).toBe(true);
    expect(() => signNote(body(), [])).toThrow(/at least one signer/);
  });
});

describe('committed hybrid sample checkpoint (every runtime)', () => {
  const receipt = JSON.parse(readFileSync(join(SAMPLE_DIR, 'receipt.json'), 'utf8')) as {
    checkpoint: { note: string; keyName: string; publicKeyB64: string };
  };
  const edPub = new Uint8Array(Buffer.from(readFileSync(join(SAMPLE_DIR, 'log-ed25519.pub.b64'), 'utf8').trim(), 'base64'));

  it('has two signature lines under one key name', () => {
    const split = splitNote(receipt.checkpoint.note);
    expect(split.ok).toBe(true);
    if (!split.ok) return;
    expect(split.signatures.map((s) => s.name)).toEqual([receipt.checkpoint.keyName, receipt.checkpoint.keyName]);
    expect(split.signatures.map((s) => s.signature.length)).toEqual([64, 4627]);
  });

  it('an Ed25519-only verifier ignores the ML-DSA line (C2SP unknown-key rule) and PASSES', () => {
    const r = verifyNote(receipt.checkpoint.note, { name: receipt.checkpoint.keyName, publicKey: edPub });
    expect(r.ok).toBe(true);
    expect(reasonOf(r, 'signature')).toBe('Ed25519 signature verified over the note text');
  });
});

describe.skipIf(!PQ)('hybrid Ed25519 + ML-DSA-87 notes (native ML-DSA)', () => {
  // Keys are made in beforeAll: a skipped describe still runs its body at collection.
  let ed: ReturnType<typeof createTestNoteSigner>;
  let pq: ReturnType<typeof createTestNoteSigner>;
  beforeAll(() => {
    ed = createTestNoteSigner(ORIGIN);
    pq = createTestNoteSigner(ORIGIN, 'ml-dsa-87');
  });
  const hybrid = (): string => signNote(body(), [ed.signer, pq.signer]);

  it('PASSES with both verifiers and reports hybrid assurance', () => {
    const r = verifyNote(hybrid(), [ed.verifier, pq.verifier]);
    expect(r.ok).toBe(true);
    expect(reasonOf(r, 'key-id')).toBe(`signature lines for "${ORIGIN}" match the expected key IDs (Ed25519 + ML-DSA-87)`);
    expect(reasonOf(r, 'signature')).toBe(
      'all 2 pinned keys verified over the note text: Ed25519 + ML-DSA-87 (hybrid: classical + post-quantum)',
    );
  });

  it('PASSES with only the ML-DSA verifier (alg inferred from the key length)', () => {
    const r = verifyNote(hybrid(), { name: ORIGIN, publicKey: pq.publicKey });
    expect(r.ok).toBe(true);
    expect(reasonOf(r, 'signature')).toBe('ML-DSA-87 signature verified over the note text');
  });

  it('STRIPPED ML-DSA line FAILS key-id when the ML-DSA key is pinned', () => {
    const note = hybrid();
    const lines = note.split('\n');
    const stripped = lines.filter((_, i) => i !== lines.length - 2).join('\n'); // drop the 2nd signature line
    const r = verifyNote(stripped, [ed.verifier, pq.verifier]);
    expect(r.ok).toBe(false);
    expect(reasonOf(r, 'key-id')).toBe(`no signature line matches name "${ORIGIN}" with the expected key ID (ML-DSA-87 key)`);
  });

  it('a CORRUPTED ML-DSA signature FAILS signature', () => {
    const note = hybrid();
    const lines = note.split('\n');
    const i = lines.length - 2;
    const parts = lines[i]!.split(' ');
    const blob = Buffer.from(parts[parts.length - 1]!, 'base64');
    blob[100] = blob[100]! ^ 0xff;
    parts[parts.length - 1] = blob.toString('base64');
    lines[i] = parts.join(' ');
    const r = verifyNote(lines.join('\n'), [ed.verifier, pq.verifier]);
    expect(r.ok).toBe(false);
    expect(reasonOf(r, 'signature')).toBe(
      'ML-DSA-87 signature did not verify over the note text (tampered checkpoint or wrong key)',
    );
  });

  it('a TAMPERED checkpoint body fails', () => {
    const note = hybrid().replace(`${ORIGIN}\n3\n`, `${ORIGIN}\n4\n`);
    expect(verifyNote(note, [ed.verifier, pq.verifier]).ok).toBe(false);
    expect(verifyNote(note, pq.verifier).ok).toBe(false);
  });

  it('signatureLine catches an ML-DSA signer returning the wrong length', () => {
    expect(() => signNote(body(), { ...pq.signer, sign: () => new Uint8Array(64) })).toThrow(
      /ML-DSA-87 signature must be 4627 bytes \(got 64\)/,
    );
  });
});
