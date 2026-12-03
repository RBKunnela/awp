/**
 * Tests for the signature-algorithm registry and key resolution (crypto/keys):
 * Ed25519 + ML-DSA-44/65/87 (FIPS 204), algorithm inference from raw key
 * lengths, rejection of every other key type, and the FAIL-CLOSED behaviour on a
 * Node.js runtime without native ML-DSA.
 *
 * ML-DSA cases run only where the runtime supports ML-DSA (Node ≥ 24.7 /
 * OpenSSL ≥ 3.5); the runtime-refusal cases run only where it does not. CI runs
 * both runtimes, so both branches are exercised.
 */
import { describe, it, expect } from 'vitest';
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  ALG_INFO,
  SIGNATURE_ALGS,
  UnsupportedRuntimeError,
  algForRawPublicKey,
  algForSpki,
  generateTestKeyPair,
  isSignatureAlg,
  mlDsaSupported,
  rawToSpki,
  resolvePublicKeyInput,
  verifySignature,
} from '../../src/crypto/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const SAMPLE_DIR = join(here, '..', '..', 'samples', 'pq-hybrid');
const ML_DSA_PEM = readFileSync(join(SAMPLE_DIR, 'issuer-ml-dsa-87.pub.pem'), 'utf8');
const PQ = mlDsaSupported();
const ML_DSA_ALGS = ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'] as const;

describe('algorithm registry', () => {
  it('lists Ed25519 and the three FIPS 204 parameter sets, nothing else', () => {
    expect([...SIGNATURE_ALGS]).toEqual(['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']);
    expect(ALG_INFO['ml-dsa-87']).toMatchObject({ rawPublicKeyLength: 2592, signatureLength: 4627, postQuantum: true });
    expect(ALG_INFO.ed25519).toMatchObject({ rawPublicKeyLength: 32, signatureLength: 64, postQuantum: false });
  });

  it('isSignatureAlg accepts only registry ids', () => {
    expect(isSignatureAlg('ml-dsa-87')).toBe(true);
    expect(isSignatureAlg('ML-DSA-87')).toBe(false);
    expect(isSignatureAlg('rsa')).toBe(false);
    expect(isSignatureAlg(undefined)).toBe(false);
  });

  it('infers the algorithm of a raw key from its length (edge)', () => {
    expect(algForRawPublicKey(new Uint8Array(32))).toBe('ed25519');
    expect(algForRawPublicKey(new Uint8Array(1312))).toBe('ml-dsa-44');
    expect(algForRawPublicKey(new Uint8Array(1952))).toBe('ml-dsa-65');
    expect(algForRawPublicKey(new Uint8Array(2592))).toBe('ml-dsa-87');
    expect(algForRawPublicKey(new Uint8Array(33))).toBeUndefined();
  });

  it('rawToSpki refuses a raw key of the wrong length', () => {
    expect(() => rawToSpki('ml-dsa-87', new Uint8Array(32))).toThrow(RangeError);
  });
});

describe('resolvePublicKeyInput — Ed25519 (every runtime)', () => {
  const { publicKey } = generateKeyPairSync('ed25519');
  const raw = new Uint8Array((publicKey.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32));

  it('resolves KeyObject, raw bytes, DER SPKI and PEM to the same raw key', () => {
    const pem = publicKey.export({ format: 'pem', type: 'spki' }) as string;
    const der = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }) as Buffer);
    for (const input of [publicKey, raw, der, pem]) {
      const r = resolvePublicKeyInput(input);
      expect(r.alg).toBe('ed25519');
      expect(Buffer.from(r.raw).equals(Buffer.from(raw))).toBe(true);
    }
  });

  it('resolves a PRIVATE KeyObject to its public half', () => {
    const { privateKey, publicKey: pub } = generateKeyPairSync('ed25519');
    const r = resolvePublicKeyInput(privateKey);
    expect(r.keyObject.type).toBe('public');
    expect(Buffer.from(r.raw).equals((pub.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32))).toBe(true);
  });

  it.each([
    ['rsa', () => generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey],
    ['ec', () => generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey],
    ['ed448', () => generateKeyPairSync('ed448').publicKey],
  ])('rejects a %s key (algorithm confusion guard)', (_name, make) => {
    expect(() => resolvePublicKeyInput(make())).toThrow(/unsupported key type/);
  });

  it('decodes only the PUBLIC KEY block of a PEM with text around it (RFC 7468)', () => {
    const pem = publicKey.export({ format: 'pem', type: 'spki' }) as string;
    const r = resolvePublicKeyInput(`AAAA\nissuer key, rotated 2026\n${pem}trailing note\n`);
    expect(r.alg).toBe('ed25519');
    expect(Buffer.from(r.raw).equals(Buffer.from(raw))).toBe(true);
  });

  it('accepts a private-key PEM string (derives the public key), as before', () => {
    const { privateKey, publicKey: pub } = generateKeyPairSync('ed25519');
    const r = resolvePublicKeyInput(privateKey.export({ format: 'pem', type: 'pkcs8' }) as string);
    expect(r.alg).toBe('ed25519');
    expect(Buffer.from(r.raw).equals((pub.export({ format: 'der', type: 'spki' }) as Buffer).subarray(-32))).toBe(true);
  });

  it('rejects an RSA public key given as PEM or DER (detected from the SPKI header)', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey;
    expect(() => resolvePublicKeyInput(rsa.export({ format: 'pem', type: 'spki' }) as string)).toThrow(
      /unsupported key type "rsa"/,
    );
    expect(() => resolvePublicKeyInput(new Uint8Array(rsa.export({ format: 'der', type: 'spki' }) as Buffer))).toThrow(
      /unsupported key type/,
    );
  });

  it('algForSpki needs the exact header AND length', () => {
    const der = new Uint8Array(publicKey.export({ format: 'der', type: 'spki' }) as Buffer);
    expect(algForSpki(der)).toBe('ed25519');
    expect(algForSpki(der.subarray(0, der.length - 1))).toBeUndefined();
    expect(algForSpki(new Uint8Array(0))).toBeUndefined();
  });

  it('verifySignature rejects a wrong-length signature without throwing', () => {
    const { privateKey, publicKey: pub } = generateKeyPairSync('ed25519');
    const key = resolvePublicKeyInput(pub);
    const data = Buffer.from('awp');
    const sig = nodeSign(null, data, privateKey);
    expect(verifySignature(key, data, sig)).toBe(true);
    expect(verifySignature(key, data, sig.subarray(0, 63))).toBe(false);
    expect(verifySignature(key, data, new Uint8Array(4627))).toBe(false);
  });
});

describe.skipIf(!PQ)('ML-DSA on a runtime with native ML-DSA', () => {
  it.each(ML_DSA_ALGS)('%s: SPKI header in the registry matches Node, raw round-trips', (alg) => {
    const { publicKey } = generateTestKeyPair(alg);
    const der = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
    const prefix = ALG_INFO[alg].spkiPrefix;
    expect(der.subarray(0, prefix.length).equals(prefix)).toBe(true);
    const r = resolvePublicKeyInput(publicKey);
    expect(r.alg).toBe(alg);
    expect(r.raw.length).toBe(ALG_INFO[alg].rawPublicKeyLength);
    // raw → SPKI → same key
    expect(resolvePublicKeyInput(r.raw).alg).toBe(alg);
    expect(rawToSpki(alg, r.raw).equals(der)).toBe(true);
  });

  it.each(ML_DSA_ALGS)('%s: signatures have the registry length and verify', (alg) => {
    const { publicKey, privateKey } = generateTestKeyPair(alg);
    const data = Buffer.from('awp post-quantum');
    const sig = nodeSign(null, data, privateKey);
    expect(sig.length).toBe(ALG_INFO[alg].signatureLength);
    const key = resolvePublicKeyInput(publicKey);
    expect(verifySignature(key, data, sig)).toBe(true);
    expect(verifySignature(key, Buffer.from('awp post-quantun'), sig)).toBe(false);
  });

  it('resolves the committed ML-DSA-87 sample key from PEM', () => {
    expect(resolvePublicKeyInput(ML_DSA_PEM).alg).toBe('ml-dsa-87');
  });
});

describe.skipIf(PQ)('ML-DSA on a runtime WITHOUT native ML-DSA (fail closed)', () => {
  it('refuses an ML-DSA PEM key, naming the runtime requirement', () => {
    expect(() => resolvePublicKeyInput(ML_DSA_PEM)).toThrow(UnsupportedRuntimeError);
    expect(() => resolvePublicKeyInput(ML_DSA_PEM)).toThrow(/Node\.js >= 24\.7/);
  });

  it('refuses a raw ML-DSA-87 key', () => {
    expect(() => resolvePublicKeyInput(new Uint8Array(2592))).toThrow(UnsupportedRuntimeError);
  });

  it('refuses to generate an ML-DSA test key', () => {
    expect(() => generateTestKeyPair('ml-dsa-87')).toThrow(UnsupportedRuntimeError);
  });
});
