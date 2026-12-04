/**
 * @module crypto/keys
 *
 * The signature-algorithm registry and public-key handling shared by every AWP
 * signature path (DSSE envelopes, C2SP signed-note checkpoints, the verifier).
 *
 * Supported algorithms (and ONLY these — anything else is rejected, so a key of
 * an unexpected type can never be slipped into a verify call):
 *
 *  | id          | standard               | raw pubkey | signature | post-quantum |
 *  |-------------|------------------------|-----------:|----------:|:------------:|
 *  | `ed25519`   | RFC 8032 (PureEdDSA)   |       32 B |      64 B | no           |
 *  | `ml-dsa-44` | NIST FIPS 204          |     1312 B |    2420 B | yes          |
 *  | `ml-dsa-65` | NIST FIPS 204          |     1952 B |    3309 B | yes          |
 *  | `ml-dsa-87` | NIST FIPS 204 (CNSA 2.0) |   2592 B |    4627 B | yes          |
 *
 * ML-DSA is used in its PURE form with an EMPTY context string (FIPS 204 §5.2,
 * `ML-DSA.Sign(sk, M, ctx="")`) over exactly the same bytes Ed25519 signs — no
 * pre-hash, no AWP-specific framing — so an auditor can re-check a signature
 * with any FIPS 204 implementation (e.g. `openssl pkeyutl -verify` on OpenSSL
 * ≥ 3.5). ML-DSA signing is hedged (randomized) by default, so two signatures
 * over the same bytes differ; both verify.
 *
 * Runtime: Ed25519 works on every supported Node.js. ML-DSA uses Node's native
 * `node:crypto`, which needs Node.js ≥ 24.7 built against OpenSSL ≥ 3.5. On an
 * older runtime every ML-DSA operation FAILS CLOSED with
 * {@link UnsupportedRuntimeError} — it never silently degrades to Ed25519-only.
 *
 * Dependencies: Node `crypto` only (no third-party crypto, per the AW-3
 * dependency-light verify path).
 * Used by: `../envelope/dsse`, `../log/checkpoint`, `../verify/checks`.
 */

import {
  createPublicKey,
  generateKeyPairSync,
  verify as nodeVerify,
  type KeyObject,
} from 'node:crypto';

/** A signature algorithm AWP signs and verifies with. */
export type SignatureAlg = 'ed25519' | 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87';

/** Every supported algorithm, classical first. */
export const SIGNATURE_ALGS: readonly SignatureAlg[] = ['ed25519', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'];

/** Static facts about one algorithm. */
export interface AlgInfo {
  /** Human label used in verifier reports, e.g. `"ML-DSA-87"`. */
  label: string;
  /** Raw public key length in bytes (RFC 8032 / FIPS 204 encoding). */
  rawPublicKeyLength: number;
  /** Signature length in bytes. */
  signatureLength: number;
  /** Fixed DER SubjectPublicKeyInfo header that precedes the raw key. */
  spkiPrefix: Buffer;
  /** True for the FIPS 204 (post-quantum) algorithms. */
  postQuantum: boolean;
}

/** The algorithm registry. SPKI prefixes are the fixed DER headers (RFC 8410 / RFC 9881). */
export const ALG_INFO: Readonly<Record<SignatureAlg, AlgInfo>> = {
  ed25519: {
    label: 'Ed25519',
    rawPublicKeyLength: 32,
    signatureLength: 64,
    spkiPrefix: Buffer.from('302a300506032b6570032100', 'hex'),
    postQuantum: false,
  },
  'ml-dsa-44': {
    label: 'ML-DSA-44',
    rawPublicKeyLength: 1312,
    signatureLength: 2420,
    spkiPrefix: Buffer.from('30820532300b06096086480165030403110382052100', 'hex'),
    postQuantum: true,
  },
  'ml-dsa-65': {
    label: 'ML-DSA-65',
    rawPublicKeyLength: 1952,
    signatureLength: 3309,
    spkiPrefix: Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex'),
    postQuantum: true,
  },
  'ml-dsa-87': {
    label: 'ML-DSA-87',
    rawPublicKeyLength: 2592,
    signatureLength: 4627,
    spkiPrefix: Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex'),
    postQuantum: true,
  },
};

/** What an older runtime needs in order to use ML-DSA. Used in failure reasons. */
export const ML_DSA_RUNTIME_REQUIREMENT = 'ML-DSA needs Node.js >= 24.7 built with OpenSSL >= 3.5';

/**
 * Thrown when an ML-DSA key or signature is used on a Node.js runtime without
 * native ML-DSA. Callers turn it into a FAILING check — never a pass.
 */
export class UnsupportedRuntimeError extends Error {
  constructor(alg: SignatureAlg) {
    super(
      `this runtime cannot use ${ALG_INFO[alg].label}: ${ML_DSA_RUNTIME_REQUIREMENT} ` +
        `(running Node.js ${process.versions.node}, OpenSSL ${process.versions.openssl ?? 'unknown'})`,
    );
    this.name = 'UnsupportedRuntimeError';
  }
}

/**
 * Type guard for {@link SignatureAlg}.
 *
 * @param value - Any value.
 * @returns True when `value` names a supported algorithm.
 */
export function isSignatureAlg(value: unknown): value is SignatureAlg {
  return typeof value === 'string' && (SIGNATURE_ALGS as readonly string[]).includes(value);
}

let mlDsaSupportCache: boolean | undefined;

/**
 * Whether this Node.js runtime can sign and verify ML-DSA natively. Probed once
 * (by generating a throwaway ML-DSA-44 key) and cached.
 *
 * @returns True on Node.js ≥ 24.7 with OpenSSL ≥ 3.5.
 */
export function mlDsaSupported(): boolean {
  if (mlDsaSupportCache === undefined) {
    try {
      generateKeyPairUntyped('ml-dsa-44');
      mlDsaSupportCache = true;
    } catch {
      mlDsaSupportCache = false;
    }
  }
  return mlDsaSupportCache;
}

/**
 * A public key in any accepted form: a Node `KeyObject`, raw key bytes (32 B
 * Ed25519 or the FIPS 204 encoding of an ML-DSA key — the algorithm is inferred
 * from the length), DER SubjectPublicKeyInfo bytes, or a PEM string.
 */
export type PublicKeyInput = KeyObject | Uint8Array | string;

/** A public key resolved to its algorithm, a usable `KeyObject`, and its raw bytes. */
export interface ResolvedPublicKey {
  /** The key's signature algorithm. */
  alg: SignatureAlg;
  /** A Node public `KeyObject` usable with `crypto.verify(null, …)`. */
  keyObject: KeyObject;
  /** The raw public key bytes (for bytewise pinning and key-ID derivation). */
  raw: Uint8Array;
}

/**
 * Infer the algorithm of a RAW public key from its length.
 *
 * @param raw - Raw public key bytes.
 * @returns The algorithm, or `undefined` if the length matches none.
 */
export function algForRawPublicKey(raw: Uint8Array): SignatureAlg | undefined {
  return SIGNATURE_ALGS.find((a) => ALG_INFO[a].rawPublicKeyLength === raw.length);
}

/**
 * Wrap a raw public key in its DER SubjectPublicKeyInfo.
 *
 * @param alg - The key's algorithm.
 * @param raw - The raw public key bytes (must match the algorithm's length).
 * @returns The DER SPKI bytes.
 * @throws {RangeError} If `raw` has the wrong length for `alg`.
 */
export function rawToSpki(alg: SignatureAlg, raw: Uint8Array): Buffer {
  const info = ALG_INFO[alg];
  if (raw.length !== info.rawPublicKeyLength) {
    throw new RangeError(`${info.label} public key must be ${info.rawPublicKeyLength} bytes (got ${raw.length})`);
  }
  return Buffer.concat([info.spkiPrefix, Buffer.from(raw)]);
}

/**
 * Resolve any {@link PublicKeyInput} to its algorithm, a `KeyObject`, and its
 * raw bytes. Rejects key types outside {@link SIGNATURE_ALGS}.
 *
 * The algorithm is read from the SubjectPublicKeyInfo header bytes (not from
 * `KeyObject.asymmetricKeyType`), and raw / DER / PEM inputs are never
 * re-exported, so the Ed25519 path needs nothing beyond `createPublicKey` +
 * `verify` — the same runtime surface as before ML-DSA support (this keeps it
 * working on Node-compatible runtimes with partial `node:crypto`).
 *
 * @param key - The public key in any accepted form.
 * @returns The resolved key.
 * @throws {UnsupportedRuntimeError} For an ML-DSA key on a runtime without ML-DSA.
 * @throws {Error} For a malformed key or an unsupported key type.
 */
export function resolvePublicKeyInput(key: PublicKeyInput): ResolvedPublicKey {
  let der: Buffer;
  let given: KeyObject | undefined;
  if (typeof key === 'object' && key !== null && 'asymmetricKeyType' in key) {
    const ko = key as KeyObject;
    given = ko.type === 'private' ? createPublicKey(ko) : ko;
    der = given.export({ format: 'der', type: 'spki' }) as Buffer;
  } else if (key instanceof Uint8Array) {
    const rawAlg = algForRawPublicKey(key);
    der = rawAlg !== undefined ? rawToSpki(rawAlg, key) : Buffer.from(key);
  } else if (typeof key === 'string') {
    const pem = /-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----/.exec(key);
    if (pem !== null) {
      // Only the block's body: PEM allows explanatory text around it (RFC 7468).
      der = Buffer.from(pem[1]!.replace(/\s+/g, ''), 'base64');
    } else {
      // Any other form createPublicKey accepts (e.g. a private-key PEM).
      given = createPublicKey(key);
      der = given.export({ format: 'der', type: 'spki' }) as Buffer;
    }
  } else {
    throw new TypeError('public key must be a KeyObject, raw/DER bytes, or a PEM string');
  }

  const alg = algForSpki(der);
  if (alg === undefined) {
    const type = given?.asymmetricKeyType ?? describeSpki(der);
    throw new Error(`unsupported key type "${type}"; AWP signs with ${SIGNATURE_ALGS.join(', ')}`);
  }
  if (ALG_INFO[alg].postQuantum && !mlDsaSupported()) throw new UnsupportedRuntimeError(alg);
  const keyObject = given ?? createPublicKey({ key: der, format: 'der', type: 'spki' });
  return { alg, keyObject, raw: new Uint8Array(der.subarray(ALG_INFO[alg].spkiPrefix.length)) };
}

/**
 * The algorithm of a DER SubjectPublicKeyInfo, by exact header + length match.
 *
 * @param der - DER SPKI bytes.
 * @returns The algorithm, or `undefined` for any other key type or malformed input.
 */
export function algForSpki(der: Uint8Array): SignatureAlg | undefined {
  const buf = Buffer.from(der);
  return SIGNATURE_ALGS.find((a) => {
    const { spkiPrefix, rawPublicKeyLength } = ALG_INFO[a];
    return buf.length === spkiPrefix.length + rawPublicKeyLength && buf.subarray(0, spkiPrefix.length).equals(spkiPrefix);
  });
}

/**
 * The algorithm of a Node `KeyObject`, restricted to {@link SIGNATURE_ALGS}.
 *
 * @param keyObject - A public or private key.
 * @returns Its algorithm.
 * @throws {Error} If the key type is not supported (RSA, EC, Ed448, …).
 */
export function algForKeyObject(keyObject: KeyObject): SignatureAlg {
  const type = String(keyObject.asymmetricKeyType);
  if (!isSignatureAlg(type)) {
    throw new Error(`unsupported key type "${type}"; AWP signs with ${SIGNATURE_ALGS.join(', ')}`);
  }
  return type;
}

/**
 * Verify one signature with a resolved key. Never throws: malformed input or a
 * wrong-length signature returns false. Signature lengths are checked first so a
 * hostile envelope cannot make the verifier run ML-DSA over junk.
 *
 * @param key - The resolved public key.
 * @param data - The exact signed bytes.
 * @param signature - The raw signature bytes.
 * @returns True only when the signature verifies.
 */
export function verifySignature(key: ResolvedPublicKey, data: Uint8Array, signature: Uint8Array): boolean {
  if (signature.length !== ALG_INFO[key.alg].signatureLength) return false;
  try {
    // `null` digest: Ed25519 is PureEdDSA; ML-DSA is pure ML-DSA with ctx="".
    return nodeVerify(null, data, key.keyObject, signature);
  } catch {
    return false;
  }
}

/**
 * Generate an in-process key pair, for tests and committed vectors ONLY. The
 * OPEN package never generates or holds production keys.
 *
 * @param alg - The algorithm.
 * @returns `{ publicKey, privateKey }` KeyObjects.
 * @throws {UnsupportedRuntimeError} For ML-DSA on a runtime without it.
 */
export function generateTestKeyPair(alg: SignatureAlg): { publicKey: KeyObject; privateKey: KeyObject } {
  if (ALG_INFO[alg].postQuantum && !mlDsaSupported()) throw new UnsupportedRuntimeError(alg);
  return generateKeyPairUntyped(alg);
}

// ---------------------------------------------------------------------------
// Internal helpers.
// ---------------------------------------------------------------------------

/** OID prefix shared by the three ML-DSA algorithm identifiers (2.16.840.1.101.3.4.3.{17,18,19}). */
const ML_DSA_OID_PREFIX = Buffer.from('06096086480165030403', 'hex');

/** Map an ML-DSA OID's last arc byte to the algorithm. */
const ML_DSA_BY_ARC: Record<number, SignatureAlg> = { 0x11: 'ml-dsa-44', 0x12: 'ml-dsa-65', 0x13: 'ml-dsa-87' };

/** If DER bytes carry an ML-DSA OID, which one (used only to explain a runtime failure). */
function mlDsaAlgInDer(der: Uint8Array): SignatureAlg | undefined {
  const buf = Buffer.from(der);
  const at = buf.indexOf(ML_DSA_OID_PREFIX);
  if (at === -1 || at + ML_DSA_OID_PREFIX.length >= buf.length) return undefined;
  return ML_DSA_BY_ARC[buf[at + ML_DSA_OID_PREFIX.length]!];
}

/** A short label for an unsupported SPKI (used only in error messages). */
function describeSpki(der: Uint8Array): string {
  const mlDsa = mlDsaAlgInDer(der);
  if (mlDsa !== undefined) return `malformed ${mlDsa}`;
  if (Buffer.from(der).indexOf(Buffer.from('06092a864886f70d010101', 'hex')) !== -1) return 'rsa';
  if (Buffer.from(der).indexOf(Buffer.from('06072a8648ce3d0201', 'hex')) !== -1) return 'ec';
  if (Buffer.from(der).indexOf(Buffer.from('06032b6571', 'hex')) !== -1) return 'ed448';
  return 'unknown';
}

/**
 * `generateKeyPairSync` for algorithm names the installed `@types/node` may not
 * list yet (ML-DSA). Behaviour is Node's own.
 */
function generateKeyPairUntyped(alg: string): { publicKey: KeyObject; privateKey: KeyObject } {
  const gen = generateKeyPairSync as unknown as (type: string) => { publicKey: KeyObject; privateKey: KeyObject };
  return gen(alg);
}
