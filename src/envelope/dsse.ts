/**
 * @module envelope/dsse
 *
 * DSSE v1.0 (Dead Simple Signing Envelope) encode / decode / sign / verify for
 * AWP, plus the in-package PAE (Pre-Authentication Encoding) implementation.
 *
 * Why DSSE (AWP spec §2): the signature is computed over PAE, a ~5-line framing
 * with NO canonicalization — re-implementable by an auditor in 2036 from this
 * docstring alone. The only determinism AWP layers on top is recursive key-sort
 * of the in-toto Statement JSON (`./canonical-json`), so the same record always
 * produces the same payload bytes.
 *
 * PAE, byte-exact (DSSE v1.0):
 * ```
 *   PAE(payloadType, payload) =
 *     "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload
 * ```
 *  - `SP` is a single ASCII space (0x20).
 *  - `LEN(x)` is the length of `x` IN BYTES, written as ASCII decimal.
 *  - `"DSSEv1"`, the spaces, and `payloadType` are ASCII/UTF-8 bytes.
 *  - `payload` is appended as raw bytes (here, the canonical-JSON UTF-8 of the
 *    in-toto Statement).
 * Every signature (Ed25519 or ML-DSA) is over exactly these bytes. No
 * hashing-before-sign is applied by us — Ed25519 is PureEdDSA (Ed25519ph=no) and
 * ML-DSA is pure ML-DSA with an empty context (FIPS 204), both of which hash
 * internally as their algorithms specify.
 *
 * Post-quantum hybrid (AWP PQ profile, `docs/spec/AWP-PQ-hybrid.md`): an
 * envelope MAY carry several signatures over the same PAE — e.g. one Ed25519
 * and one ML-DSA-87. A verifier given several pinned keys requires EVERY one of
 * them to verify a signature (DSSE's (t, n) threshold with t = n), so stripping
 * the post-quantum signature from a hybrid envelope fails verification for any
 * verifier that pinned the post-quantum key. A verifier that pins only the
 * Ed25519 key still accepts the envelope (backward compatibility) — and gets
 * only classical assurance.
 *
 * Envelope wire shape (DSSE v1.0):
 * ```json
 * {
 *   "payload": "<base64(canonical statement bytes)>",
 *   "payloadType": "application/vnd.in-toto+json",
 *   "signatures": [{ "keyid": "<optional>", "sig": "<base64(signature)>" }]
 * }
 * ```
 *
 * Key custody (AWP spec §1 principle 2: customer-keyed, this OPEN package holds
 * nothing): signing goes through caller-supplied {@link Signer}s so the
 * producer (core) injects its own keys. Verification takes one or more public
 * keys (raw bytes, DER/PEM SPKI, or a Node `KeyObject`; see
 * `../crypto/keys`). {@link createTestSigner} is provided for vectors/tests ONLY.
 *
 * Dependencies: Node `crypto` (stdlib — Ed25519 everywhere; ML-DSA natively on
 * Node ≥ 24.7 / OpenSSL ≥ 3.5; no third-party signing dependency, keeping the
 * verify path dependency-light per the AW-3 offline requirement).
 * `../crypto/keys`, `./canonical-json`, `./statement`, `../schema`.
 *
 * @example
 * import { signEnvelope, verifyEnvelope, createTestSigner } from './dsse.js';
 * const { signer, publicKey } = createTestSigner();
 * const env = signEnvelope(record, signer);
 * const result = verifyEnvelope(env, publicKey);
 * if (result.ok) console.log(result.record.profile);
 */

import { createPrivateKey, sign as nodeSign, type KeyObject } from 'node:crypto';
import {
  ALG_INFO,
  algForKeyObject,
  generateTestKeyPair,
  resolvePublicKeyInput,
  verifySignature,
  type PublicKeyInput,
  type ResolvedPublicKey,
  type SignatureAlg,
} from '../crypto/keys.js';
import { PAYLOAD_TYPE, type WitnessRecord } from '../schema/index.js';
import { canonicalJSONBytes } from './canonical-json.js';
import {
  buildStatement,
  buildValidatedStatement,
  checkStatementShape,
  statementAsJson,
  type WitnessStatement,
} from './statement.js';

const SP = 0x20; // ASCII space
const DSSE_PREFIX = 'DSSEv1';

/**
 * The most signatures an envelope may carry. A hybrid envelope needs two; the
 * cap bounds verifier work on a hostile envelope (every pinned key is tried
 * against every signature of matching length).
 */
export const MAX_ENVELOPE_SIGNATURES = 16;

/**
 * One signature on a DSSE envelope. `keyid` is an optional, opaque hint a
 * verifier MAY use to select a key; it is NOT trusted and never substitutes for
 * checking the signature against a known public key.
 */
export interface DsseSignature {
  /** Optional opaque key hint (e.g. a fingerprint). Not security-relevant. */
  keyid?: string;
  /** Base64-encoded raw signature: Ed25519 (64 B) or ML-DSA (2420 / 3309 / 4627 B). */
  sig: string;
}

/** A DSSE v1.0 envelope (wire shape). `payload` is base64 of the Statement bytes. */
export interface DsseEnvelope {
  /** Base64 of the canonical in-toto Statement UTF-8 bytes. */
  payload: string;
  /** The payload type; AWP fixes this to {@link PAYLOAD_TYPE}. */
  payloadType: string;
  /** One or more signatures over `PAE(payloadType, decode(payload))`. */
  signatures: DsseSignature[];
}

/**
 * A signing function injected by the key holder. Given the exact PAE bytes,
 * return the raw signature bytes (Ed25519: 64; ML-DSA: per FIPS 204). The OPEN
 * package never sees the private key — only this closure does.
 */
export type SignFn = (paeBytes: Uint8Array) => Uint8Array;

/** A signer: how to sign, plus optional keyid and algorithm. */
export interface Signer {
  /** Produce a raw signature over the PAE bytes. */
  sign: SignFn;
  /** Optional keyid hint to record in the envelope signature. */
  keyid?: string;
  /**
   * The signer's algorithm. Optional (Ed25519 signers predate it); when set,
   * {@link signEnvelope} checks the produced signature has that algorithm's
   * length, catching a mis-wired KMS/HSM closure before a receipt is emitted.
   */
  alg?: SignatureAlg;
}

/**
 * Compute the DSSE v1.0 Pre-Authentication Encoding for a payload type + payload.
 *
 * This is the byte string the signature is computed over. It is intentionally
 * trivial and fully specified by this function body (see the module docstring
 * for the spec). Lengths are byte lengths of the UTF-8 / raw encodings.
 *
 * @param payloadType - The DSSE payload type (e.g. {@link PAYLOAD_TYPE}).
 * @param payload - The raw payload bytes (the canonical Statement UTF-8).
 * @returns The PAE byte string.
 *
 * @example
 * pae('application/vnd.in-toto+json', new TextEncoder().encode('{}'));
 */
export function pae(payloadType: string, payload: Uint8Array): Uint8Array {
  const typeBytes = new TextEncoder().encode(payloadType);
  const prefixBytes = new TextEncoder().encode(DSSE_PREFIX);
  const typeLenBytes = new TextEncoder().encode(String(typeBytes.length));
  const payloadLenBytes = new TextEncoder().encode(String(payload.length));

  // "DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload
  const total =
    prefixBytes.length +
    1 +
    typeLenBytes.length +
    1 +
    typeBytes.length +
    1 +
    payloadLenBytes.length +
    1 +
    payload.length;

  const out = new Uint8Array(total);
  let off = 0;
  const put = (bytes: Uint8Array): void => {
    out.set(bytes, off);
    off += bytes.length;
  };
  put(prefixBytes);
  out[off++] = SP;
  put(typeLenBytes);
  out[off++] = SP;
  put(typeBytes);
  out[off++] = SP;
  put(payloadLenBytes);
  out[off++] = SP;
  put(payload);
  return out;
}

/**
 * Build the unsigned in-toto Statement payload bytes for a record: the canonical
 * (key-sorted) JSON UTF-8 of the Statement. Exposed for the signature path and
 * for test vectors.
 *
 * @param statement - The in-toto Statement to serialize.
 * @returns The canonical UTF-8 payload bytes.
 */
export function statementPayloadBytes(statement: WitnessStatement): Uint8Array {
  return canonicalJSONBytes(statementAsJson(statement));
}

/**
 * Encode a WitnessRecord into an UNSIGNED structure: the in-toto Statement and
 * its canonical payload bytes. Most callers want {@link signEnvelope}; this is
 * the seam for an external key-custody flow that signs the bytes itself.
 *
 * Fail-closed: an invalid record returns `{ ok: false, errors }`.
 *
 * @param input - The candidate WitnessRecord (validated here).
 * @returns The statement + payload bytes, or schema errors.
 */
export function encodePayload(
  input: unknown,
): { ok: true; statement: WitnessStatement; payload: Uint8Array } | { ok: false; errors: string[] } {
  const built = buildValidatedStatement(input);
  if (!built.ok) {
    return { ok: false, errors: built.errors };
  }
  return { ok: true, statement: built.statement, payload: statementPayloadBytes(built.statement) };
}

/**
 * Wrap a validated WitnessRecord in a signed DSSE v1.0 envelope carrying an
 * in-toto Statement v1 (AWP spec §4). The record is validated first; an invalid
 * record throws (callers with untrusted input should pre-validate or use
 * {@link encodePayload}).
 *
 * Pass several signers to produce a hybrid envelope: each signs the SAME PAE
 * bytes and contributes one entry to `signatures`, in the order given.
 *
 * @param record - A WitnessRecord to wrap and sign.
 * @param signer - One signer, or several (e.g. `[ed25519Signer, mlDsa87Signer]`).
 * @returns The signed DSSE envelope.
 * @throws {Error} If `record` is not a structurally-valid WitnessRecord, no
 *   signer is given, more than {@link MAX_ENVELOPE_SIGNATURES} are given, or a
 *   signer with a declared `alg` returns a signature of the wrong length.
 *
 * @example
 * const env = signEnvelope(record, signer);
 * const hybrid = signEnvelope(record, [edSigner, mlDsaSigner]);
 * // env.signatures[i].sig is base64; env.payload is base64 of the statement
 */
export function signEnvelope(record: WitnessRecord, signer: Signer | readonly Signer[]): DsseEnvelope {
  const signers: readonly Signer[] = isSignerList(signer) ? signer : [signer];
  if (signers.length === 0) {
    throw new Error('signEnvelope needs at least one signer');
  }
  if (signers.length > MAX_ENVELOPE_SIGNATURES) {
    throw new Error(`signEnvelope accepts at most ${MAX_ENVELOPE_SIGNATURES} signers (got ${signers.length})`);
  }
  const built = buildValidatedStatement(record);
  if (!built.ok) {
    throw new Error(`cannot sign an invalid WitnessRecord: ${built.errors.join('; ')}`);
  }
  const payload = statementPayloadBytes(built.statement);
  const paeBytes = pae(PAYLOAD_TYPE, payload);
  const signatures = signers.map((s): DsseSignature => {
    const sig = s.sign(paeBytes);
    if (s.alg !== undefined && sig.length !== ALG_INFO[s.alg].signatureLength) {
      throw new Error(
        `${ALG_INFO[s.alg].label} signer returned ${sig.length} bytes (expected ${ALG_INFO[s.alg].signatureLength})`,
      );
    }
    return {
      sig: Buffer.from(sig).toString('base64'),
      ...(s.keyid !== undefined ? { keyid: s.keyid } : {}),
    };
  });
  return {
    payload: Buffer.from(payload).toString('base64'),
    payloadType: PAYLOAD_TYPE,
    signatures,
  };
}

/** Narrow `Signer | readonly Signer[]` (Array.isArray does not narrow readonly arrays). */
function isSignerList(value: Signer | readonly Signer[]): value is readonly Signer[] {
  return Array.isArray(value);
}

/** Result of {@link decodeEnvelope}. */
export type DecodeResult =
  | { ok: true; statement: WitnessStatement; record: WitnessRecord }
  | { ok: false; reason: string };

/**
 * Decode a DSSE envelope's payload back to a Statement + WitnessRecord WITHOUT
 * checking the signature. Validates the envelope wire shape, the `payloadType`,
 * and the Statement/record shape (via {@link checkStatementShape}) — so a
 * malformed or non-AWP envelope is rejected with a named reason rather than
 * yielding a half-trusted object.
 *
 * NOTE: decoding is not verification. Use {@link verifyEnvelope} when you need
 * the signature checked; this is the round-trip / inspection path.
 *
 * @param envelope - The DSSE envelope (already JSON-parsed).
 * @returns `{ ok: true, statement, record }` or `{ ok: false, reason }`.
 */
export function decodeEnvelope(envelope: unknown): DecodeResult {
  const shape = checkEnvelopeShape(envelope);
  if (!shape.ok) {
    return { ok: false, reason: shape.reason };
  }
  const env = shape.envelope;
  if (env.payloadType !== PAYLOAD_TYPE) {
    return {
      ok: false,
      reason: `payloadType must be "${PAYLOAD_TYPE}", got ${JSON.stringify(env.payloadType)}`,
    };
  }
  let payloadJson: unknown;
  try {
    const bytes = Buffer.from(env.payload, 'base64');
    payloadJson = JSON.parse(bytes.toString('utf8'));
  } catch (err) {
    return { ok: false, reason: `payload is not valid base64 JSON: ${(err as Error).message}` };
  }
  const stmt = checkStatementShape(payloadJson);
  if (!stmt.ok) {
    return { ok: false, reason: stmt.reason };
  }
  return { ok: true, statement: stmt.statement, record: stmt.statement.predicate };
}

/** A single named check result, mirroring the AW-3 per-check report contract. */
export interface EnvelopeCheck {
  /** Check name, e.g. `"signature"`, `"payloadType"`, `"statement"`. */
  name: string;
  /** Whether the check passed. */
  ok: boolean;
  /** One-line human reason (always present — never a bare boolean). */
  reason: string;
}

/** Result of {@link verifyEnvelope}: the per-check list plus the parsed record on success. */
export type VerifyEnvelopeResult =
  | { ok: true; checks: EnvelopeCheck[]; statement: WitnessStatement; record: WitnessRecord }
  | { ok: false; checks: EnvelopeCheck[] };

export type { PublicKeyInput } from '../crypto/keys.js';

/** Options for {@link verifyEnvelope}. */
export interface VerifyEnvelopeOptions {
  /**
   * Algorithms that MUST be among the verified keys — e.g. `['ml-dsa-87']` to
   * refuse classical-only assurance. A required algorithm with no supplied key
   * of that algorithm FAILS the `signature` check.
   */
  requireAlgs?: readonly SignatureAlg[];
}

/**
 * Verify a DSSE v1.0 envelope FAIL-CLOSED against one or more pinned public keys.
 *
 * Runs, and reports by name, every applicable check (threat model: "every
 * applicable check must run and report"):
 *  1. `envelope-shape` — the wire shape is a DSSE envelope with 1 to
 *     {@link MAX_ENVELOPE_SIGNATURES} signatures;
 *  2. `payloadType` — equals {@link PAYLOAD_TYPE} (algorithm/format confusion);
 *  3. `signature` — EVERY supplied key verifies at least one signature over
 *     `PAE(payloadType, payload)` (Ed25519 and/or ML-DSA), and every algorithm
 *     in `options.requireAlgs` is among those keys;
 *  4. `statement` — the decoded payload is a valid AWP in-toto Statement whose
 *     subject binds the predicate's intent (AC5).
 *
 * The overall result is `ok` only when ALL checks pass. A tampered payload
 * fails `signature`; a wrong key fails `signature`; a hybrid envelope whose
 * ML-DSA signature was stripped fails `signature` when the ML-DSA key is
 * pinned; an ML-DSA key on a runtime without ML-DSA fails `signature` with the
 * runtime requirement named. A mismatched payloadType or statement fails its
 * own named check.
 *
 * @param envelope - The DSSE envelope (already JSON-parsed).
 * @param publicKey - The pinned public key, or several (all must verify).
 * @param options - Optional algorithm policy.
 * @returns The per-check list, plus the record/statement when fully valid.
 *
 * @example
 * const r = verifyEnvelope(env, [edPublicKey, mlDsaPublicKey], { requireAlgs: ['ml-dsa-87'] });
 * if (!r.ok) for (const c of r.checks) if (!c.ok) console.error(c.name, c.reason);
 */
export function verifyEnvelope(
  envelope: unknown,
  publicKey: PublicKeyInput | readonly PublicKeyInput[],
  options: VerifyEnvelopeOptions = {},
): VerifyEnvelopeResult {
  const checks: EnvelopeCheck[] = [];

  // 1. envelope shape
  const shape = checkEnvelopeShape(envelope);
  if (!shape.ok) {
    checks.push({ name: 'envelope-shape', ok: false, reason: shape.reason });
    return { ok: false, checks };
  }
  checks.push({ name: 'envelope-shape', ok: true, reason: 'well-formed DSSE envelope with ≥1 signature' });
  const env = shape.envelope;

  // 2. payloadType
  if (env.payloadType !== PAYLOAD_TYPE) {
    checks.push({
      name: 'payloadType',
      ok: false,
      reason: `payloadType must be "${PAYLOAD_TYPE}", got ${JSON.stringify(env.payloadType)}`,
    });
    return { ok: false, checks };
  }
  checks.push({ name: 'payloadType', ok: true, reason: `payloadType is "${PAYLOAD_TYPE}"` });

  // 3. signature — over PAE(payloadType, raw payload bytes)
  let payloadBytes: Buffer;
  try {
    payloadBytes = Buffer.from(env.payload, 'base64');
  } catch (err) {
    checks.push({ name: 'signature', ok: false, reason: `payload not base64: ${(err as Error).message}` });
    return { ok: false, checks };
  }
  const paeBytes = pae(env.payloadType, payloadBytes);
  const sigBytes = env.signatures.map((s) => new Uint8Array(Buffer.from(s.sig, 'base64')));

  const sigCheck = checkSignatureSet(paeBytes, sigBytes, publicKey, options.requireAlgs ?? []);
  checks.push(sigCheck);
  if (!sigCheck.ok) {
    return { ok: false, checks };
  }

  // 4. statement shape + subject binding
  let payloadJson: unknown;
  try {
    payloadJson = JSON.parse(payloadBytes.toString('utf8'));
  } catch (err) {
    checks.push({ name: 'statement', ok: false, reason: `payload not JSON: ${(err as Error).message}` });
    return { ok: false, checks };
  }
  const stmt = checkStatementShape(payloadJson);
  if (!stmt.ok) {
    checks.push({ name: 'statement', ok: false, reason: stmt.reason });
    return { ok: false, checks };
  }
  checks.push({ name: 'statement', ok: true, reason: 'valid in-toto Statement; subject binds intent (AC5)' });

  return { ok: true, checks, statement: stmt.statement, record: stmt.statement.predicate };
}

// ---------------------------------------------------------------------------
// Internal helpers.
// ---------------------------------------------------------------------------

/** Validated DSSE wire shape (payload string, payloadType string, ≥1 sig). */
type EnvelopeShapeResult =
  | { ok: true; envelope: DsseEnvelope }
  | { ok: false; reason: string };

/**
 * Validate the DSSE envelope wire shape: an object with a string `payload`, a
 * string `payloadType`, and a non-empty `signatures` array whose entries each
 * have a string `sig` (and optional string `keyid`).
 *
 * @param value - The candidate envelope.
 * @returns The typed envelope or a named reason.
 */
function checkEnvelopeShape(value: unknown): EnvelopeShapeResult {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return { ok: false, reason: 'envelope is not a JSON object' };
  }
  const obj = value as Record<string, unknown>;
  if (typeof obj['payload'] !== 'string') {
    return { ok: false, reason: 'envelope.payload must be a base64 string' };
  }
  if (typeof obj['payloadType'] !== 'string') {
    return { ok: false, reason: 'envelope.payloadType must be a string' };
  }
  const sigs = obj['signatures'];
  if (!Array.isArray(sigs) || sigs.length === 0) {
    return { ok: false, reason: 'envelope.signatures must be a non-empty array' };
  }
  if (sigs.length > MAX_ENVELOPE_SIGNATURES) {
    return {
      ok: false,
      reason: `envelope.signatures has ${sigs.length} entries; at most ${MAX_ENVELOPE_SIGNATURES} are accepted`,
    };
  }
  const signatures: DsseSignature[] = [];
  for (const s of sigs) {
    if (s === null || typeof s !== 'object') {
      return { ok: false, reason: 'each signature must be an object' };
    }
    const so = s as Record<string, unknown>;
    if (typeof so['sig'] !== 'string') {
      return { ok: false, reason: 'each signature must have a base64 string "sig"' };
    }
    if (so['keyid'] !== undefined && typeof so['keyid'] !== 'string') {
      return { ok: false, reason: 'signature keyid, when present, must be a string' };
    }
    signatures.push({
      sig: so['sig'],
      ...(typeof so['keyid'] === 'string' ? { keyid: so['keyid'] } : {}),
    });
  }
  return {
    ok: true,
    envelope: { payload: obj['payload'], payloadType: obj['payloadType'], signatures },
  };
}

/**
 * Check 3 of {@link verifyEnvelope}: every pinned key verifies at least one of
 * the envelope's signatures over the PAE bytes, and the algorithm policy holds.
 *
 * @param paeBytes - The PAE bytes every signature covers.
 * @param signatures - The decoded raw signatures.
 * @param keyInput - One pinned key or several.
 * @param requireAlgs - Algorithms that must be among the pinned keys.
 * @returns The single named `signature` check.
 */
function checkSignatureSet(
  paeBytes: Uint8Array,
  signatures: readonly Uint8Array[],
  keyInput: PublicKeyInput | readonly PublicKeyInput[],
  requireAlgs: readonly SignatureAlg[],
): EnvelopeCheck {
  const inputs: readonly PublicKeyInput[] = isKeyList(keyInput) ? keyInput : [keyInput];
  if (inputs.length === 0) {
    return { name: 'signature', ok: false, reason: 'no public key supplied to verify against' };
  }
  const keys: ResolvedPublicKey[] = [];
  for (const input of inputs) {
    try {
      const key = resolvePublicKeyInput(input);
      // The same key pinned twice counts once.
      if (!keys.some((k) => k.alg === key.alg && Buffer.from(k.raw).equals(key.raw))) keys.push(key);
    } catch (err) {
      return { name: 'signature', ok: false, reason: `invalid public key: ${(err as Error).message}` };
    }
  }

  for (const alg of requireAlgs) {
    if (!keys.some((k) => k.alg === alg)) {
      const label = ALG_INFO[alg].label;
      return {
        name: 'signature',
        ok: false,
        reason: `policy requires an ${label} signature but no ${label} public key was pinned`,
      };
    }
  }

  const verified = keys.filter((k) => signatures.some((s) => verifySignature(k, paeBytes, s)));
  const missing = keys.filter((k) => !verified.includes(k));
  if (missing.length > 0) {
    if (keys.length === 1) {
      return {
        name: 'signature',
        ok: false,
        reason: `no signature verified against the supplied ${ALG_INFO[keys[0]!.alg].label} public key (tampered payload or wrong key)`,
      };
    }
    return {
      name: 'signature',
      ok: false,
      reason:
        `pinned ${labels(missing)} key${missing.length > 1 ? 's' : ''} verified no signature ` +
        `(tampered payload, wrong key, or a stripped signature)` +
        (verified.length > 0 ? `; verified: ${labels(verified)}` : ''),
    };
  }

  if (keys.length === 1) {
    return { name: 'signature', ok: true, reason: `${ALG_INFO[keys[0]!.alg].label} signature verified over DSSE PAE` };
  }
  return {
    name: 'signature',
    ok: true,
    reason: `all ${keys.length} pinned keys verified over DSSE PAE: ${labels(keys)}${assuranceNote(keys)}`,
  };
}

/** Narrow `PublicKeyInput | readonly PublicKeyInput[]` to the list case. */
function isKeyList(value: PublicKeyInput | readonly PublicKeyInput[]): value is readonly PublicKeyInput[] {
  return Array.isArray(value);
}

/** `"Ed25519 + ML-DSA-87"` for a key list. */
function labels(keys: readonly ResolvedPublicKey[]): string {
  return keys.map((k) => ALG_INFO[k.alg].label).join(' + ');
}

/** `" (hybrid: classical + post-quantum)"` etc., for a verified key set. */
function assuranceNote(keys: readonly ResolvedPublicKey[]): string {
  const pq = keys.some((k) => ALG_INFO[k.alg].postQuantum);
  const classical = keys.some((k) => !ALG_INFO[k.alg].postQuantum);
  if (pq && classical) return ' (hybrid: classical + post-quantum)';
  if (pq) return ' (post-quantum)';
  return '';
}

/**
 * Create an in-process {@link Signer} plus its public key, for tests and
 * committed vectors ONLY. Real deployments inject their own signer; the OPEN
 * package never generates or holds production keys.
 *
 * @param keyid - Optional keyid to stamp on produced signatures.
 * @param alg - The algorithm (default `ed25519`; ML-DSA needs Node ≥ 24.7).
 * @returns `{ signer, publicKey, privateKey }` — `publicKey` is a Node KeyObject.
 * @throws {UnsupportedRuntimeError} For ML-DSA on a runtime without it.
 *
 * @example
 * const { signer, publicKey } = createTestSigner('test-key-1');
 * const env = signEnvelope(record, signer);
 * verifyEnvelope(env, publicKey).ok; // true
 */
export function createTestSigner(
  keyid?: string,
  alg: SignatureAlg = 'ed25519',
): {
  signer: Signer;
  publicKey: KeyObject;
  privateKey: KeyObject;
} {
  const { publicKey, privateKey } = generateTestKeyPair(alg);
  const signer: Signer = {
    sign: (paeBytes: Uint8Array): Uint8Array => nodeSign(null, paeBytes, privateKey),
    alg,
    ...(keyid !== undefined ? { keyid } : {}),
  };
  return { signer, publicKey, privateKey };
}

/**
 * Build a {@link Signer} from an externally-held private key (PEM, DER, or a
 * Node `KeyObject`) — the customer-key-custody path. The key type must be one
 * of the supported algorithms (Ed25519 or ML-DSA-44/65/87); the signer's `alg`
 * is set from it. The private key is captured only inside the returned closure.
 *
 * @param privateKey - The private key (KeyObject or PEM/DER string).
 * @param keyid - Optional keyid hint.
 * @returns A {@link Signer}.
 * @throws {Error} For an unsupported key type (or ML-DSA on an old runtime).
 */
export function signerFromPrivateKey(
  privateKey: KeyObject | string,
  keyid?: string,
): Signer {
  const key = typeof privateKey === 'string' ? createPrivateKey(privateKey) : privateKey;
  const alg = algForKeyObject(key);
  return {
    sign: (paeBytes: Uint8Array): Uint8Array => nodeSign(null, paeBytes, key),
    alg,
    ...(keyid !== undefined ? { keyid } : {}),
  };
}

export { buildStatement };
