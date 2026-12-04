/**
 * @module log/checkpoint
 *
 * C2SP `tlog-checkpoint` + `signed-note` encode / parse / verify for the OPEN
 * AWP transparency log (AW-4). A checkpoint is the log's signed commitment to
 * "at tree size N, the Merkle root is R" — the artifact external monitors and
 * witnesses cosign, and the artifact AW-5 anchors (qualified TSA + OpenTimestamps).
 *
 * This is the SAME checkpoint/signed-note format Go sumdb, Sigsum, and Sigstore
 * Rekor v2 use, so an independent verifier interoperates with no special casing.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * tlog-checkpoint body (C2SP `tlog-checkpoint`), lines separated by `\n`:
 *
 *   <origin>\n            line 1: unique log identity string (schema-less)
 *   <size>\n              line 2: ASCII decimal leaf count, no leading zeros
 *   <base64(root)>\n      line 3: standard base64 (RFC 4648 §4) of the 32-byte root
 *   [<extension>\n ...]    optional opaque non-empty extension lines
 *
 * signed-note (C2SP `signed-note`):
 *
 *   <note text>           the checkpoint body above (ends in `\n`)
 *   \n                    one blank line
 *   — <key name> <base64(keyID || sig)>\n   one or more signature lines
 *
 *   - The leading rune on each signature line is EM DASH U+2014, then a space.
 *   - `base64(keyID || sig)` is standard base64 of (4-byte big-endian key ID ||
 *     the raw signature bytes). For Ed25519 the signature is 64 bytes → 68 bytes
 *     total → 92 base64 chars. For ML-DSA-87 it is 4627 bytes.
 *   - The signature is computed over the NOTE TEXT (the checkpoint body, ending
 *     in `\n`) — NOT over the blank line or the signature lines.
 *
 * Ed25519 key ID (C2SP `signed-note`):
 *
 *   keyID = SHA-256( <key name> || 0x0A || 0x01 || <32-byte Ed25519 pubkey> )[:4]
 *
 *   The `0x0A` is a literal newline byte; `0x01` is the Ed25519 signature-type
 *   algorithm byte. The first 4 bytes of that SHA-256 are the big-endian key ID.
 *
 * ML-DSA key ID (AWP post-quantum profile, `docs/spec/AWP-PQ-hybrid.md`):
 *
 *   keyID = SHA-256( <key name> || 0x0A || 0xFF || <AWP type id> || <raw ML-DSA pubkey> )[:4]
 *   <AWP type id> = UTF-8 "https://awp.paybotfin.com/signed-note/v1/ml-dsa-87"
 *                   (or …/ml-dsa-44, …/ml-dsa-65)
 *
 *   C2SP assigns no identifier byte to plain (non-cosignature) ML-DSA note
 *   signatures; it reserves `0xFF` for such types and RECOMMENDS following it
 *   with a longer identifier unlikely to collide. AWP does exactly that. The
 *   signature is pure ML-DSA (empty context) over the note text — the same bytes
 *   the Ed25519 line signs. A hybrid checkpoint carries one Ed25519 line and one
 *   ML-DSA line under the same key name; their key IDs differ by construction,
 *   and verifiers that know only Ed25519 ignore the ML-DSA line (C2SP: unknown
 *   keys MUST be ignored).
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * Key custody: signing goes through caller-supplied closures (the log holds its
 * own keys); this OPEN package never generates or holds production keys.
 * A test signer is provided for vectors/tests ONLY. Verification takes one or
 * more raw public keys (Ed25519 32 B, ML-DSA per FIPS 204) plus the expected key
 * name; when several are given, EVERY one must verify.
 *
 * Dependencies: Node `crypto` (stdlib Ed25519 / ML-DSA + SHA-256),
 * `../crypto/keys` (algorithm registry), `./merkle-rfc9162` (root helpers).
 * Used by: `./index`, AW-5 (anchors the checkpoint root), AW-6 (binds a receipt's
 * inclusion proof to a verified checkpoint).
 *
 * @example
 * import { encodeCheckpoint, signNote, verifyNote, parseCheckpoint } from './log/index.js';
 * const body = encodeCheckpoint({ origin: 'awp.example/log', size: 4, root });
 * const note = signNote(body, signer);
 * const v = verifyNote(note, { name: 'awp.example/log', publicKey });
 * if (v.ok) console.log(parseCheckpoint(v.text));
 */

import { sign as nodeSign, createHash, type KeyObject } from 'node:crypto';
import {
  ALG_INFO,
  SIGNATURE_ALGS,
  algForRawPublicKey,
  generateTestKeyPair,
  resolvePublicKeyInput,
  verifySignature,
  type ResolvedPublicKey,
  type SignatureAlg,
} from '../crypto/keys.js';
import { HASH_SIZE } from './merkle-rfc9162.js';

/** EM DASH (U+2014) — the leading rune of every signed-note signature line. */
const EM_DASH = '—';
/** Ed25519 signature-type / algorithm byte in the C2SP key-ID hash. */
const ED25519_ALG_BYTE = 0x01;
/** C2SP signature type reserved for types without an assigned identifier byte. */
const UNASSIGNED_ALG_BYTE = 0xff;
/** Prefix of AWP's long signature-type identifiers that follow `0xFF`. */
export const AWP_NOTE_SIGTYPE_PREFIX = 'https://awp.paybotfin.com/signed-note/v1/';
/**
 * The most signature lines a note may carry. C2SP lets implementations reject
 * notes with too many signatures; this bounds verifier work on hostile input.
 */
export const MAX_NOTE_SIGNATURES = 100;

/** A parsed C2SP tlog-checkpoint. */
export interface Checkpoint {
  /** Unique log identity string (line 1). */
  origin: string;
  /** Tree size — leaf count (line 2). */
  size: number;
  /** The 32-byte Merkle root (decoded from the base64 of line 3). */
  root: Uint8Array;
  /** Any opaque extension lines after line 3 (verbatim, no trailing newline). */
  extensions: string[];
}

/**
 * Encode a {@link Checkpoint} into its C2SP `tlog-checkpoint` body text (the
 * note text that gets signed). The body ends with a trailing newline, as a
 * signed-note's text MUST.
 *
 * @param cp - The checkpoint fields. `root` must be 32 bytes.
 * @returns The checkpoint body string (UTF-8 text, ends in `\n`).
 * @throws {RangeError} If `root` is not 32 bytes or `size` is not a non-negative
 *   integer, or an extension line is empty / contains a newline.
 *
 * @example
 * encodeCheckpoint({ origin: 'awp.example/log', size: 4, root });
 * // 'awp.example/log\n4\n<base64root>\n'
 */
export function encodeCheckpoint(cp: {
  origin: string;
  size: number;
  root: Uint8Array;
  extensions?: string[];
}): string {
  if (cp.root.length !== HASH_SIZE) {
    throw new RangeError(`checkpoint root must be ${HASH_SIZE} bytes (got ${cp.root.length})`);
  }
  if (!Number.isInteger(cp.size) || cp.size < 0) {
    throw new RangeError(`checkpoint size must be a non-negative integer (got ${cp.size})`);
  }
  if (cp.origin.length === 0 || cp.origin.includes('\n')) {
    throw new RangeError('checkpoint origin must be a non-empty single line');
  }
  const lines = [cp.origin, String(cp.size), Buffer.from(cp.root).toString('base64')];
  for (const ext of cp.extensions ?? []) {
    if (ext.length === 0 || ext.includes('\n')) {
      throw new RangeError('checkpoint extension lines must be non-empty and contain no newline');
    }
    lines.push(ext);
  }
  return lines.join('\n') + '\n';
}

/** Result of {@link parseCheckpoint}. */
export type ParseCheckpointResult =
  | { ok: true; checkpoint: Checkpoint }
  | { ok: false; reason: string };

/**
 * Parse a C2SP `tlog-checkpoint` body (the note text) into a {@link Checkpoint}.
 * Validates the three required lines, the decimal size (no leading zeros), and
 * that the root decodes to exactly 32 bytes. Extra lines become `extensions`.
 *
 * @param text - The checkpoint body text (as returned by {@link encodeCheckpoint}
 *   or extracted from a verified note).
 * @returns `{ ok: true, checkpoint }` or `{ ok: false, reason }`.
 *
 * @example
 * const r = parseCheckpoint('awp.example/log\n4\n<base64root>\n');
 * if (r.ok) console.log(r.checkpoint.size); // 4
 */
export function parseCheckpoint(text: string): ParseCheckpointResult {
  // Split on '\n'; a well-formed body ends with '\n', yielding a trailing ''.
  const rawLines = text.split('\n');
  // Drop exactly one trailing '' produced by the final newline, if present.
  if (rawLines.length > 0 && rawLines[rawLines.length - 1] === '') rawLines.pop();
  if (rawLines.length < 3) {
    return { ok: false, reason: 'checkpoint must have at least 3 lines (origin, size, root)' };
  }
  const [origin, sizeLine, rootLine, ...extensions] = rawLines as [string, string, string, ...string[]];
  if (origin.length === 0) {
    return { ok: false, reason: 'checkpoint origin (line 1) is empty' };
  }
  if (!/^(0|[1-9][0-9]*)$/.test(sizeLine)) {
    return { ok: false, reason: `checkpoint size (line 2) must be decimal with no leading zeros, got ${JSON.stringify(sizeLine)}` };
  }
  const size = Number(sizeLine);
  if (!Number.isSafeInteger(size)) {
    return { ok: false, reason: `checkpoint size ${sizeLine} is too large` };
  }
  let root: Buffer;
  try {
    root = Buffer.from(rootLine, 'base64');
  } catch (err) {
    return { ok: false, reason: `checkpoint root (line 3) is not valid base64: ${(err as Error).message}` };
  }
  // Buffer.from is lenient; re-encode to confirm the input was real base64 of 32 bytes.
  if (root.length !== HASH_SIZE || root.toString('base64') !== rootLine) {
    return { ok: false, reason: `checkpoint root must be base64 of exactly ${HASH_SIZE} bytes` };
  }
  for (const ext of extensions) {
    if (ext.length === 0) {
      return { ok: false, reason: 'checkpoint extension lines must be non-empty' };
    }
  }
  return {
    ok: true,
    checkpoint: { origin, size, root: new Uint8Array(root), extensions },
  };
}

/**
 * A signing function injected by the log's key holder: given the exact note text
 * BYTES, return the raw signature (Ed25519: 64 B; ML-DSA: per FIPS 204). The
 * OPEN package never sees the private key.
 */
export type NoteSignFn = (noteTextBytes: Uint8Array) => Uint8Array;

/** A note signer: the log's key name, its public key (for key-ID derivation), and how to sign. */
export interface NoteSigner {
  /** The log's signed-note key name (typically equal to, or tied to, the origin). */
  name: string;
  /** The log's raw public key (Ed25519 32 B or ML-DSA), used to derive the key ID. */
  publicKey: Uint8Array;
  /** Produce a raw signature over the note text bytes. */
  sign: NoteSignFn;
  /** The key's algorithm. Optional: inferred from the public key length. */
  alg?: SignatureAlg;
}

/**
 * The signature-type bytes that enter the key-ID hash for an algorithm:
 * `0x01` for Ed25519 (C2SP), `0xFF || UTF-8(AWP type id)` for ML-DSA (AWP).
 *
 * @param alg - The signature algorithm.
 * @returns The signature-type bytes.
 */
export function noteSignatureType(alg: SignatureAlg): Uint8Array {
  if (alg === 'ed25519') return Uint8Array.of(ED25519_ALG_BYTE);
  return new Uint8Array(
    Buffer.concat([Uint8Array.of(UNASSIGNED_ALG_BYTE), Buffer.from(AWP_NOTE_SIGTYPE_PREFIX + alg, 'utf8')]),
  );
}

/**
 * Resolve the algorithm of a raw note key, checking it against a declared one.
 *
 * @throws {RangeError} If the length matches no algorithm, or not the declared one.
 */
function noteKeyAlg(publicKey: Uint8Array, declared?: SignatureAlg): SignatureAlg {
  const inferred = algForRawPublicKey(publicKey);
  if (inferred === undefined) {
    const lengths = SIGNATURE_ALGS.map((a) => `${ALG_INFO[a].label} ${ALG_INFO[a].rawPublicKeyLength} B`).join(', ');
    throw new RangeError(`raw public key length ${publicKey.length} matches no supported algorithm (${lengths})`);
  }
  if (declared !== undefined && declared !== inferred) {
    throw new RangeError(
      `${ALG_INFO[declared].label} public key must be ${ALG_INFO[declared].rawPublicKeyLength} bytes (got ${publicKey.length})`,
    );
  }
  return inferred;
}

/**
 * Compute the 4-byte signed-note key ID, big-endian:
 * `SHA-256(name || 0x0A || signature type || raw pubkey)[:4]`, where the
 * signature type is {@link noteSignatureType}(alg). For Ed25519 this is exactly
 * the C2SP key ID.
 *
 * @param name - The signed-note key name.
 * @param publicKey - The raw public key (Ed25519 32 B or ML-DSA).
 * @param alg - Optional algorithm; inferred from the key length when omitted.
 * @returns The 4-byte key ID.
 * @throws {RangeError} If the key length matches no supported algorithm (or not `alg`).
 *
 * @example
 * keyId('awp.example/log', pub); // Uint8Array(4)
 */
export function keyId(name: string, publicKey: Uint8Array, alg?: SignatureAlg): Uint8Array {
  const resolved = noteKeyAlg(publicKey, alg);
  const h = createHash('sha256');
  h.update(Buffer.from(name, 'utf8'));
  h.update(Uint8Array.of(0x0a)); // literal newline byte
  h.update(noteSignatureType(resolved)); // signature-type byte(s)
  h.update(publicKey);
  return new Uint8Array(h.digest()).slice(0, 4);
}

/**
 * Sign a note text, producing the C2SP signed-note wire text: the note text, a
 * blank line, then one signature line per signer (in order). Pass an Ed25519
 * and an ML-DSA signer for a hybrid checkpoint. Append more signatures later
 * (e.g. witness cosignatures) with {@link addSignature}.
 *
 * @param noteText - The note text (e.g. a checkpoint body ending in `\n`).
 * @param signer - The log's note signer, or several.
 * @returns The signed-note text.
 * @throws {Error} If `noteText` does not end in a newline (signed-note requires
 *   it) or no signer is given.
 *
 * @example
 * const note = signNote(encodeCheckpoint(cp), signer);
 * const hybrid = signNote(encodeCheckpoint(cp), [edSigner, mlDsaSigner]);
 */
export function signNote(noteText: string, signer: NoteSigner | readonly NoteSigner[]): string {
  if (!noteText.endsWith('\n')) {
    throw new Error('signed-note text must end with a newline (U+000A)');
  }
  const signers = asList(signer);
  if (signers.length === 0) {
    throw new Error('signNote needs at least one signer');
  }
  if (signers.length > MAX_NOTE_SIGNATURES) {
    throw new Error(`signNote accepts at most ${MAX_NOTE_SIGNATURES} signers (got ${signers.length})`);
  }
  const lines = signers.map((s) => signatureLine(noteText, s) + '\n');
  return noteText + '\n' + lines.join('');
}

/**
 * Append an additional signature line (e.g. a witness cosignature) to an
 * existing signed note, over the same note text.
 *
 * @param note - An existing signed-note text.
 * @param signer - Another note signer.
 * @returns The signed note with one more signature line.
 * @throws {Error} If `note` is not a parseable signed note.
 *
 * @example
 * const cosigned = addSignature(note, witnessSigner);
 */
export function addSignature(note: string, signer: NoteSigner): string {
  const split = splitNote(note);
  if (!split.ok) throw new Error(`cannot add signature: ${split.reason}`);
  if (split.signatures.length >= MAX_NOTE_SIGNATURES) {
    throw new Error(`cannot add signature: note already has ${MAX_NOTE_SIGNATURES} signature lines (the maximum)`);
  }
  const sigLine = signatureLine(split.text, signer);
  return note.endsWith('\n') ? note + sigLine + '\n' : note + '\n' + sigLine + '\n';
}

/**
 * Build a single signature line `— <name> <base64(keyID || sig)>` for `noteText`.
 *
 * @param noteText - The note text the signature covers.
 * @param signer - The note signer.
 * @returns The signature line (without trailing newline).
 */
function signatureLine(noteText: string, signer: NoteSigner): string {
  const alg = noteKeyAlg(signer.publicKey, signer.alg);
  const id = keyId(signer.name, signer.publicKey, alg);
  const sig = signer.sign(new TextEncoder().encode(noteText));
  const expected = ALG_INFO[alg].signatureLength;
  if (sig.length !== expected) {
    throw new Error(`${ALG_INFO[alg].label} signature must be ${expected} bytes (got ${sig.length})`);
  }
  const blob = Buffer.concat([Buffer.from(id), Buffer.from(sig)]);
  return `${EM_DASH} ${signer.name} ${blob.toString('base64')}`;
}

/** A parsed signature line from a signed note. */
export interface NoteSignature {
  /** The key name on the signature line. */
  name: string;
  /** The 4-byte key ID (first 4 bytes of the decoded blob). */
  keyId: Uint8Array;
  /** The raw signature bytes (the rest of the decoded blob). */
  signature: Uint8Array;
}

/** Result of {@link splitNote}: the note text plus its parsed signature lines. */
export type SplitNoteResult =
  | { ok: true; text: string; signatures: NoteSignature[] }
  | { ok: false; reason: string };

/**
 * Split a signed note into its note text and its signature lines WITHOUT
 * verifying any signature. Validates the structural shape: text, a blank line,
 * then one or more `— name base64` lines.
 *
 * @param note - The signed-note text.
 * @returns `{ ok: true, text, signatures }` or `{ ok: false, reason }`.
 */
export function splitNote(note: string): SplitNoteResult {
  // The note text is everything up to and including the newline that precedes
  // the blank separator line. Signed-note: text, blank line, signature lines.
  const sep = note.indexOf('\n\n');
  if (sep === -1) {
    return { ok: false, reason: 'signed note has no blank line separating text from signatures' };
  }
  const text = note.slice(0, sep + 1); // include the text's terminating newline
  const sigBlock = note.slice(sep + 2); // after the blank line
  const sigLines = sigBlock.split('\n').filter((l) => l.length > 0);
  if (sigLines.length === 0) {
    return { ok: false, reason: 'signed note has no signature lines' };
  }
  if (sigLines.length > MAX_NOTE_SIGNATURES) {
    return { ok: false, reason: `signed note has ${sigLines.length} signature lines; at most ${MAX_NOTE_SIGNATURES} are accepted` };
  }
  const signatures: NoteSignature[] = [];
  for (const line of sigLines) {
    const parsed = parseSignatureLine(line);
    if (!parsed.ok) return { ok: false, reason: parsed.reason };
    signatures.push(parsed.signature);
  }
  return { ok: true, text, signatures };
}

/** Parse one `— name base64(keyID||sig)` signature line. */
function parseSignatureLine(
  line: string,
): { ok: true; signature: NoteSignature } | { ok: false; reason: string } {
  if (!line.startsWith(EM_DASH + ' ')) {
    return { ok: false, reason: `signature line must start with "${EM_DASH} ", got ${JSON.stringify(line.slice(0, 4))}` };
  }
  const rest = line.slice(2); // drop em dash + space
  const lastSpace = rest.lastIndexOf(' ');
  if (lastSpace === -1) {
    return { ok: false, reason: 'signature line missing the base64 field' };
  }
  const name = rest.slice(0, lastSpace);
  const b64 = rest.slice(lastSpace + 1);
  if (name.length === 0) {
    return { ok: false, reason: 'signature line has an empty key name' };
  }
  let blob: Buffer;
  try {
    blob = Buffer.from(b64, 'base64');
  } catch (err) {
    return { ok: false, reason: `signature base64 invalid: ${(err as Error).message}` };
  }
  if (blob.toString('base64') !== b64 || blob.length < 4) {
    return { ok: false, reason: 'signature blob must be base64 of at least 4 bytes (keyID || sig)' };
  }
  return {
    ok: true,
    signature: {
      name,
      keyId: new Uint8Array(blob.subarray(0, 4)),
      signature: new Uint8Array(blob.subarray(4)),
    },
  };
}

/** A public key + its expected name, for {@link verifyNote}. */
export interface NoteVerifier {
  /** The expected signed-note key name. */
  name: string;
  /** The log's raw public key (Ed25519 32 B or ML-DSA). */
  publicKey: Uint8Array;
  /** The key's algorithm. Optional: inferred from the public key length. */
  alg?: SignatureAlg;
}

/** A single named check result, mirroring the AW-2/AW-3 per-check report contract. */
export interface NoteCheck {
  /** Check name, e.g. `"note-shape"`, `"key-id"`, `"signature"`. */
  name: string;
  /** Whether the check passed. */
  ok: boolean;
  /** One-line human reason (always present). */
  reason: string;
}

/** Result of {@link verifyNote}. */
export type VerifyNoteResult =
  | { ok: true; checks: NoteCheck[]; text: string }
  | { ok: false; checks: NoteCheck[] };

/**
 * Verify a C2SP signed note FAIL-CLOSED against one or more pinned verifiers
 * (name + public key). When several are given, EVERY one must verify — a hybrid
 * checkpoint with its ML-DSA line stripped fails for a verifier that pinned the
 * ML-DSA key. Reports each check by name:
 *
 *  1. `note-shape` — the note splits into text + 1..{@link MAX_NOTE_SIGNATURES}
 *                    well-formed signature lines;
 *  2. `key-id`     — for every verifier, a signature line matches the expected
 *                    name AND its 4-byte key ID equals `keyId(name, publicKey)`;
 *  3. `signature`  — each of those signatures verifies over the note TEXT bytes.
 *
 * Signature lines from keys not pinned here are ignored (C2SP: verifiers MUST
 * ignore signatures from unknown keys). A tampered checkpoint body changes the
 * note text, so every signature fails. A wrong key fails `key-id`/`signature`.
 * An ML-DSA verifier on a runtime without ML-DSA fails `signature`, naming the
 * runtime requirement.
 *
 * @param note - The signed-note text.
 * @param verifier - The expected name + raw public key, or several.
 * @returns Per-check list, plus the verified note text on success.
 *
 * @example
 * const r = verifyNote(note, { name: 'awp.example/log', publicKey });
 * const h = verifyNote(note, [edVerifier, mlDsaVerifier]);
 * if (r.ok) console.log(parseCheckpoint(r.text));
 */
export function verifyNote(note: string, verifier: NoteVerifier | readonly NoteVerifier[]): VerifyNoteResult {
  const checks: NoteCheck[] = [];
  const verifiers = asList(verifier);

  const split = splitNote(note);
  if (!split.ok) {
    checks.push({ name: 'note-shape', ok: false, reason: split.reason });
    return { ok: false, checks };
  }
  checks.push({ name: 'note-shape', ok: true, reason: `well-formed signed note with ${split.signatures.length} signature(s)` });

  if (verifiers.length === 0) {
    checks.push({ name: 'key-id', ok: false, reason: 'no verifier key supplied' });
    return { ok: false, checks };
  }
  const multi = verifiers.length > 1;

  // 2. key-id: every pinned verifier has a matching signature line.
  const matched: { verifier: NoteVerifier; alg: SignatureAlg; signature: NoteSignature }[] = [];
  for (const v of verifiers) {
    let alg: SignatureAlg;
    let expectedId: Uint8Array;
    try {
      alg = noteKeyAlg(v.publicKey, v.alg);
      expectedId = keyId(v.name, v.publicKey, alg);
    } catch (err) {
      checks.push({ name: 'key-id', ok: false, reason: `invalid verifier key: ${(err as Error).message}` });
      return { ok: false, checks };
    }
    const candidate = split.signatures.find((s) => s.name === v.name && bytesEqual(s.keyId, expectedId));
    if (candidate === undefined) {
      checks.push({
        name: 'key-id',
        ok: false,
        reason:
          `no signature line matches name "${v.name}" with the expected key ID` +
          (multi ? ` (${ALG_INFO[alg].label} key)` : ''),
      });
      return { ok: false, checks };
    }
    matched.push({ verifier: v, alg, signature: candidate });
  }
  const names = [...new Set(verifiers.map((v) => v.name))].map((n) => `"${n}"`).join(', ');
  checks.push({
    name: 'key-id',
    ok: true,
    reason: multi
      ? `signature lines for ${names} match the expected key IDs (${matched.map((m) => ALG_INFO[m.alg].label).join(' + ')})`
      : `signature line for ${names} matches the expected key ID`,
  });

  // 3. signature: each matched line verifies over the note text.
  const textBytes = new TextEncoder().encode(split.text);
  const resolved: ResolvedPublicKey[] = [];
  for (const m of matched) {
    let key: ResolvedPublicKey;
    try {
      key = resolvePublicKeyInput(m.verifier.publicKey);
    } catch (err) {
      checks.push({ name: 'signature', ok: false, reason: `invalid public key: ${(err as Error).message}` });
      return { ok: false, checks };
    }
    if (!verifySignature(key, textBytes, m.signature.signature)) {
      checks.push({
        name: 'signature',
        ok: false,
        reason: `${ALG_INFO[m.alg].label} signature did not verify over the note text (tampered checkpoint or wrong key)`,
      });
      return { ok: false, checks };
    }
    resolved.push(key);
  }
  checks.push({
    name: 'signature',
    ok: true,
    reason: multi
      ? `all ${resolved.length} pinned keys verified over the note text: ${resolved.map((k) => ALG_INFO[k.alg].label).join(' + ')}${noteAssurance(resolved)}`
      : `${ALG_INFO[resolved[0]!.alg].label} signature verified over the note text`,
  });

  return { ok: true, checks, text: split.text };
}

// ---------------------------------------------------------------------------
// Internal helpers + test-only signer.
// ---------------------------------------------------------------------------

/** `T | readonly T[]` → `readonly T[]` (Array.isArray does not narrow readonly arrays). */
function asList<T extends object>(value: T | readonly T[]): readonly T[] {
  return Array.isArray(value) ? (value as readonly T[]) : [value as T];
}

/** `" (hybrid: classical + post-quantum)"` etc., for a verified key set. */
function noteAssurance(keys: readonly ResolvedPublicKey[]): string {
  const pq = keys.some((k) => ALG_INFO[k.alg].postQuantum);
  const classical = keys.some((k) => !ALG_INFO[k.alg].postQuantum);
  if (pq && classical) return ' (hybrid: classical + post-quantum)';
  if (pq) return ' (post-quantum)';
  return '';
}

/** Length-checked byte equality. */
function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Create an in-process {@link NoteSigner} + a matching {@link NoteVerifier}
 * for tests and committed vectors ONLY. Real logs inject their own signer; the
 * OPEN package never generates or holds production keys.
 *
 * @param name - The signed-note key name to use.
 * @param alg - The algorithm (default `ed25519`; ML-DSA needs Node ≥ 24.7).
 * @returns `{ signer, verifier, publicKey, privateKey }`.
 * @throws {UnsupportedRuntimeError} For ML-DSA on a runtime without it.
 *
 * @example
 * const { signer, verifier } = createTestNoteSigner('awp.example/log');
 * const note = signNote(encodeCheckpoint(cp), signer);
 * verifyNote(note, verifier).ok; // true
 */
export function createTestNoteSigner(
  name: string,
  alg: SignatureAlg = 'ed25519',
): {
  signer: NoteSigner;
  verifier: NoteVerifier;
  publicKey: Uint8Array;
  privateKey: KeyObject;
} {
  const { publicKey, privateKey } = generateTestKeyPair(alg);
  const rawPub = resolvePublicKeyInput(publicKey).raw;
  const signer: NoteSigner = {
    name,
    publicKey: rawPub,
    alg,
    sign: (bytes: Uint8Array): Uint8Array => new Uint8Array(nodeSign(null, bytes, privateKey)),
  };
  return {
    signer,
    verifier: { name, publicKey: rawPub, alg },
    publicKey: rawPub,
    privateKey,
  };
}
