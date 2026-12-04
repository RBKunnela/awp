/**
 * Regenerate the post-quantum HYBRID sample receipt from the compiled library.
 *
 *   npm run build && node test/verify/fixtures/generate-pq-hybrid-receipt.mjs
 *
 * Needs Node.js >= 24.7 built with OpenSSL >= 3.5 (native ML-DSA).
 *
 * Produces samples/pq-hybrid/:
 *   - receipt.json               a full receipt whose DSSE envelope carries TWO
 *                                signatures (Ed25519 + ML-DSA-87) over the same
 *                                PAE, and whose C2SP checkpoint carries TWO
 *                                signature lines (Ed25519 + ML-DSA-87) over the
 *                                same note text; plus an RFC 9162 inclusion proof
 *                                and an OpenTimestamps anchor (test attestation).
 *   - issuer-ed25519.pub.pem     the envelope (issuer) Ed25519 public key
 *   - issuer-ml-dsa-87.pub.pem   the envelope (issuer) ML-DSA-87 public key
 *   - log-ed25519.pub.b64        the transparency-log Ed25519 public key (raw, base64)
 *   - log-ml-dsa-87.pub.pem      the transparency-log ML-DSA-87 public key
 *
 * Keys are DETERMINISTIC test keys (fixed seeds below — never use them for
 * anything real). Ed25519 signatures are deterministic; ML-DSA signatures are
 * hedged (randomized), so re-running this script changes the ML-DSA signature
 * bytes but not the keys, and every regenerated receipt verifies the same way.
 *
 * Verify it (both keys pinned, post-quantum required):
 *   npx awp verify samples/pq-hybrid/receipt.json \
 *     --pubkey samples/pq-hybrid/issuer-ed25519.pub.pem \
 *     --pubkey samples/pq-hybrid/issuer-ml-dsa-87.pub.pem \
 *     --log-pubkey samples/pq-hybrid/log-ed25519.pub.b64 \
 *     --log-pubkey samples/pq-hybrid/log-ml-dsa-87.pub.pem \
 *     --require-alg ml-dsa-87
 */
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { createPrivateKey, createPublicKey, sign as nodeSign } from 'node:crypto';
import {
  signEnvelope,
  signerFromPrivateKey,
  ReferenceLog,
  checkpoint,
  proof,
  buildTestOtsProof,
  mlDsaSupported,
  resolvePublicKeyInput,
  ML_DSA_RUNTIME_REQUIREMENT,
} from '../../../dist/index.js';

if (!mlDsaSupported()) {
  console.error(`cannot generate the hybrid sample: ${ML_DSA_RUNTIME_REQUIREMENT}`);
  process.exit(1);
}

const here = dirname(fileURLToPath(import.meta.url));
const schemaVectors = join(here, '..', '..', 'schema', 'vectors');
const outDir = join(here, '..', '..', '..', 'samples', 'pq-hybrid');

/** 32 bytes of a seed string. */
function seed32(text) {
  const seed = Buffer.from(text, 'utf8').subarray(0, 32);
  if (seed.length !== 32) throw new Error('seed must be >= 32 bytes');
  return seed;
}

/** Deterministic Ed25519 key from a seed (PKCS#8 DER, RFC 8410). */
function ed25519FromSeed(text) {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed32(text)]);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

/** Deterministic ML-DSA-87 key from a seed (PKCS#8 DER, seed-only form, RFC 9881). */
function mlDsa87FromSeed(text) {
  const der = Buffer.concat([Buffer.from('3034020100300b060960864801650304031304228020', 'hex'), seed32(text)]);
  const privateKey = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

/** A NoteSigner over a key pair. */
function noteSigner(name, pair) {
  const { alg, raw } = resolvePublicKeyInput(pair.publicKey);
  return {
    name,
    publicKey: raw,
    alg,
    sign: (bytes) => new Uint8Array(nodeSign(null, bytes, pair.privateKey)),
  };
}

// ── 1. The record, signed by the issuer with BOTH keys (hybrid envelope). ────
const record = JSON.parse(readFileSync(join(schemaVectors, 'valid-pay.json'), 'utf8'));
const issuerEd = ed25519FromSeed('awp-pq-hybrid-issuer-ed25519-seed!!');
const issuerPq = mlDsa87FromSeed('awp-pq-hybrid-issuer-mldsa87-seed!!');
const envelope = signEnvelope(record, [
  signerFromPrivateKey(issuerEd.privateKey, 'awp-pq-sample-issuer-ed25519'),
  signerFromPrivateKey(issuerPq.privateKey, 'awp-pq-sample-issuer-ml-dsa-87'),
]);

// ── 2. A four-leaf reference log containing our record's leaf. ───────────────
const ORIGIN = 'awp.example/pq-hybrid-log';
const log = new ReferenceLog(ORIGIN, { checkpointEvery: 4 });
log.append(Buffer.from('awp-pq-sample-sibling-leaf-0', 'utf8'));
const ourIndex = log.append(Buffer.from(envelope.payload, 'base64'));
log.append(Buffer.from('awp-pq-sample-sibling-leaf-2', 'utf8'));
log.append(Buffer.from('awp-pq-sample-sibling-leaf-3', 'utf8'));

// ── 3. A hybrid checkpoint: one Ed25519 line + one ML-DSA-87 line. ───────────
const logEd = ed25519FromSeed('awp-pq-hybrid-logsign-ed25519-seed');
const logPq = mlDsa87FromSeed('awp-pq-hybrid-logsign-mldsa87-seed!');
const logEdSigner = noteSigner(ORIGIN, logEd);
const cp = checkpoint(log, [logEdSigner, noteSigner(ORIGIN, logPq)]);

// ── 4. OTS anchor over the checkpoint root (confirmed test attestation). ─────
const otsProof = buildTestOtsProof(Buffer.from(cp.rootHex, 'hex'), { confirmed: true, height: 842000 });
const anchors = [{ type: 'ots', checkpoint_root: cp.rootHex, ots_proof_b64: otsProof.toString('base64'), pending: false }];

// ── 5. Assemble + write. ─────────────────────────────────────────────────────
const bundle = proof(ourIndex, {
  store: log,
  record,
  envelope,
  signerPublicKey: logEdSigner.publicKey, // primary (Ed25519) log key, informational
  checkpoint: cp,
  anchors,
});
const receiptOut = {
  _comment:
    'AWP post-quantum HYBRID sample (TEST KEYS ONLY): the DSSE envelope carries an Ed25519 AND an ML-DSA-87 signature over the same PAE; the C2SP checkpoint carries an Ed25519 AND an ML-DSA-87 signature line over the same note text. Pin all four keys in this folder and pass --require-alg ml-dsa-87 for post-quantum assurance. Reproduce with test/verify/fixtures/generate-pq-hybrid-receipt.mjs (Node >= 24.7).',
  ...bundle,
};

mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'receipt.json'), JSON.stringify(receiptOut, null, 2) + '\n');
writeFileSync(join(outDir, 'issuer-ed25519.pub.pem'), issuerEd.publicKey.export({ type: 'spki', format: 'pem' }));
writeFileSync(join(outDir, 'issuer-ml-dsa-87.pub.pem'), issuerPq.publicKey.export({ type: 'spki', format: 'pem' }));
writeFileSync(join(outDir, 'log-ed25519.pub.b64'), Buffer.from(logEdSigner.publicKey).toString('base64') + '\n');
writeFileSync(join(outDir, 'log-ml-dsa-87.pub.pem'), logPq.publicKey.export({ type: 'spki', format: 'pem' }));

console.log('wrote samples/pq-hybrid/{receipt.json, issuer-*.pub.pem, log-*.pub.*}');
console.log('envelope signatures =', envelope.signatures.map((s) => Buffer.from(s.sig, 'base64').length).join(' + '), 'bytes');
console.log('checkpoint          = size', cp.size, 'root', cp.rootHex.slice(0, 16) + '…');
