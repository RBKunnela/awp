# AWP post-quantum hybrid profile (Ed25519 + ML-DSA)

| | |
|---|---|
| **Applies to** | AWP v0.1 wire format (`https://awp.paybotfin.com/witness-record/v1`) |
| **Status** | Draft / Experimental — additive, wire-compatible |
| **Reference implementation** | `agent-witness-protocol` (this repository), `src/crypto/keys.ts`, `src/envelope/dsse.ts`, `src/log/checkpoint.ts` |

## 1. Why

An AWP receipt is long-lived evidence: it is meant to be re-verified years after
the event it witnesses. Ed25519, like every elliptic-curve and RSA signature, can
be forged by a cryptographically relevant quantum computer. For a receipt the
risk is not "decrypt later" (nothing in a receipt is encrypted) but
**"forge later"**: once Ed25519 falls, anyone could mint a receipt or checkpoint
that a classical-only verifier accepts.

This profile adds **ML-DSA** (NIST FIPS 204) signatures **alongside** the
existing Ed25519 ones. ML-DSA-87 is the parameter set NSA's CNSA 2.0 suite
selects for signatures; this profile uses it by default. "Aligned with CNSA 2.0's
signature choice" is the only claim this profile makes — the reference
implementation is not a FIPS 140 validated module, and AWP is not a National
Security System.

Design rules:

1. **Hybrid, not replacement.** Every artifact keeps its Ed25519 signature and
   gains an ML-DSA signature over the **same bytes**. An attacker must break both.
2. **No new wire format.** DSSE envelopes already carry a list of signatures; C2SP
   signed notes already carry a list of signature lines. Nothing in the
   `WitnessRecord` schema, the in-toto Statement, the receipt layout or the
   `checkpoint` block changes.
3. **Old verifiers keep working.** A verifier that knows only Ed25519 still
   verifies a hybrid receipt (with classical assurance only).
4. **No silent downgrade.** A verifier that pins the ML-DSA key requires the
   ML-DSA signature; stripping it fails verification.

## 2. Algorithms

| id | standard | raw public key | signature | post-quantum |
|---|---|---:|---:|:---:|
| `ed25519` | RFC 8032 (PureEdDSA) | 32 B | 64 B | no |
| `ml-dsa-44` | FIPS 204, category 2 | 1312 B | 2420 B | yes |
| `ml-dsa-65` | FIPS 204, category 3 | 1952 B | 3309 B | yes |
| `ml-dsa-87` | FIPS 204, category 5 (CNSA 2.0) | 2592 B | 4627 B | yes |

- ML-DSA is used in its **pure** form with an **empty context string**
  (FIPS 204 `ML-DSA.Sign(sk, M, ctx = "")`), over exactly the bytes Ed25519 signs.
  No pre-hash (HashML-DSA is not used).
- ML-DSA signing is hedged (randomized) by default: two signatures over the same
  bytes differ, and both verify.
- Public keys are carried as raw FIPS 204 encodings or as SubjectPublicKeyInfo
  (OIDs `2.16.840.1.101.3.4.3.17/18/19`, RFC 9881). An implementation infers the
  algorithm of a raw key from its length.
- Any other key type (RSA, ECDSA, Ed448, …) is rejected by the verifier.

**Recommendation:** issuers and logs use `ml-dsa-87`. `ml-dsa-44` and `ml-dsa-65`
verify, but carry no CNSA 2.0 alignment.

## 3. DSSE envelope (receipt signature)

A hybrid envelope has two entries in `signatures`, both over
`PAE(payloadType, payload)`:

```json
{
  "payload": "<base64 statement>",
  "payloadType": "application/vnd.in-toto+json",
  "signatures": [
    { "keyid": "issuer-ed25519",   "sig": "<base64, 64 bytes>" },
    { "keyid": "issuer-ml-dsa-87", "sig": "<base64, 4627 bytes>" }
  ]
}
```

`keyid` stays an optional, untrusted hint. A verifier never selects a key by
`keyid`; it tries every pinned key against every signature of the right length.

**Verification rule.** Given a set of pinned keys, verification passes only if
**every** pinned key verifies at least one signature (DSSE's `(t, n)` threshold
with `t = n`). An envelope may carry at most 16 signatures.

## 4. Checkpoint (C2SP signed note)

A hybrid checkpoint has two signature lines under the same key name, both over the
note text (the `tlog-checkpoint` body):

```
awp.example/log
4
<base64 root>

— awp.example/log <base64(keyID_ed25519 || 64-byte signature)>
— awp.example/log <base64(keyID_mldsa87 || 4627-byte signature)>
```

Key IDs:

```
Ed25519 (C2SP):   keyID = SHA-256(name || 0x0A || 0x01 || 32-byte pubkey)[:4]
ML-DSA  (AWP):    keyID = SHA-256(name || 0x0A || 0xFF || typeID || raw pubkey)[:4]
                  typeID = UTF-8 "https://awp.paybotfin.com/signed-note/v1/ml-dsa-87"
                           (…/ml-dsa-44, …/ml-dsa-65 for the other parameter sets)
```

C2SP `signed-note` assigns no identifier byte to plain ML-DSA note signatures
(`0x06` is reserved for timestamped ML-DSA-44 *cosignatures*). It reserves `0xFF`
for unassigned types and recommends following it with a longer identifier unlikely
to collide; AWP does that. If C2SP later assigns a byte, a new AWP type id will be
introduced; this one stays valid.

C2SP requires verifiers to ignore signature lines from unknown keys, so a
verifier that knows only Ed25519 ignores the ML-DSA line and verifies the note as
before. A note may carry at most 100 signature lines.

The receipt's `checkpoint` block is unchanged: `publicKeyB64` remains the log's
**Ed25519** key. The log's ML-DSA key is distributed out of band and pinned by the
verifier, like the Ed25519 key already is (pin-or-fail).

## 5. Verifier policy — what each pinning choice proves

| Verifier pins | Hybrid receipt | Receipt with ML-DSA signature stripped | Assurance |
|---|---|---|---|
| Ed25519 keys only | PASS | PASS | classical only (forgeable once Ed25519 falls) |
| Ed25519 + ML-DSA keys | PASS | **FAIL** | hybrid: an attacker must break both |
| ML-DSA keys only | envelope: PASS; with a checkpoint: **FAIL** unless the Ed25519 log key is also pinned (see below) | **FAIL** | post-quantum only (envelope) |
| any, plus `--require-alg ml-dsa-87` with no ML-DSA key | **FAIL** | **FAIL** | refuses classical-only assurance |

The receipt's `checkpoint` block names the log's Ed25519 key (`publicKeyB64`), and
pin-or-fail requires that key to be among the pinned log keys. Ed25519-only
verification of a receipt with a checkpoint therefore still passes (classical
assurance). For post-quantum assurance on such a receipt, pin the Ed25519 **and**
the ML-DSA log keys; pinning only the ML-DSA log key fails the `checkpoint` check.

`--require-alg ml-dsa-87` (library: `requireAlgs: ['ml-dsa-87']`) applies to the
envelope **and**, when the receipt has one, to the checkpoint: a forged checkpoint
could fake inclusion and the time bound, so post-quantum assurance needs both.

Reports name what was verified (`Ed25519 + ML-DSA-87 (hybrid: classical +
post-quantum)`) and never claim post-quantum assurance when only Ed25519 was
checked.

## 6. Runtime

The reference verifier uses Node.js's built-in `node:crypto`; there is no
third-party cryptography dependency.

- Ed25519: every supported Node.js.
- ML-DSA: **Node.js ≥ 24.7** built with OpenSSL ≥ 3.5.

On an older runtime, any ML-DSA key **fails** verification with the requirement
named in the report. It is never skipped and never treated as a pass.

## 7. Keys

Generate an ML-DSA-87 key pair with OpenSSL ≥ 3.5:

```bash
openssl genpkey -algorithm ml-dsa-87 -out issuer-ml-dsa-87.key
openssl pkey -in issuer-ml-dsa-87.key -pubout -out issuer-ml-dsa-87.pub.pem
```

or with Node.js ≥ 24.7:

```bash
node -e "const c=require('node:crypto');const k=c.generateKeyPairSync('ml-dsa-87');
require('node:fs').writeFileSync('issuer-ml-dsa-87.key',k.privateKey.export({type:'pkcs8',format:'pem'}));
require('node:fs').writeFileSync('issuer-ml-dsa-87.pub.pem',k.publicKey.export({type:'spki',format:'pem'}))"
```

Producers sign through injected signers, as before:

```ts
import { signEnvelope, signerFromPrivateKey, checkpoint } from 'agent-witness-protocol';

const envelope = signEnvelope(record, [
  signerFromPrivateKey(ed25519PrivateKeyPem, 'issuer-ed25519'),
  signerFromPrivateKey(mlDsa87PrivateKeyPem, 'issuer-ml-dsa-87'),
]);
const cp = checkpoint(log, [logEd25519NoteSigner, logMlDsa87NoteSigner]);
```

A KMS/HSM signer sets `alg: 'ml-dsa-87'` so a wrong-length signature is caught at
signing time.

## 8. Size

An ML-DSA-87 signature is 4627 bytes (about 6.2 KB in base64). A hybrid receipt
carries two of them (envelope + checkpoint): the committed sample
`samples/pq-hybrid/receipt.json` is about 16.5 KB, against about 4 KB for the
Ed25519-only `samples/receipt.json`.

## 9. What this profile does not cover

- **RFC 3161 time-stamp tokens** are signed by the TSA's own key (RSA/ECDSA today).
  Their time-bound weight is only as quantum-safe as the TSA's algorithm. AWP
  cannot change that; it reports the TSA's weight honestly.
- **OpenTimestamps** anchors are hash-based (SHA-256 commitments into Bitcoin) and
  need no change.
- **Hashes.** Merkle trees, record commitments and key IDs use SHA-256. Quantum
  search does not break SHA-256's collision or preimage resistance in practice;
  CNSA 2.0 prefers SHA-384/512, which would be a separate, breaking wire change.
- **Key exchange / TLS** is outside AWP (receipts are signed, not encrypted).
  Systems that transport receipts should prefer hybrid ML-KEM key exchange in TLS.
- **Composite signatures** (IETF LAMPS composite ML-DSA) were considered and not
  used: two independent signatures keep DSSE and C2SP unchanged and keep existing
  verifiers working.

## 10. Migration

1. **Now:** issuers and logs sign hybrid (Ed25519 + ML-DSA-87). Publish the
   ML-DSA public keys next to the Ed25519 ones.
2. **Auditors:** pin both keys and pass `--require-alg ml-dsa-87`.
3. **Later:** once verifiers run on ML-DSA-capable runtimes, the Ed25519 signature
   can be kept for compatibility (it is cheap) or dropped; dropping it is a
   separate decision.

## 11. Try it

```bash
npx awp verify samples/pq-hybrid/receipt.json \
  --pubkey samples/pq-hybrid/issuer-ed25519.pub.pem \
  --pubkey samples/pq-hybrid/issuer-ml-dsa-87.pub.pem \
  --log-pubkey samples/pq-hybrid/log-ed25519.pub.b64 \
  --log-pubkey samples/pq-hybrid/log-ml-dsa-87.pub.pem \
  --require-alg ml-dsa-87
# → RESULT: PASS   (Node.js ≥ 24.7)
```

The sample uses **test keys only** (fixed seeds in
`test/verify/fixtures/generate-pq-hybrid-receipt.mjs`).
