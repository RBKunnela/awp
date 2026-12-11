# Changelog

## Unreleased

**Fix: receipts for the last leaf of a tree failed `inclusion`.** The verifier's
audit-path depth check (0.3.0 hardening F4) computed depth 0 whenever the leaf
was the last leaf of the tree (leaf 1 of 2, leaf 4 of 5, …), so honest
receipts from checkpoint-per-receipt producers failed from the second receipt
on. The check now uses `inclusionPathLength(index, size)` (new export from
`log`), which walks the same subtree split as `buildInclusionProof` and is
tested against it for every leaf of trees 1..70. Wrong-depth proofs are still
rejected.

**Post-quantum hybrid signatures (Ed25519 + ML-DSA-87).** Additive and
wire-compatible; see `docs/spec/AWP-PQ-hybrid.md`.

- New `crypto` module (`agent-witness-protocol/crypto`): algorithm registry for
  Ed25519 and ML-DSA-44/65/87 (NIST FIPS 204), key resolution from raw / DER /
  PEM / KeyObject, `mlDsaSupported()`. ML-DSA uses native `node:crypto`
  (Node.js ≥ 24.7 / OpenSSL ≥ 3.5); no new dependency.
- `signEnvelope(record, signers[])` signs the same PAE with several keys.
  `verifyEnvelope(env, keys[], { requireAlgs })` requires EVERY pinned key to
  verify; stripping the ML-DSA signature fails for a verifier that pinned it.
- Checkpoints: `signNote` / `checkpoint()` accept several signers; ML-DSA lines
  use C2SP signature type `0xFF` + the AWP type id
  `https://awp.paybotfin.com/signed-note/v1/ml-dsa-87`. `verifyNote` accepts
  several verifiers (all must verify). Ed25519-only verifiers ignore the ML-DSA
  line, per C2SP.
- `verify()`: `publicKey` and `pinnedLogKey` accept arrays; new `requireAlgs`
  policy (applies to envelope and checkpoint).
- CLI: `--pubkey` and `--log-pubkey` are repeatable; new `--require-alg <alg>`.
- On a runtime without ML-DSA, an ML-DSA key FAILS verification with the
  requirement named — never a silent pass.
- Hardening: verification and `signerFromPrivateKey` now reject key types other
  than Ed25519 / ML-DSA (RSA, ECDSA, Ed448 keys were previously passed through
  to `crypto.verify`); envelopes are capped at 16 signatures and notes at 100
  signature lines.
- Sample: `samples/pq-hybrid/` (test keys only). CI also runs on Node.js 24.

## 0.3.0 — 2026-10-01

**SECURITY — pin-or-fail trust model (breaking).** Verification no longer
accepts any trust root from the file being verified. Seven forgery classes
found by an internal red-team program (static review + adversarial model pass,
each demonstrated with an executable PoC before the fix) now fail closed:

- `verify()` / CLI require an operator-pinned transparency-log key
  (`pinnedLogKey` / `--log-pubkey`) for any receipt carrying a checkpoint; the
  embedded checkpoint key must match the pin bytewise. Unpinned → FAIL.
- Keys embedded in the input file (`public_key_pem` / `public_key_raw_base64`)
  are refused unless the caller passes `--allow-embedded-key` (demo opt-in).
- The unsigned `checkpoint_root` convenience field is never trusted as a
  binding root (zero-crypto bypass class); inclusion proofs fold only against
  the SIGNED checkpoint root; anchors bind to the signed root or to the
  recomputed legacy `record_commitment`.
- An embedded RFC 3161 trust anchor can no longer confer `qualified` eIDAS
  weight — operator pin only. OTS Bitcoin attestations are reported as CLAIMS
  ("offline verifier did not consult the chain"), never "confirmed".
- `--require-confirmed-anchor` fails all OTS anchors honestly (an offline
  verifier cannot prove Bitcoin inclusion for any proof, real or fabricated).
- Hostile receipts can no longer crash the verifier — malformed inputs
  (e.g. `"checkpoint": null`) return clean FAIL reports.
- DoS caps: inclusion sibling count must equal the RFC 9162 audit-path depth
  for `(leafIndex, treeSize)`; tree size capped at 2^40; siblings capped at 64;
  CLI input capped at 10MB. A 5M-sibling hostile proof (473MB, ~27s CPU, 4.8GB
  RSS on 0.2.1) is now rejected in milliseconds / at the door.
- New flags: `--log-pubkey`, `--log-origin`, `--require-confirmed-anchor`,
  `--allow-embedded-key`. Value flags reject `--`-prefixed values.

New adversarial regression suite: `test/adversarial/` (15 attack tests — each
asserts that a previously-demonstrated exploit is refused). Suite total 383.

## 0.2.1 — 2026-07-31

- **samples/receipts/** full offline-verifiable bundles for **pay · doc · principal · composite** (`npx awp verify samples/receipts/<profile>.json`)
- `npm run gen:multi-profile-receipts` generator
- docs: multi-profile user guide; packaging ADR; every-action ledger pointer
- Chefe 1069 / 1072 / 1081


- samples/receipts: full offline verify bundles for pay/doc/principal/composite (Chefe 1072)
- tools/generate-multi-profile-receipts.mjs + npm run gen:multi-profile-receipts

- samples/profiles: pay · doc · principal · composite predicate examples + README (Chefe 1069)
- docs: multi-profile user guide section; ticket TICKET-AWP-MULTI-PROFILE-EMIT-001


All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Versioning policy

- **npm SemVer** (`0.2.0` …) tracks the **code** axis: verifier fixes, additive schema, tooling.
- **`/vN` in `predicateType` and schema `$id`** tracks the **wire-format** axis. `/v1` is frozen at first public publish. Removing a claim-class is a wire break → `/v2`.

## [0.2.0] — 2026-06-29

### Added

- Wire protocol namespace (interim production host, no `.dev`): `https://awp.paybotfin.com/witness-record/v1` (predicateType + schema `$id`; DNS + Worker live).
- GitHub Actions CI on `main` (lint → typecheck → build → test) with Node 20.
- `SECURITY.md` — supported versions, disclosure path, honesty boundary for verification claims.
- `NOTICE` — copyright and dual-license attribution (code Apache-2.0; spec CC-BY-4.0).
- `CONTRIBUTING.md` — build/test/PR expectations and conventional commits.
- Release hygiene: package `repository` / `homepage` / `bugs` / `author` metadata; `prepublishOnly` runs build + test.

### Changed

- Package version bumped to **0.2.0** for first public-release hygiene (namespace finalization is a breaking wire-identity change from placeholder).
- `.gitignore` excludes large video assets under `docs/videos/` (hosted on YouTube).

### Security

- Documented that `awp verify` proves **integrity-since-witness only** — not authenticity-at-origin, completeness, or identity. Verification is best-effort cryptographic re-performance.

## [0.1.1] — prior

Internal / pre-public development line (schema, DSSE + in-toto envelope, RFC 9162 log, anchors, CLI).

[0.2.0]: https://github.com/RBKunnela/awp/compare/v0.1.1...v0.2.0
