# Changelog

## Unreleased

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
