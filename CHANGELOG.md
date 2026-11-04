# Changelog

## Unreleased

## 0.3.0 — 2026-11-04

- Security: pin Zod 4.6.7 (patched for [GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5)) and bound all five record arrays before element validation. Bound DSSE signatures, receipt anchors and wire inclusion siblings before iteration. Limits and rationale are in `SECURITY.md` and exported as `COLLECTION_LIMITS`.
- Preserve AWP 0.2.1's timestamp grammar explicitly, including minute precision and basic numeric offsets. Historical signed payloads are verified without timestamp normalization; existing fixture bytes are unchanged.
- Require artifact sizes to be safe non-negative integers, with the stable reason `artifact size must be a safe non-negative integer`. Previously accepted unsafe sizes now fail validation.
- Move public schema declarations to Zod 4 and use its supported strict-object/error APIs. JSON Schema mirrors collection limits, numeric bounds and historical timestamp grammar.
- Semver: the 0.3 minor bump marks the public Zod type migration and new validation ceilings in this pre-1.0 package. The `/v1` signature framing, canonicalization, namespace, claim classes and profile rules remain compatible for valid records within the documented budgets.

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
