# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.3.x   | Yes       |
| < 0.3   | No (upgrade for the Zod security migration) |

Only the latest **0.3.x** release line receives security fixes.

## Zod 4 migration and validation budgets (0.3.0)

The runtime dependency is pinned to **Zod 4.6.7**. [GHSA-mrhx-c7xc-m3w5](https://github.com/advisories/GHSA-mrhx-c7xc-m3w5) affects versions below 4.6.6 and concerns memory exhaustion during collection validation. In the patched runtime, a leading array `.max()` rejects oversized inputs before allocating the parsed array or validating individual elements. Regression tests use oversized sparse arrays with throwing element getters to verify this ordering, including a length of 100,000,000.

`COLLECTION_LIMITS`, exported from the package root and `/schema`, fixes these per-record or per-receipt budgets:

| Collection | Maximum | Rationale |
|------------|---------|-----------|
| `artifacts` | 128 | One governed action can reference a substantial input/output batch; larger batches need separate records. |
| `verifications` | 128 | Allows multiple checks per credential and artifact within one action. |
| `erasure_events` | 128 | Allows one witnessed erasure per artifact in a maximum-sized batch. |
| `artifacts[].provenance.origin_claims` | 32 per artifact | Allows multiple attributed issuers; total origin claims are bounded at 4,096 per record. |
| `authorization.credential.presentation_binding.transaction_data_hashes` | 64 | Allows multiple transaction bindings on the single credential receipt. |
| DSSE `signatures` | 16 | Allows key rotation and multiple signers while bounding parsing and signature attempts. |
| receipt `anchors` | 16 | Allows redundant OTS calendars and TSA proofs while bounding proof-verification work. |
| wire `inclusion.siblings` | 64 | A generous ceiling on logarithmic audit-path depth, beyond the depth needed for safe-integer tree sizes. |

These are implementation budgets for one action receipt, not new requirements of external protocols. Zero entries retain their previous structural meaning; profile minimums and the non-empty DSSE signature rule still apply. The five record-array ceilings also appear as JSON Schema `maxItems`. Signatures, anchors and inclusion siblings have length gates before their existing element loops. Tests exercise each boundary, one over, and rejection before element access. A combined-maximum record is also tested. No limit truncates or transforms input.

The scope is the five Zod collections and the arrays accepted by the remote envelope/receipt verification path. Trusted producer/log APIs that accept an entire log's leaves are not per-receipt inputs and are not capped here. Applications must enforce their own transport/JSON byte budgets before decoding receipts: this migration bounds collection validation, not already-allocated JSON, arbitrary strings, concurrency, or every binary proof parser.

### Historical timestamp and number policy

The AWP 0.2.1 validator used Zod 3.25.76 `datetime({ offset: true })`. Its accepted timestamp language is now an explicit regex shared semantically with the published JSON Schema: a calendar-valid four-digit date (including Gregorian leap-year handling), uppercase `T`, `HH:mm`, optional `:ss` with optional decimal fraction, and uppercase `Z` or a signed offset written `HHmm` or `HH:mm`. Fractional seconds require seconds. A local timestamp without a zone is rejected. Hours/minutes/seconds are bounded, but offset digits deliberately retain the old validator's permissiveness, including `+99:99`. This is historical verification grammar; it should not be interpreted as full RFC 3339 conformance or used to infer a timestamp's real-world validity.

All four timestamp fields use this grammar. No timestamp text, canonical JSON serialization, DSSE PAE bytes, signatures, digests or fixture bytes are rewritten. A 37-case acceptance table and four additional envelopes were captured using the unmodified 0.2.1 source at commit `45080e12f157b0e25ad3676004473cc4cf2505c2` with Zod 3.25.76 before this migration; their test-only signing private key was not retained. Existing signed fixture files are separately hash-pinned.

Artifact `size` must satisfy `Number.isSafeInteger(size) && size >= 0`, including both zero and `Number.MAX_SAFE_INTEGER`. Every rejected size has the stable validation message `artifact size must be a safe non-negative integer`. Historical records containing unsafe sizes or collections above these budgets are deliberately rejected by 0.3.0, even if their signatures are cryptographically correct. Other valid historical records retain their signed bytes and verification semantics.

The public `WitnessRecordSchema` declarations now expose Zod 4 types. Consumers composing Zod 3 schemas must migrate their types; this and the validation ceilings explain the pre-1.0 minor version bump. Strict objects, PII/HMAC/key-reference refinements, lowercase digest formats, claim-class enums and all four profile minimums are retained.

## Test keys (not secrets)

Fixture files under `test/**` and `samples/` embed **deterministic Ed25519 TEST keys** so auditors can re-derive signatures offline. They are intentional, public, and **must never** be used in production. Gitleaks allowlists those paths via `.gitleaks.toml`.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security problems that could enable verify-bypass, signature forgery acceptance, or supply-chain compromise of this package.

Prefer, in order:

1. **GitHub Security Advisories** for this repository:  
   https://github.com/RBKunnela/awp/security/advisories/new  
2. If you cannot use advisories, open a **private** contact via the maintainer on GitHub:  
   https://github.com/RBKunnela  

Include: affected version, minimal reproduction, impact (e.g. false PASS), and whether a fix is proposed.

We aim to acknowledge reports within **7 days** and to publish coordinated fixes and advisories when warranted.

## Honesty boundary (read carefully)

**AWP verification is not a guarantee of truth about the real world.**

A successful `awp verify` (RESULT: PASS) means, at most:

- The receipt’s cryptographic structure re-performed correctly under the protocol rules known to this verifier: signatures, hashes, inclusion/consistency proofs, and related checks that the library implements.

It does **not** prove:

| Claim | Status |
|-------|--------|
| **Integrity since witness** | What PASS is designed to support (tamper-evidence of the witnessed payload under the embedded keys/proofs). |
| **Authenticity at origin** | **Not proven.** AWP does not establish that the original actor, agent, or customer is who they claim to be beyond material present in the receipt. |
| **Completeness** | **Not proven.** Missing actions leave no receipt; absence of a FAIL is not evidence that every action was witnessed. |
| **Identity / KYC / legal personhood** | **Not proven.** Key material and claim fields are not a substitute for identity systems. |
| **Producer honesty** | **Not proven.** A neutral witness topology reduces self-attestation risk; it does not make the producer trustworthy. |

Verification is **best-effort cryptographic re-performance**: the verifier re-runs the math and schema checks it knows how to run. Bugs, incomplete check coverage, clock/anchor assumptions, and future wire-format versions can all affect outcomes. Treat PASS as “this artifact still matches its cryptographic commitments,” not as “this event is authentic, complete, or endorsed by FriendlyAI Oy or the `awp.paybotfin.com` namespace.”

The namespace `https://awp.paybotfin.com/witness-record/v1` is a **format identifier**, not an endorsement of any particular emitter or receipt. Production `.com` host is intentional — many enterprises block or distrust `.dev` TLDs.

## Supply-chain notes for consumers

- Prefer installing from the published npm package with integrity checks enabled.
- Pin dependencies thoughtfully; this package depends on `zod` for schema validation.
- Do not treat test fixtures or sample keys in this repository as production secrets — they are for local verification demos only.
