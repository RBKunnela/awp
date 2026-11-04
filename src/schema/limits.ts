/**
 * Per-receipt collection budgets. See SECURITY.md for scope and rationale.
 * Zod 4.6.6+ rejects arrays above `.max()` before visiting their elements.
 */
export const COLLECTION_LIMITS = Object.freeze({
  artifacts: 128,
  verifications: 128,
  erasure_events: 128,
  origin_claims: 32,
  transaction_data_hashes: 64,
  signatures: 16,
  anchors: 16,
  inclusion_siblings: 64,
} as const);
