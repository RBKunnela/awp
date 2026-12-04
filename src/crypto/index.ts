/**
 * @module crypto
 *
 * Barrel for the signature-algorithm registry (Ed25519 + ML-DSA / FIPS 204) and
 * public-key handling shared by the envelope, log and verify paths.
 */

export {
  SIGNATURE_ALGS,
  ALG_INFO,
  ML_DSA_RUNTIME_REQUIREMENT,
  UnsupportedRuntimeError,
  isSignatureAlg,
  mlDsaSupported,
  algForRawPublicKey,
  algForKeyObject,
  algForSpki,
  rawToSpki,
  resolvePublicKeyInput,
  verifySignature,
  generateTestKeyPair,
} from './keys.js';

export type { SignatureAlg, AlgInfo, PublicKeyInput, ResolvedPublicKey } from './keys.js';
