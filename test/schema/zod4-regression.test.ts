import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import {
  CLAIM_CLASSES, COLLECTION_LIMITS, isWitnessRecord, validateRecordAndProfile,
  validateWitnessRecord, WitnessRecordSchema,
} from '../../src/schema/index.js';
import { encodePayload, pae, verifyEnvelope, type DsseEnvelope } from '../../src/envelope/index.js';
import { verify } from '../../src/verify/index.js';
import { verify as verifySignature } from 'node:crypto';

function load(path: string): Record<string, unknown> {
  return JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8')) as Record<string, unknown>;
}

function get(record: unknown, path: string): unknown {
  return path.split('.').reduce<unknown>(
    (value, key) => (value as Record<string, unknown>)[key], record,
  );
}

function put(record: unknown, path: string, value: unknown): void {
  const keys = path.split('.');
  const last = keys.pop()!;
  const parent = keys.length ? get(record, keys.join('.')) : record;
  (parent as Record<string, unknown>)[last] = value;
}

function completeRecord(): Record<string, unknown> {
  const record = load('./vectors/valid-composite.json');
  put(record, 'authorization.credential.presentation_binding',
    get(load('./vectors/valid-principal.json'), 'authorization.credential.presentation_binding'));
  put(record, 'authorization.credential.status_check', {
    method: 'bitstring', result: 'valid', checked_at: '2026-06-11T12:00:00Z',
  });
  record['erasure_events'] = [{
    artifact_ref: 'artifact:0', key_ref: 'key:test-only',
    destroyed_at: '2026-06-11T12:00:00Z', requested_by_ref: 'principal:test-only',
  }];
  return record;
}

interface Baseline {
  public_key_pem: string;
  timestamps: { value: string; accepted: boolean }[];
  envelopes: { name: string; envelope: DsseEnvelope }[];
}
const baseline = load('../compatibility/zod3-behavior.json') as unknown as Baseline;
const jsonSchema = load('../../src/schema/witness-record.schema.json');

describe('AWP 0.2.1 timestamp grammar in every timestamp field', () => {
  it.each(baseline.timestamps)('$value → $accepted', ({ value, accepted }) => {
    for (const path of [
      'intent.started_at', 'intent.ended_at',
      'authorization.credential.status_check.checked_at', 'erasure_events.0.destroyed_at',
    ]) {
      const record = completeRecord();
      put(record, path, value);
      const result = validateWitnessRecord(record);
      expect(result.ok, path).toBe(accepted);
      if (result.ok) expect(get(result.record, path)).toBe(value);
    }
    const pattern = get(jsonSchema, '$defs.rfc3339.pattern') as string;
    expect(new RegExp(pattern).test(value)).toBe(accepted);
  });
});

describe('envelopes signed by the unmodified 0.2.1 source with Zod 3.25.76', () => {
  it.each(baseline.envelopes)('$name preserves signature and explicit validation policy', ({ name, envelope }) => {
    const payload = Buffer.from(envelope.payload, 'base64');
    expect(verifySignature(null, pae(envelope.payloadType, payload), baseline.public_key_pem,
      Buffer.from(envelope.signatures[0]!.sig, 'base64'))).toBe(true);
    const result = verifyEnvelope(envelope, baseline.public_key_pem);
    if (name === 'unsafe-size') {
      expect(result.ok).toBe(false);
      expect(result.checks.find(c => c.name === 'statement')?.reason)
        .toContain('artifacts.0.size: artifact size must be a safe non-negative integer');
      expect(verify(envelope, { publicKey: baseline.public_key_pem }).ok).toBe(false);
    } else {
      expect(result.ok).toBe(true);
      expect(verify(envelope, { publicKey: baseline.public_key_pem }).ok).toBe(true);
      const record = (JSON.parse(payload.toString('utf8')) as { predicate: unknown }).predicate;
      const encoded = encodePayload(record);
      expect(encoded.ok).toBe(true);
      if (encoded.ok) expect(Buffer.from(encoded.payload).toString('base64')).toBe(envelope.payload);
    }
  });
});

describe('artifact size policy', () => {
  it.each([0, 1, Number.MAX_SAFE_INTEGER])('accepts safe size %s unchanged', size => {
    const record = completeRecord();
    put(record, 'artifacts.0.size', size);
    const result = validateWitnessRecord(record);
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.record.artifacts?.[0]?.size).toBe(size);
  });

  it.each([Number.MAX_SAFE_INTEGER + 1, -1, 0.5, NaN, Infinity, -Infinity, '1', null])(
    'rejects %s with a stable reason', size => {
      const record = completeRecord();
      put(record, 'artifacts.0.size', size);
      expect(validateWitnessRecord(record)).toEqual({
        ok: false, errors: ['artifacts.0.size: artifact size must be a safe non-negative integer'],
      });
    },
  );

  it('publishes the same safe-integer ceiling in JSON Schema', () => {
    expect(get(jsonSchema, '$defs.artifact.properties.size')).toEqual({
      type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER,
    });
  });
});

const collections = [
  ['artifacts', COLLECTION_LIMITS.artifacts, 'properties.artifacts.maxItems'],
  ['verifications', COLLECTION_LIMITS.verifications, 'properties.verifications.maxItems'],
  ['erasure_events', COLLECTION_LIMITS.erasure_events, 'properties.erasure_events.maxItems'],
  ['artifacts.0.provenance.origin_claims', COLLECTION_LIMITS.origin_claims, '$defs.provenance.properties.origin_claims.maxItems'],
  ['authorization.credential.presentation_binding.transaction_data_hashes', COLLECTION_LIMITS.transaction_data_hashes,
    '$defs.presentationBinding.properties.transaction_data_hashes.maxItems'],
] as const;

describe.each(collections)('bounded record collection %s', (path, limit, schemaPath) => {
  it.each([0, limit - 1, limit])('accepts %s entries', length => {
    const record = completeRecord();
    const entry = (get(record, path) as unknown[])[0];
    put(record, path, Array.from({ length }, () => structuredClone(entry)));
    expect(WitnessRecordSchema.safeParse(record).success).toBe(true);
    expect(validateWitnessRecord(record).ok).toBe(true);
    expect(isWitnessRecord(record)).toBe(true);
  });

  it('rejects one over the boundary with one size issue at the collection path', () => {
    const record = completeRecord();
    const entry = (get(record, path) as unknown[])[0];
    put(record, path, Array.from({ length: limit + 1 }, () => structuredClone(entry)));
    const result = WitnessRecordSchema.safeParse(record);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues).toHaveLength(1);
      expect(result.error.issues[0]).toMatchObject({ code: 'too_big', maximum: limit, path: path.split('.').map(k => /^\d+$/.test(k) ? Number(k) : k) });
    }
    expect(isWitnessRecord(record)).toBe(false);
    expect(validateRecordAndProfile(record)).toMatchObject({ ok: false, stage: 'schema' });
    expect(encodePayload(record).ok).toBe(false);
  });

  it.each([limit + 1, 100_000_000])('rejects length %s before reading any element', length => {
    const oversized = new Array<unknown>(length);
    Object.defineProperty(oversized, 0, { get: () => { throw new Error('element visited before size gate'); } });
    const record = completeRecord();
    put(record, path, oversized);
    const result = WitnessRecordSchema.safeParse(record);
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.issues).toHaveLength(1);
  });

  it('keeps JSON Schema maxItems in sync', () => {
    expect(get(jsonSchema, schemaPath)).toBe(limit);
  });
});

it('accepts the combined maximum record budget, including nested origin claims', () => {
  const record = completeRecord();
  // Populate nested collections first, then replicate their containing artifacts.
  for (const [path, limit] of [...collections].reverse()) {
    const entry = (get(record, path) as unknown[])[0];
    put(record, path, Array.from({ length: limit }, () => structuredClone(entry)));
  }
  expect(validateRecordAndProfile(record).ok).toBe(true);
});

describe('strict objects and honesty constraints survive the runtime migration', () => {
  it.each([
    '', 'deployment', 'deployment.software', 'intent', 'intent.agent', 'intent.policy',
    'authorization', 'authorization.credential', 'authorization.credential.challenge_binding',
    'authorization.credential.presentation_binding', 'authorization.credential.status_check',
    'artifacts.0', 'artifacts.0.digest', 'artifacts.0.provenance',
    'artifacts.0.provenance.origin_claims.0', 'verifications.0', 'chain', 'erasure_events.0',
  ])('rejects unknown keys in %s', path => {
    const record = completeRecord();
    put(record, path ? `${path}.unexpected` : 'unexpected', true);
    const result = WitnessRecordSchema.safeParse(record);
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.issues[0]?.code).toBe('unrecognized_keys');
  });

  it.each([
    [false, 'sha256', undefined, true], [true, 'sha256', undefined, false],
    [true, 'hmac-sha256', undefined, false], [true, 'hmac-sha256', '', false],
    [true, 'hmac-sha256', 'key:test-only', true], [false, 'hmac-sha256', undefined, false],
  ])('enforces PII=%s / alg=%s / key=%s', (pii, alg, key, accepted) => {
    const record = completeRecord();
    put(record, 'artifacts.0.pii_bearing', pii);
    put(record, 'artifacts.0.digest.alg', alg);
    if (key !== undefined) put(record, 'artifacts.0.digest.key_ref', key);
    expect(validateWitnessRecord(record).ok).toBe(accepted);
  });

  it.each([...CLAIM_CLASSES, 'authenticity-at-origin', 'identity-proofing', 'verified', '', null])(
    'retains the closed claim-class enum: %s', claim => {
      const record = completeRecord();
      put(record, 'verifications.0.claim_class', claim);
      expect(validateWitnessRecord(record).ok).toBe(CLAIM_CLASSES.some(c => c === claim));
    },
  );

  it.each(['pay', 'doc', 'principal', 'composite'])('retains %s profile minimums', profile => {
    const record = load(`./vectors/valid-${profile}.json`);
    expect(validateRecordAndProfile(record).ok).toBe(true);
    delete record[profile === 'doc' ? 'artifacts' : 'authorization'];
    expect(validateRecordAndProfile(record)).toMatchObject({ ok: false, stage: 'profile', profile });
  });

  it.each(['A'.repeat(64), 'a'.repeat(63), 'a'.repeat(65), 'g'.repeat(64)])('rejects invalid digest %s', digest => {
    const record = completeRecord();
    put(record, 'artifacts.0.digest.value', digest);
    expect(validateWitnessRecord(record).ok).toBe(false);
  });
});
