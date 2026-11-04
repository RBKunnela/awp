import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { COLLECTION_LIMITS } from '../../src/schema/index.js';
import { decodeEnvelope, verifyEnvelope, type DsseEnvelope } from '../../src/envelope/index.js';
import { checkAnchor, checkInclusion, recordLeafBytes, verify } from '../../src/verify/index.js';
import { fromHex, hashLeaf, hashNode, toHex } from '../../src/log/index.js';
import type { FullReceipt } from '../../src/ops/index.js';

function receipt(): FullReceipt & { public_key_pem: string } {
  return JSON.parse(readFileSync(new URL('./fixtures/full-receipt.json', import.meta.url), 'utf8')) as
    FullReceipt & { public_key_pem: string };
}

function oversized(length: number): never[] {
  const values = new Array<never>(length);
  Object.defineProperty(values, 0, { get: () => { throw new Error('element visited before size gate'); } });
  return values;
}

describe('DSSE signatures budget', () => {
  it('accepts exactly the limit, including a valid last signature', () => {
    const input = receipt();
    const envelope = input.envelope as DsseEnvelope;
    const signature = envelope.signatures[0]!;
    envelope.signatures = Array.from({ length: COLLECTION_LIMITS.signatures - 1 }, () => ({ sig: '' }));
    envelope.signatures.push(signature);
    expect(decodeEnvelope(envelope).ok).toBe(true);
    expect(verifyEnvelope(envelope, input.public_key_pem).ok).toBe(true);
  });

  it('rejects one over even if the first signature is valid', () => {
    const input = receipt();
    const envelope = input.envelope as DsseEnvelope;
    envelope.signatures = Array.from({ length: COLLECTION_LIMITS.signatures + 1 }, () => envelope.signatures[0]!);
    const result = verifyEnvelope(envelope, input.public_key_pem);
    expect(result).toMatchObject({ ok: false, checks: [{ name: 'envelope-shape', ok: false,
      reason: 'envelope.signatures must contain at most 16 entries' }] });
  });

  it.each([COLLECTION_LIMITS.signatures + 1, 100_000_000])('rejects length %s before reading signatures', length => {
    const input = receipt();
    (input.envelope as DsseEnvelope).signatures = oversized(length);
    expect(decodeEnvelope(input.envelope)).toEqual({ ok: false, reason: 'envelope.signatures must contain at most 16 entries' });
    expect(verify(input, { publicKey: input.public_key_pem }).ok).toBe(false);
  });
});

describe('receipt anchor budget', () => {
  it.each([0, COLLECTION_LIMITS.anchors])('accepts %s valid anchors', length => {
    const input = receipt();
    input.anchors = Array.from({ length }, () => input.anchors![0]!);
    expect(verify(input, { publicKey: input.public_key_pem }).ok).toBe(true);
  });

  it('rejects one over the limit with valid entries', () => {
    const input = receipt();
    input.anchors = Array.from({ length: COLLECTION_LIMITS.anchors + 1 }, () => input.anchors![0]!);
    const result = verify(input, { publicKey: input.public_key_pem });
    expect(result.ok).toBe(false);
    expect(result.checks.find(c => c.name === 'anchor')).toEqual({ name: 'anchor', ok: false,
      reason: 'anchors must contain at most 16 entries' });
  });

  it.each([COLLECTION_LIMITS.anchors + 1, 100_000_000])('rejects length %s before reading anchors', length => {
    const input = receipt();
    input.anchors = oversized(length);
    const decoded = decodeEnvelope(input.envelope);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    expect(checkAnchor(input, decoded.record)).toEqual({ name: 'anchor', ok: false,
      reason: 'anchors must contain at most 16 entries' });
  });

  it('fails closed on a non-array collection', () => {
    const input = receipt();
    Object.assign(input, { anchors: { length: 1 } });
    const result = verify(input, { publicKey: input.public_key_pem });
    expect(result.checks.find(c => c.name === 'anchor')).toEqual({ name: 'anchor', ok: false,
      reason: 'anchors must be an array' });
  });
});

describe('wire inclusion sibling budget', () => {
  it('allows a matching hash fold at exactly the collection limit', () => {
    const input = receipt();
    const decoded = decodeEnvelope(input.envelope);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    const leaf = hashLeaf(recordLeafBytes(decoded.record));
    const sibling = { position: 'right' as const, hash: '0'.repeat(64) };
    const siblings = Array.from({ length: COLLECTION_LIMITS.inclusion_siblings }, () => sibling);
    let root = leaf;
    for (const step of siblings) root = hashNode(root, fromHex(step.hash));
    const bounded: FullReceipt = {
      envelope: input.envelope, checkpoint_root: toHex(root),
      inclusion: { leafIndex: 0, treeSize: 2 ** 64, leafHash: toHex(leaf), siblings },
    };
    expect(checkInclusion(bounded, decoded.record).ok).toBe(true);
  });

  it('rejects one over the limit with well-formed sibling hashes', () => {
    const input = receipt();
    input.inclusion!.siblings = Array.from({ length: COLLECTION_LIMITS.inclusion_siblings + 1 },
      () => ({ position: 'right' as const, hash: '0'.repeat(64) }));
    const result = verify(input, { publicKey: input.public_key_pem });
    expect(result.ok).toBe(false);
    expect(result.checks.find(c => c.name === 'inclusion')).toEqual({ name: 'inclusion', ok: false,
      reason: 'inclusion.siblings must contain at most 64 entries' });
  });

  it.each([COLLECTION_LIMITS.inclusion_siblings + 1, 100_000_000])('rejects length %s before reading siblings', length => {
    const input = receipt();
    input.inclusion!.siblings = oversized(length);
    const result = verify(input, { publicKey: input.public_key_pem });
    expect(result.checks.find(c => c.name === 'inclusion')).toEqual({ name: 'inclusion', ok: false,
      reason: 'inclusion.siblings must contain at most 64 entries' });
  });
});
