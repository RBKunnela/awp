/**
 * inclusionPathLength — the exact RFC 9162 audit-path length the verifier
 * demands of a receipt's `inclusion.siblings`.
 *
 * Regression: the verifier's former depth formula returned 0 whenever the leaf
 * was the LAST leaf of the tree (e.g. leaf 1 of 2, leaf 4 of 5), so every honest
 * receipt minted right after its own append — checkpoint-per-receipt producers
 * such as ParviGov — failed `inclusion` from the second receipt on.
 */
import { describe, it, expect } from 'vitest';
import { buildInclusionProof, inclusionPathLength } from '../../src/log/index.js';

const entries = (n: number): Uint8Array[] =>
  Array.from({ length: n }, (_, i) => new TextEncoder().encode(`leaf-${i}`));

describe('inclusionPathLength', () => {
  it('equals the length of the proof buildInclusionProof produces, for every leaf of trees 1..70', () => {
    for (let size = 1; size <= 70; size += 1) {
      const tree = entries(size);
      for (let index = 0; index < size; index += 1) {
        expect(inclusionPathLength(index, size), `leaf ${index} of ${size}`).toBe(
          buildInclusionProof(tree, index).siblings.length,
        );
      }
    }
  });

  it.each([
    [0, 1, 0],
    [0, 2, 1],
    [1, 2, 1], // last leaf: was 0
    [2, 3, 1], // last leaf: was 0
    [3, 4, 2],
    [4, 5, 1], // last leaf: was 0
    [6, 7, 2], // last leaf: was 0
  ])('leaf %i of %i has %i siblings', (index, size, expected) => {
    expect(inclusionPathLength(index, size)).toBe(expected);
  });

  it('rejects out-of-range input', () => {
    expect(() => inclusionPathLength(2, 2)).toThrow(RangeError);
    expect(() => inclusionPathLength(-1, 2)).toThrow(RangeError);
    expect(() => inclusionPathLength(0, 0)).toThrow(RangeError);
    expect(() => inclusionPathLength(0.5, 2)).toThrow(RangeError);
  });
});
