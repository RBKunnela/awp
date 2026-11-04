import { describe, expect, it, vi } from 'vitest';
import { verify as nodeVerify } from 'node:crypto';
import { createTestNoteSigner, encodeCheckpoint, signNote, verifyNote } from '../../src/log/index.js';

// Exercise the crypto exception path without replacing parsing or key checks.
vi.mock('node:crypto', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:crypto')>();
  return { ...actual, verify: vi.fn(actual.verify) };
});

describe('verifyNote crypto failures', () => {
  it('fails closed when crypto throws and still verifies the next valid note', () => {
    const origin = 'awp.test/log';
    const { signer, verifier } = createTestNoteSigner(origin);
    const text = encodeCheckpoint({ origin, size: 0, root: new Uint8Array(32) });
    const note = signNote(text, signer);
    expect(verifyNote(note, verifier).ok).toBe(true);

    vi.mocked(nodeVerify).mockImplementationOnce(() => { throw new Error('crypto unavailable'); });
    const result = verifyNote(note, verifier);
    expect(result.ok).toBe(false);
    expect(result.checks).toEqual([
      { name: 'note-shape', ok: true, reason: expect.any(String) },
      { name: 'key-id', ok: true, reason: expect.any(String) },
      {
        name: 'signature', ok: false,
        reason: 'Ed25519 signature did not verify over the note text (tampered checkpoint or wrong key)',
      },
    ]);
    expect(result).not.toHaveProperty('text');
    expect(verifyNote(note, verifier)).toMatchObject({ ok: true, text });
  });
});
