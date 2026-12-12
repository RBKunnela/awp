/**
 * Checkpoint-per-receipt producers: each record is appended, the log is
 * checkpointed, and the receipt proves the record — always the LAST leaf of the
 * signed tree. Every such receipt must verify (it did not from the second
 * receipt on: the verifier demanded an audit path of length 0 for the last leaf).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { signEnvelope, createTestSigner } from '../../src/envelope/index.js';
import { createTestNoteSigner, ReferenceLog } from '../../src/log/index.js';
import { checkpoint, proof } from '../../src/ops/index.js';
import { verify } from '../../src/verify/index.js';
import type { WitnessRecord } from '../../src/schema/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const record = JSON.parse(
  readFileSync(join(here, '..', 'schema', 'vectors', 'valid-pay.json'), 'utf8'),
) as WitnessRecord;
const ORIGIN = 'awp.example/checkpoint-per-receipt';

describe('receipt for the last leaf of a freshly checkpointed log', () => {
  it('verifies for each of the first 9 receipts (log sizes 1..9)', () => {
    const issuer = createTestSigner('issuer');
    const logKey = createTestNoteSigner(ORIGIN);
    const log = new ReferenceLog(ORIGIN);
    for (let n = 1; n <= 9; n += 1) {
      const envelope = signEnvelope(record, issuer.signer);
      const index = log.append(Buffer.from(envelope.payload, 'base64'));
      const cp = checkpoint(log, logKey.signer);
      const receipt = proof(index, {
        store: log,
        record,
        envelope,
        signerPublicKey: logKey.publicKey,
        checkpoint: cp,
        anchors: [],
      });
      const report = verify(receipt, { publicKey: issuer.publicKey, pinnedLogKey: logKey.publicKey, expectedLogOrigin: ORIGIN });
      const inclusion = report.checks.find((c) => c.name === 'inclusion');
      expect(inclusion?.ok, `receipt ${n} (leaf ${index} of ${n}): ${inclusion?.reason}`).toBe(true);
    }
  });
});
