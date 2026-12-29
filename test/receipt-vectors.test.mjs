import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { CID } from 'multiformats/cid';
import { verifyReceiptPayload, taskCid } from '../src/index.js';

const doc = JSON.parse(await readFile(new URL('../vectors/receipt-vectors.json', import.meta.url), 'utf8'));

function hydrate(p) {
  const out = { ...p };
  if (typeof out.nonce === 'string') out.nonce = Uint8Array.from(Buffer.from(out.nonce, 'base64'));
  if (Array.isArray(out.prf)) out.prf = out.prf.map((x) => (typeof x === 'string' ? CID.parse(x) : x));
  if (out.args && typeof out.args.ran === 'string') out.args = { ...out.args, ran: CID.parse(out.args.ran) };
  return out;
}

test('worked Task CID example: CID of DAG-CBOR {sub, cmd, args, nonce}', async () => {
  const inv = hydrate(doc.task.invocation);
  assert.equal((await taskCid(inv)).toString(), doc.task.taskCid);
  assert.notEqual(doc.task.taskCid, doc.task.otherTaskCid);
});

for (const v of doc.vectors) {
  test(`${v.id} — ${v.description}`, async () => {
    const receipt = hydrate(v.receipt);
    const invocation = hydrate(v.invocation);
    if (v.expect.valid) {
      const res = await verifyReceiptPayload(receipt, invocation, { now: v.at });
      assert.equal(res.valid, true);
      assert.equal(res.task, doc.task.taskCid);
    } else {
      await assert.rejects(
        verifyReceiptPayload(receipt, invocation, { now: v.at }),
        (err) => err.code === v.expect.error,
      );
    }
  });
}
