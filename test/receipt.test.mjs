import test from 'node:test';
import assert from 'node:assert/strict';
import { buildReceiptPayload, taskCid, RECEIPT_COMMAND } from '../src/receipt.js';

const invocation = {
  iss: 'did:pkh:eip155:314159:0x70997970c51812dc3a010c7d01b50e0d17dc79c8',
  sub: 'did:pkh:eip155:314159:0x70997970c51812dc3a010c7d01b50e0d17dc79c8',
  cmd: '/filecoin/pay/spend',
  args: { rail: 'filecoin-pay', amount: 12500000 },
  prf: [],
  nonce: Uint8Array.from([9, 8, 7, 6]),
  exp: 1893456000,
};

test('taskCid is the CID of {sub, cmd, args, nonce} and is deterministic', async () => {
  const a = await taskCid(invocation);
  const b = await taskCid({ ...invocation, exp: 1, iat: 2 }); // exp/iat are not part of a Task
  assert.equal(a.toString(), b.toString());
  assert.match(a.toString(), /^bafy/);
  const c = await taskCid({ ...invocation, args: { ...invocation.args, amount: 1 } });
  assert.notEqual(a.toString(), c.toString());
});

test('receipt payload follows ucan-wg/receipt PR #2 (receipt as invocation)', async () => {
  const nonce = Uint8Array.from([1, 2, 3, 4]);
  const receipt = await buildReceiptPayload({
    executor: invocation.sub,
    invocation,
    out: { ok: { messageId: '3sELuXpO6uQnMv8x' } },
    nonce,
    iat: 1767225600,
  });
  assert.equal(receipt.cmd, RECEIPT_COMMAND);
  assert.equal(receipt.iss, invocation.sub);
  assert.equal(receipt.sub, invocation.sub);
  assert.equal('aud' in receipt, false, 'aud MUST be omitted');
  assert.deepEqual(receipt.prf, []);
  assert.equal(receipt.exp, null);
  assert.equal(receipt.args.ran.toString(), (await taskCid(invocation)).toString());
  assert.deepEqual(receipt.args.out, { ok: { messageId: '3sELuXpO6uQnMv8x' } });
});

test('receipt out must be an ok/error union', async () => {
  await assert.rejects(buildReceiptPayload({
    executor: invocation.sub,
    invocation,
    out: { something: true },
    nonce: Uint8Array.from([1]),
  }), /must be \{ ok \} or \{ error \}/);
});
