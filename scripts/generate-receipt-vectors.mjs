#!/usr/bin/env node
/**
 * Generate general UCAN Receipt conformance vectors (payload-level) for the
 * ucan-wg/receipt PR #2 draft at c78f580.
 *
 * Signature-scheme neutral: each vector is an invocation payload (the Task)
 * plus a receipt payload and the expected verdict from verifyReceiptPayload().
 */
import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { taskCid, RECEIPT_COMMAND, RECEIPT_ENVELOPE_TAG } from '../src/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const outPath = join(__dirname, '..', 'vectors', 'receipt-vectors.json');

const b64 = (u8) => Buffer.from(u8).toString('base64');

const INVOKER = 'did:key:z6MkmJceVoQSHs45cReEXoLtWm1wosCG8RLxfKwhxoqzoTkC';
const EXECUTOR = 'did:pkh:eip155:314159:0x70997970c51812dc3a010c7d01b50e0d17dc79c8';
const AT = 1900000000;

const invNonce = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
const invocation = {
  iss: INVOKER,
  sub: EXECUTOR,
  aud: EXECUTOR,
  cmd: '/example/echo',
  args: { text: 'hello' },
  prf: [],
  nonce: invNonce,
  exp: 1900000100,
  iat: 1899999900,
};

const task = (await taskCid(invocation)).toString();
const otherTask = (await taskCid({ ...invocation, args: { text: 'goodbye' } })).toString();
const receiptNonce = Uint8Array.from({ length: 16 }, (_, i) => 0x40 + i);

function jsonPayload(p) {
  return { ...p, nonce: b64(p.nonce) };
}

const baseReceipt = {
  iss: EXECUTOR,
  sub: EXECUTOR,
  cmd: RECEIPT_COMMAND,
  args: { ran: task, out: { ok: { text: 'hello' } } },
  prf: [],
  nonce: receiptNonce,
  exp: null,
  iat: AT,
};

const vectors = [];
function add(id, description, receipt, expect, extra = {}) {
  vectors.push({
    id,
    description,
    invocation: extra.invocation ?? invocation,
    at: extra.at ?? AT,
    receipt,
    expect,
  });
}

add('R-001', 'valid ok receipt: ran = Task CID, out.ok, aud omitted, prf [], exp null', baseReceipt, { valid: true });
add('R-002', 'valid refusal: out = { error: { message } } is a valid Receipt result', {
  ...baseReceipt,
  args: { ran: task, out: { error: { message: 'service temporarily unavailable' } } },
}, { valid: true });
add('R-003', 'invalid result union: out has both ok and error', {
  ...baseReceipt,
  args: { ran: task, out: { ok: { text: 'hello' }, error: { message: 'x' } } },
}, { valid: false, error: 'invalid_result_union' });
add('R-004', 'invalid result union: out has neither ok nor error', {
  ...baseReceipt,
  args: { ran: task, out: {} },
}, { valid: false, error: 'invalid_result_union' });
add('R-005', 'task mismatch: ran is the CID of a different Task (args text: goodbye)', {
  ...baseReceipt,
  args: { ran: otherTask, out: { ok: { text: 'hello' } } },
}, { valid: false, error: 'task_mismatch' });
add('R-006', 'invalid: aud is present (Receipt aud MUST be omitted)', {
  ...baseReceipt,
  aud: EXECUTOR,
}, { valid: false, error: 'aud_must_be_omitted' });
add('R-007', 'expired: exp non-null and at >= exp', {
  ...baseReceipt,
  exp: AT - 1,
}, { valid: false, error: 'expired' });
add('R-008', 'exp null semantics: permanent receipt is valid at any later time', baseReceipt, { valid: true }, { at: 2200000000 });
add('R-009', 'missing proof chain: iss != sub with prf [] (payload-level check only; does not exercise delegated proof-chain validation)', {
  ...baseReceipt,
  iss: INVOKER,
}, { valid: false, error: 'missing_proof_chain' });
add('R-010', 'self-issued receipt must have prf [] (iss == sub, prf non-empty)', {
  ...baseReceipt,
  prf: [task],
}, { valid: false, error: 'prf_must_be_empty' });
add('R-011', 'not a receipt: cmd is not /ucan/assert/receipt', {
  ...baseReceipt,
  cmd: '/example/echo',
}, { valid: false, error: 'not_a_receipt' });
add('R-012', 'missing exp: exp field absent (REQUIRED, may be null)', (() => {
  const { exp, ...rest } = baseReceipt;
  return rest;
})(), { valid: false, error: 'missing_exp' });

const doc = {
  spec: 'ucan-wg/receipt PR #2 draft (c78f580) — general conformance vectors v0.1',
  generatedAt: '2026-12-29',
  notes: [
    'Payload-level vectors, signature-scheme neutral.',
    '`nonce` is standard base64; `ran` and prf entries are CID strings (CIDv1, DAG-CBOR, SHA-256).',
    'Task CID preimage: the DAG-CBOR map {sub, cmd, args, nonce} of the invocation payload.',
    '`expect.error` matches the ReceiptError code from src/receipt.js verifyReceiptPayload().',
  ],
  envelopeTag: RECEIPT_ENVELOPE_TAG,
  task: {
    preimage: { sub: invocation.sub, cmd: invocation.cmd, args: invocation.args, nonce: b64(invocation.nonce) },
    invocation: jsonPayload(invocation),
    taskCid: task,
    otherTaskCid: otherTask,
  },
  vectors: vectors.map((v) => ({ ...v, invocation: jsonPayload(v.invocation), receipt: jsonPayload(v.receipt) })),
};

await writeFile(outPath, JSON.stringify(doc, null, 2) + '\n', 'utf8');
console.log(`wrote ${vectors.length} receipt vectors -> ${outPath} (task ${task})`);
