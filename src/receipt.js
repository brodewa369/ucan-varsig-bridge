/**
 * UCAN Receipt builder — follows the shape in ucan-wg/receipt PR #2
 * ("Rewrite spec to match implementation consensus and UCAN 1.0 conventions"):
 *
 *   A Receipt is an Invocation of the `/ucan/assert/receipt` Command.
 *   args = { ran: &Task, out: Result }  with Result = { ok: ... } | { error: ... }
 *   aud MUST be omitted; exp is the assertion TTL (null = permanent).
 *
 * This module builds the payload only; signing is the normal UCAN Invocation
 * signing path (any UCAN 1.0 envelope, including the EIP-712 varsig profile).
 */

import { encode as dagCborEncode } from '@ipld/dag-cbor';
import { sha256 } from 'multiformats/hashes/sha2';
import { CID } from 'multiformats/cid';

export const RECEIPT_COMMAND = '/ucan/assert/receipt';

/** Envelope payload tag used by the ucan-wg/receipt PR #2 draft (c78f580). */
export const RECEIPT_ENVELOPE_TAG = 'ucan/inv@1.0.0-rc.1';

export class ReceiptError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ReceiptError';
    this.code = code;
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) && !(value instanceof Uint8Array);
}

function asCid(value) {
  if (value instanceof CID) return value;
  if (typeof value === 'string') return CID.parse(value);
  throw new ReceiptError('invalid_cid', 'expected a CID or CID string');
}

/** CID of the Task map: { sub, cmd, args, nonce }. */
export async function taskCid(payload) {
  const task = { sub: payload.sub, cmd: payload.cmd, args: payload.args, nonce: payload.nonce };
  const bytes = dagCborEncode(task);
  const digest = await sha256.digest(bytes);
  return CID.create(1, 0x71, digest);
}

export async function buildReceiptPayload({ executor, invocation, out, nonce, exp = null, iat, meta }) {
  if (out === null || typeof out !== 'object' || !('ok' in out || 'error' in out)) {
    throw new Error('Receipt args.out must be { ok } or { error }');
  }
  const ran = await taskCid(invocation);
  const payload = {
    iss: executor,
    sub: executor,
    cmd: RECEIPT_COMMAND,
    args: { ran, out },
    prf: [],
    nonce,
    exp,
  };
  if (iat !== undefined) payload.iat = iat;
  if (meta !== undefined) payload.meta = meta;
  return payload;
}

/**
 * Validate a Receipt payload against the ucan-wg/receipt PR #2 draft
 * (c78f580) rules that can be checked from the payload alone.
 *
 *   - command is /ucan/assert/receipt
 *   - aud is omitted
 *   - self-issued (iss == sub) => prf is []; delegated (iss != sub) => prf is non-empty
 *   - args.ran is the CID of the Task {sub, cmd, args, nonce} of `invocation`
 *   - args.out is a union keyed by exactly one of ok/error
 *   - exp is present (integer or null); when now is given: exp == null or now < exp
 *
 * Signature/proof-chain verification is out of scope here (the vector suite is
 * signature-scheme neutral); callers pass the invocation the receipt refers to.
 */
export async function verifyReceiptPayload(receipt, invocation, { now } = {}) {
  if (!isPlainObject(receipt)) throw new ReceiptError('invalid_payload', 'receipt payload must be an object');
  if (receipt.cmd !== RECEIPT_COMMAND) {
    throw new ReceiptError('not_a_receipt', `cmd must be "${RECEIPT_COMMAND}"`);
  }
  if (Object.prototype.hasOwnProperty.call(receipt, 'aud')) {
    throw new ReceiptError('aud_must_be_omitted', 'aud MUST be omitted on a Receipt');
  }
  if (!Array.isArray(receipt.prf)) throw new ReceiptError('invalid_prf', 'prf must be an array');
  if (receipt.iss === receipt.sub) {
    if (receipt.prf.length !== 0) {
      throw new ReceiptError('prf_must_be_empty', 'a self-issued Receipt (iss == sub) MUST have prf: []');
    }
  } else if (receipt.prf.length === 0) {
    throw new ReceiptError('missing_proof_chain', 'iss != sub requires a delegation chain in prf');
  }
  if (!Object.prototype.hasOwnProperty.call(receipt, 'exp')) {
    throw new ReceiptError('missing_exp', 'exp is REQUIRED on a Receipt (use null for permanent)');
  }
  if (now !== undefined && receipt.exp !== null && receipt.exp !== undefined) {
    if (now >= Number(receipt.exp)) throw new ReceiptError('expired', `Receipt expired at ${receipt.exp}`);
  }

  const args = receipt.args;
  if (!isPlainObject(args)) throw new ReceiptError('invalid_args', 'args must be an object');
  if (!Object.prototype.hasOwnProperty.call(args, 'ran')) throw new ReceiptError('missing_ran', 'args.ran is required');
  if (!Object.prototype.hasOwnProperty.call(args, 'out')) throw new ReceiptError('missing_out', 'args.out is required');

  const out = args.out;
  const hasOk = isPlainObject(out) && Object.prototype.hasOwnProperty.call(out, 'ok');
  const hasError = isPlainObject(out) && Object.prototype.hasOwnProperty.call(out, 'error');
  if (hasOk === hasError) {
    throw new ReceiptError('invalid_result_union', 'args.out MUST be keyed by exactly one of ok or error');
  }

  const ran = asCid(args.ran);
  const expected = invocation ? await taskCid(invocation) : null;
  if (expected && !ran.equals(expected)) {
    throw new ReceiptError('task_mismatch', `args.ran ${ran} != Task CID ${expected}`);
  }
  return { valid: true, task: expected ? expected.toString() : ran.toString(), result: hasOk ? 'ok' : 'error' };
}
