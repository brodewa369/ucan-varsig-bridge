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
