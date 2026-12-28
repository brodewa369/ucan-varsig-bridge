/**
 * WebAuthn (passkey) assertion verification for UCAN SigPayloads — a v0.1
 * implementation of the direction in varsig PR #11 ("definition of a webauthn
 * varsig type") plus the challenge binding this project proposes:
 *
 *   challenge = base64url( multihash(sha2-256, DAG-CBOR(SigPayload)) )
 *
 * i.e. a 34-byte multihash (0x12 0x20 || sha256) of the same SigPayload bytes
 * the UCAN 1.0 envelope signs, encoded base64url (without padding) as the
 * WebAuthn `challenge` in clientDataJSON.
 *
 * This module verifies the assertion itself (client data, authenticator data,
 * flags, P-256 signature). Envelope integration (the outer webauthn varsig
 * header) is left to the varsig PR #11 thread — see specs/webauthn-varsig.md.
 */

import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { encode as dagCborEncode } from '@ipld/dag-cbor';

export class WebAuthnError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WebAuthnError';
    this.code = code;
  }
}

const FLAGS = { UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40, ED: 0x80 };

function toBuf(value) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  if (typeof value === 'string') {
    if (value.startsWith('0x')) return Buffer.from(value.slice(2), 'hex');
    return Buffer.from(value, 'utf8');
  }
  throw new WebAuthnError('invalid_input', 'expected bytes, Buffer or string');
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest();
}

function multihashSha256(buf) {
  return Buffer.concat([Buffer.from([0x12, 0x20]), sha256(buf)]);
}

/** Challenge for a UCAN SigPayload: base64url(multihash(sha256(DAG-CBOR(SigPayload)))). */
export function webauthnChallengeForSigPayload(header, payload, tag) {
  const h = toBuf(header);
  const bytes = Buffer.from(dagCborEncode({ h, [tag]: payload }));
  return multihashSha256(bytes).toString('base64url');
}

/**
 * Verify a WebAuthn assertion bound to a challenge.
 *
 * @param {object} opts
 * @param {{authenticatorData: Uint8Array|string, clientDataJSON: Uint8Array|string, signature: Uint8Array|string}} opts.assertion
 * @param {string} opts.challenge base64url, no padding
 * @param {string} [opts.expectedRpId] relying party id (hashed to rpIdHash)
 * @param {string} [opts.expectedOrigin] e.g. "https://app.example"
 * @param {import('node:crypto').KeyObject|object} opts.publicKey P-256 public key (KeyObject or JWK)
 * @param {boolean} [opts.requireUserVerification=false]
 */
export function verifyWebAuthnAssertion(opts) {
  const { assertion, challenge, expectedRpId, expectedOrigin, publicKey, requireUserVerification = false } = opts;
  const authData = toBuf(assertion.authenticatorData);
  const clientDataBytes = toBuf(assertion.clientDataJSON);
  const signature = toBuf(assertion.signature);

  if (authData.length < 37) throw new WebAuthnError('invalid_authenticator_data', 'authenticatorData shorter than 37 bytes');
  const rpIdHash = authData.subarray(0, 32);
  const flagsByte = authData[32];
  const flags = {
    up: (flagsByte & FLAGS.UP) !== 0,
    uv: (flagsByte & FLAGS.UV) !== 0,
    be: (flagsByte & FLAGS.BE) !== 0,
    bs: (flagsByte & FLAGS.BS) !== 0,
    at: (flagsByte & FLAGS.AT) !== 0,
    ed: (flagsByte & FLAGS.ED) !== 0,
  };
  const signCount = authData.readUInt32BE(33);

  let clientData;
  try {
    clientData = JSON.parse(clientDataBytes.toString('utf8'));
  } catch {
    throw new WebAuthnError('invalid_client_data', 'clientDataJSON is not valid JSON');
  }
  if (clientData.type !== 'webauthn.get') throw new WebAuthnError('invalid_client_data', `unexpected type: ${clientData.type}`);
  if (clientData.challenge !== challenge) throw new WebAuthnError('challenge_mismatch', 'clientDataJSON challenge does not match');
  if (expectedOrigin !== undefined && clientData.origin !== expectedOrigin) {
    throw new WebAuthnError('origin_mismatch', `origin ${clientData.origin} != ${expectedOrigin}`);
  }
  if (clientData.crossOrigin === true) throw new WebAuthnError('cross_origin', 'crossOrigin assertions are rejected');
  if (expectedRpId !== undefined && !rpIdHash.equals(sha256(Buffer.from(expectedRpId, 'utf8')))) {
    throw new WebAuthnError('rp_id_mismatch', 'rpIdHash does not match expectedRpId');
  }
  if (!flags.up) throw new WebAuthnError('user_not_present', 'UP flag is not set');
  if (requireUserVerification && !flags.uv) throw new WebAuthnError('user_not_verified', 'UV flag is not set');

  const key = publicKey instanceof Object && typeof publicKey.verify === 'function'
    ? publicKey
    : createPublicKey(publicKey);
  const signedBytes = Buffer.concat([authData, sha256(clientDataBytes)]);
  const ok = cryptoVerify('sha256', signedBytes, { key, dsaEncoding: 'der' }, signature);
  if (!ok) throw new WebAuthnError('invalid_signature', 'P-256 assertion signature did not verify');

  return { valid: true, flags, signCount, rpIdHash: rpIdHash.toString('hex') };
}
