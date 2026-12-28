/**
 * EIP-712 varsig profile for UCAN 1.0 (v0.1 draft, see specs/eip712-varsig.md).
 *
 * What this gives a wallet signer:
 *   - MetaMask / any EIP-712 wallet renders the delegation in readable fields
 *     (issuer, audience, subject, command, nonce, validity, policy/meta hashes).
 *   - The signature still commits to the exact UCAN SigPayload CBOR bytes via
 *     `sigPayloadHash`, including the varsig header.
 *
 * Verification rebuilds the typed data from the envelope (never trusts a
 * verifier-side "display" copy), recovers the signer and requires it to match
 * the address in the issuer did:pkh:eip155 DID.
 */

import { encode as dagCborEncode } from '@ipld/dag-cbor';
import {
  keccak256,
  recoverTypedDataAddress,
  zeroAddress,
  zeroHash,
  bytesToHex,
  hexToBytes,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { decodeVarsigHeader, EIP712_VARSIG_HEADER } from './varsig.js';
import { parseDidPkh } from './did.js';

export const EIP712_DOMAIN_NAME = 'UCAN';
export const EIP712_DOMAIN_VERSION = '1';

export const DELEGATION_TAG = 'ucan/dlg@1.0.0';
export const INVOCATION_TAG = 'ucan/inv@1.0.0';
export const DELEGATION_TYPE = 'UcanDelegation';
export const INVOCATION_TYPE = 'UcanInvocation';

export const EIP712_DOMAIN_FIELDS = [
  { name: 'name', type: 'string' },
  { name: 'version', type: 'string' },
  { name: 'chainId', type: 'uint256' },
  { name: 'verifyingContract', type: 'address' },
];

export const TYPES = {
  [DELEGATION_TYPE]: [
    { name: 'sigPayloadHash', type: 'bytes32' },
    { name: 'iss', type: 'string' },
    { name: 'aud', type: 'string' },
    { name: 'sub', type: 'string' },
    { name: 'cmd', type: 'string' },
    { name: 'nonce', type: 'bytes' },
    { name: 'nbf', type: 'uint64' },
    { name: 'exp', type: 'uint64' },
    { name: 'policyHash', type: 'bytes32' },
    { name: 'metaHash', type: 'bytes32' },
  ],
  [INVOCATION_TYPE]: [
    { name: 'sigPayloadHash', type: 'bytes32' },
    { name: 'iss', type: 'string' },
    { name: 'sub', type: 'string' },
    { name: 'aud', type: 'string' },
    { name: 'cmd', type: 'string' },
    { name: 'nonce', type: 'bytes' },
    { name: 'exp', type: 'uint64' },
    { name: 'iat', type: 'uint64' },
    { name: 'argsHash', type: 'bytes32' },
    { name: 'prfHash', type: 'bytes32' },
  ],
};

export class Eip712ProfileError extends Error {
  constructor(code, message, details) {
    super(message);
    this.name = 'Eip712ProfileError';
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

function asBytes(value, field) {
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'string' && value.startsWith('0x')) return hexToBytes(value);
  throw new Eip712ProfileError('invalid_field', `${field} must be Uint8Array or 0x-hex`);
}

function uint64OrZero(value) {
  return value === null || value === undefined ? 0n : BigInt(value);
}

/** keccak256(DAG-CBOR(SigPayload)) — commits to the varsig header and the payload. */
export function sigPayloadHash(header, payload, tag) {
  const h = asBytes(header, 'varsig header');
  return keccak256(dagCborEncode({ h, [tag]: payload }));
}

export function eip712Domain(iss, verifyingContract = zeroAddress) {
  const { chainId } = parseDidPkh(iss);
  if (!/^0x[0-9a-fA-F]{40}$/.test(verifyingContract)) {
    throw new Eip712ProfileError('invalid_domain', 'verifyingContract must be an EVM address');
  }
  return {
    name: EIP712_DOMAIN_NAME,
    version: EIP712_DOMAIN_VERSION,
    chainId,
    verifyingContract,
  };
}

export function delegationMessage(payload, header = EIP712_VARSIG_HEADER) {
  return {
    sigPayloadHash: sigPayloadHash(header, payload, DELEGATION_TAG),
    iss: payload.iss,
    aud: payload.aud,
    sub: payload.sub ?? '',
    cmd: payload.cmd,
    nonce: bytesToHex(asBytes(payload.nonce, 'nonce')),
    nbf: uint64OrZero(payload.nbf),
    exp: uint64OrZero(payload.exp),
    policyHash: keccak256(dagCborEncode(payload.pol)),
    metaHash: payload.meta === undefined ? zeroHash : keccak256(dagCborEncode(payload.meta)),
  };
}

export function invocationMessage(payload, header = EIP712_VARSIG_HEADER) {
  return {
    sigPayloadHash: sigPayloadHash(header, payload, INVOCATION_TAG),
    iss: payload.iss,
    sub: payload.sub,
    aud: payload.aud ?? '',
    cmd: payload.cmd,
    nonce: bytesToHex(asBytes(payload.nonce, 'nonce')),
    exp: uint64OrZero(payload.exp),
    iat: uint64OrZero(payload.iat),
    argsHash: keccak256(dagCborEncode(payload.args)),
    prfHash: keccak256(dagCborEncode(payload.prf)),
  };
}

export function buildDelegationTypedData({ payload, header = EIP712_VARSIG_HEADER, verifyingContract = zeroAddress }) {
  return {
    domain: eip712Domain(payload.iss, verifyingContract),
    types: { [DELEGATION_TYPE]: TYPES[DELEGATION_TYPE] },
    primaryType: DELEGATION_TYPE,
    message: delegationMessage(payload, header),
  };
}

export function buildInvocationTypedData({ payload, header = EIP712_VARSIG_HEADER, verifyingContract = zeroAddress }) {
  return {
    domain: eip712Domain(payload.iss, verifyingContract),
    types: { [INVOCATION_TYPE]: TYPES[INVOCATION_TYPE] },
    primaryType: INVOCATION_TYPE,
    message: invocationMessage(payload, header),
  };
}

/**
 * JSON-safe shape for `eth_signTypedData_v4` (MetaMask) from a typed data
 * object. BigInt -> number (values must be safe JS integers, as UCAN's
 * 53-bit timestamps are).
 */
export function toEthSignTypedData(typedData) {
  const json = JSON.parse(
    JSON.stringify(
      { domain: typedData.domain, message: typedData.message },
      (_, value) => (typeof value === 'bigint' ? (value <= Number.MAX_SAFE_INTEGER ? Number(value) : value.toString()) : value),
    ),
  );
  return {
    types: {
      EIP712Domain: EIP712_DOMAIN_FIELDS,
      [typedData.primaryType]: TYPES[typedData.primaryType],
    },
    primaryType: typedData.primaryType,
    domain: json.domain,
    message: json.message,
  };
}

/** Sign typed data with a secp256k1 private key (test/CLI use). */
export async function signTypedDataWithKey({ privateKey, typedData }) {
  const account = privateKeyToAccount(privateKey);
  return account.signTypedData({
    domain: typedData.domain,
    types: typedData.types,
    primaryType: typedData.primaryType,
    message: typedData.message,
  });
}

function assertEip712Header(h) {
  let header;
  try {
    header = decodeVarsigHeader(h);
  } catch (err) {
    throw new Eip712ProfileError('unsupported_varsig', err.message);
  }
  if (header.algorithm !== 'ecdsa' || header.curve !== 'secp256k1' || header.hash !== 'keccak_256' || header.payloadEncoding !== 'eip_712') {
    throw new Eip712ProfileError('unsupported_varsig', `not an EIP-712 secp256k1 varsig header: ${JSON.stringify(header)}`);
  }
  return header;
}

async function verifyTypedEnvelope(envelope, { tag, buildTypedData, now, verifyingContract }) {
  const { signature, sigPayload } = envelope;
  const h = asBytes(sigPayload.h, 'sigPayload.h');
  assertEip712Header(h);

  const payload = sigPayload[tag];
  if (payload === undefined) throw new Eip712ProfileError('invalid_payload', `missing ${tag} payload`);

  const typedData = buildTypedData({ payload, header: h, verifyingContract });
  let signer;
  try {
    signer = await recoverTypedDataAddress({
      domain: typedData.domain,
      types: typedData.types,
      primaryType: typedData.primaryType,
      message: typedData.message,
      signature,
    });
  } catch (err) {
    throw new Eip712ProfileError('invalid_signature', err?.shortMessage ?? err?.message ?? String(err));
  }

  const { chainId, address } = parseDidPkh(payload.iss);
  if (signer.toLowerCase() !== address) {
    throw new Eip712ProfileError('signer_mismatch', `recovered ${signer} != issuer ${address}`);
  }
  if (now !== undefined && tag === DELEGATION_TAG) {
    if (payload.nbf !== undefined && payload.nbf !== null && now < Number(payload.nbf)) {
      throw new Eip712ProfileError('not_yet_valid', `delegation is not valid before ${payload.nbf}`);
    }
    if (payload.exp !== null && now > Number(payload.exp)) {
      throw new Eip712ProfileError('expired', `delegation expired at ${payload.exp}`);
    }
  }
  return { valid: true, signer, chainId, payload, header: decodeVarsigHeader(h) };
}

/**
 * Verify a UCAN 1.0 delegation envelope signed with the EIP-712 varsig profile.
 * sigPayload = { h: Uint8Array|hex, 'ucan/dlg@1.0.0': payload }
 */
export async function verifyDelegationEnvelope(envelope, opts = {}) {
  return verifyTypedEnvelope(envelope, {
    tag: DELEGATION_TAG,
    buildTypedData: buildDelegationTypedData,
    now: opts.now,
    verifyingContract: opts.verifyingContract,
  });
}

/** Verify a UCAN 1.0 invocation envelope signed with the EIP-712 varsig profile. */
export async function verifyInvocationEnvelope(envelope, opts = {}) {
  return verifyTypedEnvelope(envelope, {
    tag: INVOCATION_TAG,
    buildTypedData: buildInvocationTypedData,
    now: opts.now,
    verifyingContract: opts.verifyingContract,
  });
}
