/**
 * Minimal did:pkh (eip155) helpers.
 *
 * The EIP-712 varsig profile only covers secp256k1 keys held by an EVM
 * address. In UCAN 1.0 an EOA issuer is a did:pkh:
 *
 *   did:pkh:eip155:<chain-id>:<address>
 *
 * The EIP-712 domain chainId MUST equal the chain id named in that DID
 * (see specs/eip712-varsig.md §3).
 */

export const DID_PKH_EIP155 = /^did:pkh:eip155:(\d+):(0x[0-9a-fA-F]{40})$/;

export class DidError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DidError';
    this.code = code;
  }
}

export function parseDidPkh(did) {
  if (typeof did !== 'string') throw new DidError('invalid_did', 'issuer DID must be a string');
  const m = DID_PKH_EIP155.exec(did);
  if (!m) throw new DidError('unsupported_did', `not a did:pkh:eip155 DID: ${did}`);
  return { chainId: BigInt(m[1]), address: m[2].toLowerCase() };
}

export function formatDidPkh(chainId, address) {
  return `did:pkh:eip155:${chainId}:${address.toLowerCase()}`;
}

export function isDidPkh(did) {
  return typeof did === 'string' && DID_PKH_EIP155.test(did);
}
