/**
 * varsig v1 header codec (ChainAgnostic/varsig 1.0.1) — the subset used by
 * UCAN 1.0 envelopes in this repository.
 *
 * Layout (all unsigned LEB128 varints unless noted):
 *   0x34 0x01 <algorithm> <algorithm-specific fields...> <payload-encoding>
 *
 * ECDSA:  0x34 0x01 0xEC <curve> <hash> <payload-encoding>
 * EdDSA:  0x34 0x01 0xED <curve> <hash> <payload-encoding>
 *
 * The EIP-712 payload-encoding code (0xE712) is a PROVISIONAL placeholder:
 * varsig 1.0.1 has no code for "EIP-712 typed data" yet (see
 * specs/eip712-varsig.md and ChainAgnostic/varsig issue #27).
 */

export const VARSIG_PREFIX = 0x34;
export const VARSIG_VERSION = 0x01;

export const ALGORITHM = {
  ecdsa: 0xec,
  eddsa: 0xed,
  bls: 0xb1,
  rsa: 0x1205,
};

export const ECDSA_CURVE = {
  secp256k1: 0xe7,
  p256: 0x1200,
  p384: 0x1201,
  p521: 0x1202,
};

export const EDDSA_CURVE = {
  ed25519: 0xed,
  ed448: 0x1203,
};

export const HASH = {
  sha2_256: 0x12,
  sha2_512: 0x13,
  sha3_256: 0x16,
  keccak_256: 0x1b,
};

/**
 * Payload-encoding codes that exist in varsig 1.0.1, plus the provisional
 * EIP-712 entry this project is proposing (not registered with multicodec).
 */
export const PAYLOAD_ENCODING = {
  verbatim: 0x5f,
  dag_cbor: 0x71,
  dag_json: 0x0129,
  eip_191_raw: [0xe191, 0x5f],
  eip_191_cbor: [0xe191, 0x71],
  /**
   * PROVISIONAL. Mirrors EIP-191's 0xE191; not registered. The EIP-712
   * profile pins this code explicitly (see specs/eip712-varsig.md).
   */
  eip_712: 0xe712,
};

export class VarsigError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VarsigError';
    this.code = code;
  }
}

export function encodeUvarint(value) {
  let v = BigInt(value);
  if (v < 0n) throw new VarsigError('invalid_varint', 'varint must be non-negative');
  const out = [];
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return out;
}

export function decodeUvarint(bytes, offset = 0) {
  let result = 0n;
  let shift = 0n;
  let i = offset;
  while (i < bytes.length) {
    const b = bytes[i++];
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: result, next: i };
    shift += 7n;
    if (shift > 63n) throw new VarsigError('invalid_varint', 'varint too long');
  }
  throw new VarsigError('invalid_varint', 'truncated varint');
}

function appendEncoding(out, encoding) {
  const code = PAYLOAD_ENCODING[encoding];
  if (code === undefined) throw new VarsigError('unknown_encoding', `unknown payload encoding: ${encoding}`);
  if (Array.isArray(code)) out.push(...encodeUvarint(code[0]), ...encodeUvarint(code[1]));
  else out.push(...encodeUvarint(code));
}

/**
 * Encode a varsig v1 header.
 *
 * @param {{algorithm: 'ecdsa'|'eddsa'|'bls'|'rsa', curve?: string, hash: string, payloadEncoding: string}} opts
 * @returns {Uint8Array}
 */
export function encodeVarsigHeader({ algorithm, curve, hash, payloadEncoding }) {
  const out = [...encodeUvarint(VARSIG_PREFIX), ...encodeUvarint(VARSIG_VERSION)];
  if (algorithm === 'ecdsa') {
    out.push(...encodeUvarint(ALGORITHM.ecdsa), ...encodeUvarint(ECDSA_CURVE[curve]), ...encodeUvarint(HASH[hash]));
  } else if (algorithm === 'eddsa') {
    out.push(...encodeUvarint(ALGORITHM.eddsa), ...encodeUvarint(EDDSA_CURVE[curve]), ...encodeUvarint(HASH[hash]));
  } else {
    throw new VarsigError('unsupported_algorithm', `unsupported algorithm: ${algorithm}`);
  }
  appendEncoding(out, payloadEncoding);
  return Uint8Array.from(out);
}

export function decodeVarsigHeader(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes);
  if (buf[0] !== VARSIG_PREFIX) throw new VarsigError('invalid_prefix', 'not a varsig header');
  if (buf[1] !== VARSIG_VERSION) throw new VarsigError('unsupported_version', `varsig version ${buf[1]} not supported`);
  const algRead = decodeUvarint(buf, 2);
  let i = algRead.next;
  const alg = Number(algRead.value);
  const result = { algorithm: null, curve: null, hash: null, payloadEncoding: null, encodingCode: null };

  if (alg === ALGORITHM.ecdsa) {
    result.algorithm = 'ecdsa';
    const c = decodeUvarint(buf, i); i = c.next;
    const curve = Object.entries(ECDSA_CURVE).find(([, v]) => BigInt(v) === c.value)?.[0] ?? null;
    if (!curve) throw new VarsigError('unknown_curve', `unknown ECDSA curve: ${c.value}`);
    result.curve = curve;
    const h = decodeUvarint(buf, i); i = h.next;
    const hash = Object.entries(HASH).find(([, v]) => BigInt(v) === h.value)?.[0] ?? null;
    if (!hash) throw new VarsigError('unknown_hash', `unknown hash: ${h.value}`);
    result.hash = hash;
  } else if (alg === ALGORITHM.eddsa) {
    result.algorithm = 'eddsa';
    const c = decodeUvarint(buf, i); i = c.next;
    const curve = Object.entries(EDDSA_CURVE).find(([, v]) => BigInt(v) === c.value)?.[0] ?? null;
    if (!curve) throw new VarsigError('unknown_curve', `unknown EdDSA curve: ${c.value}`);
    result.curve = curve;
    const h = decodeUvarint(buf, i); i = h.next;
    const hash = Object.entries(HASH).find(([, v]) => BigInt(v) === h.value)?.[0] ?? null;
    if (!hash) throw new VarsigError('unknown_hash', `unknown hash: ${h.value}`);
    result.hash = hash;
  } else {
    throw new VarsigError('unsupported_algorithm', `unsupported algorithm: 0x${alg.toString(16)}`);
  }

  const enc = decodeUvarint(buf, i); i = enc.next;
  result.encodingCode = Number(enc.value);
  const known = Object.entries(PAYLOAD_ENCODING).find(([, v]) => (Array.isArray(v) ? v[0] : v) === result.encodingCode)?.[0] ?? null;
  result.payloadEncoding = known;
  if (known === 'eip_191_raw' || known === 'eip_191_cbor') {
    const sub = decodeUvarint(buf, i); i = sub.next;
    result.encodingCode = [result.encodingCode, Number(sub.value)];
    result.payloadEncoding = known;
  }
  if (i !== buf.length) throw new VarsigError('trailing_bytes', 'trailing bytes after varsig header');
  return result;
}

export const EIP712_VARSIG_HEADER = encodeVarsigHeader({
  algorithm: 'ecdsa',
  curve: 'secp256k1',
  hash: 'keccak_256',
  payloadEncoding: 'eip_712',
});
