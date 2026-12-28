import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EIP712_VARSIG_HEADER,
  encodeVarsigHeader,
  decodeVarsigHeader,
  encodeUvarint,
  decodeUvarint,
} from '../src/varsig.js';

test('uvarint roundtrip', () => {
  for (const n of [0, 1, 0x7f, 0x80, 0xec, 0xe7, 0x1200, 0xe712, 0xffff, 123456789]) {
    const bytes = Uint8Array.from(encodeUvarint(n));
    const { value, next } = decodeUvarint(bytes, 0);
    assert.equal(value, BigInt(n));
    assert.equal(next, bytes.length);
  }
});

test('EIP-712 header is the expected 9-byte varsig v1 header', () => {
  assert.equal(Buffer.from(EIP712_VARSIG_HEADER).toString('hex'), '3401ec01e7011b92ce03');
  const decoded = decodeVarsigHeader(EIP712_VARSIG_HEADER);
  assert.deepEqual(decoded, {
    algorithm: 'ecdsa',
    curve: 'secp256k1',
    hash: 'keccak_256',
    payloadEncoding: 'eip_712',
    encodingCode: 0xe712,
  });
});

test('Ed25519/DAG-CBOR header matches the UCAN 1.0 README example (NAHtAe0BE3E)', () => {
  const header = encodeVarsigHeader({
    algorithm: 'eddsa',
    curve: 'ed25519',
    hash: 'sha2_512',
    payloadEncoding: 'dag_cbor',
  });
  assert.equal(Buffer.from(header).toString('hex'), '3401ed01ed011371');
  assert.equal(Buffer.from(header).toString('base64url'), 'NAHtAe0BE3E');
  assert.equal(decodeVarsigHeader(header).payloadEncoding, 'dag_cbor');
});

test('header rejects wrong prefix and version', () => {
  assert.throws(() => decodeVarsigHeader(new Uint8Array([0x42, 0x01, 0xec])), (err) => err.code === 'invalid_prefix');
  assert.throws(() => decodeVarsigHeader(new Uint8Array([0x34, 0x02, 0xec])), (err) => err.code === 'unsupported_version');
});
