import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createPublicKey, verify } from 'node:crypto';
import { decode as dagDecode, encode as dagEncode } from '@ipld/dag-cbor';
import { base58btc } from 'multiformats/bases/base58';
import { EIP712_VARSIG_HEADER, DELEGATION_TAG } from '../src/index.js';

const fixture = JSON.parse(
  await readFile(new URL('../vectors/ucan-spec-1.0.0-delegation.json', import.meta.url), 'utf8'),
);

test('ucan-wg/spec 1.0.0 delegation fixture round-trips through DAG-CBOR', () => {
  const token = Buffer.from(fixture.valid[0].token, 'base64');
  const envelope = dagDecode(token);
  assert.ok(Array.isArray(envelope));
  assert.equal(envelope.length, 2);
  const [sig, sigPayload] = envelope;
  assert.ok(sig instanceof Uint8Array && sig.length === 64);
  assert.deepEqual(Object.keys(sigPayload).sort(), ['h', 'ucan/dlg@1.0.0']);
  assert.equal(Buffer.from(sigPayload.h).toString('hex'), '3401ed01ed011371');
  assert.ok(Buffer.from(dagEncode(envelope)).equals(token), 'canonical re-encode must be byte-identical');
});

test('ucan-wg/spec 1.0.0 delegation fixture signature verifies (Ed25519 over DAG-CBOR SigPayload)', () => {
  const token = Buffer.from(fixture.valid[0].token, 'base64');
  const [sig, sigPayload] = dagDecode(token);
  const issuer = sigPayload[DELEGATION_TAG].iss;
  const keyBytes = base58btc.decode(issuer.replace('did:key:', ''));
  assert.equal(Buffer.from(keyBytes.subarray(0, 2)).toString('hex'), 'ed01');
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(keyBytes.subarray(2))]);
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  const ok = verify(null, Buffer.from(dagEncode(sigPayload)), key, Buffer.from(sig));
  assert.equal(ok, true);
});

test('EIP-712 header differs from the fixture EdDSA header', () => {
  assert.notEqual(
    Buffer.from(EIP712_VARSIG_HEADER).toString('hex'),
    '3401ed01ed011371',
  );
});
