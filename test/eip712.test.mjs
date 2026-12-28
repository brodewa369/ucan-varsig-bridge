import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { hexToBytes } from 'viem';
import {
  DELEGATION_TAG,
  INVOCATION_TAG,
  EIP712_VARSIG_HEADER,
  buildDelegationTypedData,
  buildInvocationTypedData,
  toEthSignTypedData,
  verifyDelegationEnvelope,
  verifyInvocationEnvelope,
  sigPayloadHash,
} from '../src/index.js';

const doc = JSON.parse(await readFile(new URL('../vectors/eip712-vectors.json', import.meta.url), 'utf8'));
const NOW = 1790000000;

function payloadFromJson(p) {
  const out = { ...p };
  if (typeof out.nonce === 'string') out.nonce = hexToBytes(out.nonce);
  return out;
}

for (const v of doc.vectors) {
  test(`${v.id} — ${v.description}`, async () => {
    const payload = payloadFromJson(v.payload);
    const tag = v.kind === 'delegation' ? DELEGATION_TAG : INVOCATION_TAG;
    const envelope = {
      signature: v.signature,
      sigPayload: { h: hexToBytes(v.varsigHeader), [tag]: payload },
    };
    const verify = v.kind === 'delegation' ? verifyDelegationEnvelope : verifyInvocationEnvelope;

    if (v.expect.valid) {
      const result = await verify(envelope, { now: NOW });
      assert.equal(result.valid, true);
      assert.equal(result.signer.toLowerCase(), v.expect.signer.toLowerCase());
      if (v.sigPayloadHash) {
        assert.equal(sigPayloadHash(hexToBytes(v.varsigHeader), payload, tag), v.sigPayloadHash);
      }
      if (v.typedData) {
        const td = v.kind === 'delegation'
          ? buildDelegationTypedData({ payload })
          : buildInvocationTypedData({ payload });
        assert.deepEqual(toEthSignTypedData(td), v.typedData);
      }
    } else {
      await assert.rejects(verify(envelope, { now: NOW }), (err) => {
        assert.equal(err.code, v.expect.code);
        return true;
      });
    }
  });
}

test('non-canonical / tampered signature fails', async () => {
  const v = doc.vectors.find((x) => x.id === 'VD-001');
  const payload = payloadFromJson(v.payload);
  const sig = v.signature.slice(0, -2) + '00';
  await assert.rejects(
    verifyDelegationEnvelope(
      { signature: sig, sigPayload: { h: EIP712_VARSIG_HEADER, [DELEGATION_TAG]: payload } },
      { now: NOW },
    ),
    (err) => ['invalid_signature', 'signer_mismatch'].includes(err.code),
  );
});

test('domain defaults: name UCAN, version 1, zero verifyingContract', () => {
  const v = doc.vectors.find((x) => x.id === 'VD-001');
  const td = buildDelegationTypedData({ payload: payloadFromJson(v.payload) });
  assert.equal(td.domain.name, 'UCAN');
  assert.equal(td.domain.version, '1');
  assert.equal(td.domain.chainId, 314159n);
  assert.equal(td.domain.verifyingContract, '0x0000000000000000000000000000000000000000');
});
