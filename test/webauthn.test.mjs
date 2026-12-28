import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import {
  verifyWebAuthnAssertion,
  webauthnChallengeForSigPayload,
  EIP712_VARSIG_HEADER,
  DELEGATION_TAG,
} from '../src/index.js';

const rpId = 'app.example.test';
const origin = 'https://app.example.test';

const payload = {
  iss: 'did:pkh:eip155:314159:0x70997970c51812dc3a010c7d01b50e0d17dc79c8',
  aud: 'did:key:z6MkmJceVoQSHs45cReEXoLtWm1wosCG8RLxfKwhxoqzoTkC',
  sub: null,
  cmd: '/filecoin/pay/spend',
  pol: [],
  nonce: Uint8Array.from({ length: 16 }, (_, i) => i + 1),
  exp: 1893456000,
};

function makeAssertion(overrides = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const challenge = overrides.challenge ?? webauthnChallengeForSigPayload(EIP712_VARSIG_HEADER, payload, DELEGATION_TAG);
  const clientDataJSON = Buffer.from(JSON.stringify({
    type: 'webauthn.get',
    challenge,
    origin: overrides.origin ?? origin,
    crossOrigin: false,
  }));
  const rpIdHash = createHash('sha256').update(rpId).digest();
  const flags = Buffer.from([overrides.flags ?? 0x05]); // UP | UV
  const signCount = Buffer.alloc(4);
  const authenticatorData = Buffer.concat([rpIdHash, flags, signCount]);
  const signedBytes = Buffer.concat([authenticatorData, createHash('sha256').update(clientDataJSON).digest()]);
  const signature = cryptoSign('sha256', signedBytes, privateKey);
  return {
    assertion: { authenticatorData, clientDataJSON, signature },
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }),
    challenge,
  };
}

test('valid WebAuthn assertion for a SigPayload challenge', () => {
  const { assertion, publicKey, challenge } = makeAssertion();
  const res = verifyWebAuthnAssertion({
    assertion,
    challenge,
    expectedRpId: rpId,
    expectedOrigin: origin,
    publicKey,
    requireUserVerification: true,
  });
  assert.equal(res.valid, true);
  assert.equal(res.flags.up, true);
  assert.equal(res.flags.uv, true);
  assert.equal(res.signCount, 0);
});

test('challenge is a 34-byte sha2-256 multihash, base64url encoded', () => {
  const challenge = webauthnChallengeForSigPayload(EIP712_VARSIG_HEADER, payload, DELEGATION_TAG);
  const bytes = Buffer.from(challenge, 'base64url');
  assert.equal(bytes.length, 34);
  assert.equal(bytes.subarray(0, 2).toString('hex'), '1220');
});

test('challenge mismatch is rejected', () => {
  const { assertion, publicKey } = makeAssertion();
  assert.throws(
    () => verifyWebAuthnAssertion({ assertion, challenge: 'AAAA', expectedRpId: rpId, expectedOrigin: origin, publicKey }),
    (err) => err.code === 'challenge_mismatch',
  );
});

test('origin mismatch is rejected', () => {
  const { assertion, publicKey, challenge } = makeAssertion({ origin: 'https://evil.example' });
  assert.throws(
    () => verifyWebAuthnAssertion({ assertion, challenge, expectedRpId: rpId, expectedOrigin: origin, publicKey }),
    (err) => err.code === 'origin_mismatch',
  );
});

test('UP flag missing is rejected', () => {
  const { assertion, publicKey, challenge } = makeAssertion({ flags: 0x04 }); // UV only
  assert.throws(
    () => verifyWebAuthnAssertion({ assertion, challenge, expectedRpId: rpId, expectedOrigin: origin, publicKey }),
    (err) => err.code === 'user_not_present',
  );
});

test('tampered authenticator data fails the P-256 signature', () => {
  const { assertion, publicKey, challenge } = makeAssertion();
  assertion.authenticatorData[36] ^= 0x01; // flip signCount byte
  assert.throws(
    () => verifyWebAuthnAssertion({ assertion, challenge, expectedRpId: rpId, expectedOrigin: origin, publicKey }),
    (err) => err.code === 'invalid_signature',
  );
});
