#!/usr/bin/env node
/**
 * End-to-end demo of the EIP-712 varsig profile (no network, no funds):
 *
 *   delegation (wallet signs readable typed data) -> invocation
 *   -> receipt payload (ucan-wg/receipt PR #2 shape)
 */
import { privateKeyToAccount } from 'viem/accounts';
import {
  EIP712_VARSIG_HEADER,
  DELEGATION_TAG,
  INVOCATION_TAG,
  buildDelegationTypedData,
  buildInvocationTypedData,
  toEthSignTypedData,
  signTypedDataWithKey,
  verifyDelegationEnvelope,
  verifyInvocationEnvelope,
  webauthnChallengeForSigPayload,
} from '../src/index.js';
import { buildReceiptPayload } from '../src/receipt.js';

const pk = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const account = privateKeyToAccount(pk);
const issuer = `did:pkh:eip155:314159:${account.address.toLowerCase()}`;

const delegation = {
  iss: issuer,
  aud: 'did:key:z6MkmJceVoQSHs45cReEXoLtWm1wosCG8RLxfKwhxoqzoTkC',
  sub: issuer,
  cmd: '/filecoin/pay/spend',
  pol: [
    ['==', '.rail', 'filecoin-pay'],
    ['<=', '.amount', 50000000], // 50 USDFC (6 decimals)
  ],
  nonce: Uint8Array.from({ length: 16 }, (_, i) => i + 1),
  nbf: 1767225600,
  exp: 1893456000,
};

const td = buildDelegationTypedData({ payload: delegation });
console.log('EIP-712 typed data (signable with eth_signTypedData_v4):');
console.log(JSON.stringify(toEthSignTypedData(td), null, 2));

const signature = await signTypedDataWithKey({ privateKey: pk, typedData: td });
const envelope = { signature, sigPayload: { h: EIP712_VARSIG_HEADER, [DELEGATION_TAG]: delegation } };
const verified = await verifyDelegationEnvelope(envelope, { now: 1790000000 });
console.log('\nDelegation verified:', verified.valid, verified.signer);

const invocation = {
  iss: issuer,
  sub: issuer,
  cmd: '/filecoin/pay/spend',
  args: { rail: 'filecoin-pay', amount: 12500000, provider: 'f01234' },
  prf: [],
  nonce: Uint8Array.from({ length: 16 }, (_, i) => 0xa0 + i),
  exp: 1893456000,
  iat: 1767225600,
};
const invTd = buildInvocationTypedData({ payload: invocation });
const invSig = await signTypedDataWithKey({ privateKey: pk, typedData: invTd });
const invEnvelope = { signature: invSig, sigPayload: { h: EIP712_VARSIG_HEADER, [INVOCATION_TAG]: invocation } };
const invVerified = await verifyInvocationEnvelope(invEnvelope, { now: 1790000000 });
console.log('Invocation verified:', invVerified.valid, invVerified.signer);

const receipt = await buildReceiptPayload({
  executor: issuer,
  invocation,
  out: { ok: { rail: 'filecoin-pay', amount: 12500000 } },
  nonce: Uint8Array.from({ length: 16 }, (_, i) => 0x10 + i),
  iat: 1767225600,
});
console.log('\nReceipt payload (ucan/inv@1.0.0, cmd /ucan/assert/receipt):');
console.log('  cmd:', receipt.cmd);
console.log('  ran:', receipt.args.ran.toString());
console.log('  out:', JSON.stringify(receipt.args.out));

console.log('\nWebAuthn challenge for the same delegation SigPayload:');
console.log(' ', webauthnChallengeForSigPayload(EIP712_VARSIG_HEADER, delegation, DELEGATION_TAG));
