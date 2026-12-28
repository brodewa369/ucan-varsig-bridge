#!/usr/bin/env node
/**
 * Generate deterministic EIP-712 varsig test vectors for UCAN 1.0.
 *
 * Signer key: the well-known Hardhat/Anvil test key #1. It has no funds and
 * exists only so that this file is reproducible; do not use it anywhere real.
 */
import { writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { privateKeyToAccount } from 'viem/accounts';
import {
  EIP712_VARSIG_HEADER,
  DELEGATION_TAG,
  INVOCATION_TAG,
  buildDelegationTypedData,
  buildInvocationTypedData,
  signTypedDataWithKey,
  toEthSignTypedData,
  sigPayloadHash,
  encodeVarsigHeader,
} from '../src/index.js';
import { encode as dagCborEncode } from '@ipld/dag-cbor';
import { bytesToHex } from 'viem';

const __dirname = dirname(fileURLToPath(import.meta.url));
const outPath = join(__dirname, '..', 'vectors', 'eip712-vectors.json');

const PRIVATE_KEY = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const account = privateKeyToAccount(PRIVATE_KEY);
const addressLower = account.address.toLowerCase();
const ISSUER = `did:pkh:eip155:314159:${addressLower}`;
const AUD = 'did:key:z6MkmJceVoQSHs45cReEXoLtWm1wosCG8RLxfKwhxoqzoTkC';
const NOW = 1790000000; // 2026-09-21 (used by tests for time-bounds checks)

const hex = (b) => bytesToHex(b);

function jsonPayload(payload) {
  const out = { ...payload };
  if (out.nonce instanceof Uint8Array) out.nonce = bytesToHex(out.nonce);
  return out;
}

function vectorBase(id, kind, description, payload, extra = {}) {
  return {
    id,
    kind,
    description,
    varsigHeader: hex(EIP712_VARSIG_HEADER),
    payload: jsonPayload(payload),
    ...extra,
  };
}

const nonce1 = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
const delegation = {
  iss: ISSUER,
  aud: AUD,
  sub: ISSUER,
  cmd: '/filecoin/pay/spend',
  pol: [
    ['==', '.rail', 'filecoin-pay'],
    ['<=', '.amount', 50000000],
  ],
  nonce: nonce1,
  nbf: 1767225600,
  exp: 1893456000,
};

const vectors = [];

// VD-001 — valid delegation
{
  const td = buildDelegationTypedData({ payload: delegation });
  const signature = await signTypedDataWithKey({ privateKey: PRIVATE_KEY, typedData: td });
  vectors.push({
    ...vectorBase('VD-001', 'delegation', 'valid EIP-712 delegation (Filecoin Calibration chainId 314159, zero verifyingContract)', delegation),
    typedData: toEthSignTypedData(td),
    sigPayloadCbor: hex(dagCborEncode({ h: EIP712_VARSIG_HEADER, [DELEGATION_TAG]: delegation })),
    sigPayloadHash: sigPayloadHash(EIP712_VARSIG_HEADER, delegation, DELEGATION_TAG),
    signature,
    expect: { valid: true, signer: account.address },
  });
}

// VD-002 — signed for the wrong chainId (domain chainId 1 instead of the DID's 314159)
{
  const td = buildDelegationTypedData({ payload: delegation });
  const wrongDomainTd = { ...td, domain: { ...td.domain, chainId: 1n } };
  const signature = await signTypedDataWithKey({ privateKey: PRIVATE_KEY, typedData: wrongDomainTd });
  vectors.push({
    ...vectorBase('VD-002', 'delegation', 'invalid: signed with EIP712Domain chainId 1 while iss names eip155:314159', delegation),
    signature,
    expect: { valid: false, code: 'signer_mismatch' },
  });
}

// VD-003 — payload tampered after signing (cmd changed)
{
  const tampered = { ...delegation, cmd: '/filecoin/pay/spend-all' };
  const v1 = vectors[0];
  vectors.push({
    ...vectorBase('VD-003', 'delegation', 'invalid: cmd changed after signing; signature from VD-001', tampered),
    signature: v1.signature,
    expect: { valid: false, code: 'signer_mismatch' },
  });
}

// VD-004 — header swapped from EIP-712 to DAG-CBOR after signing
{
  const dagCborHeader = encodeVarsigHeader({ algorithm: 'ecdsa', curve: 'secp256k1', hash: 'keccak_256', payloadEncoding: 'dag_cbor' });
  vectors.push({
    ...vectorBase('VD-004', 'delegation', 'invalid: varsig header claims DAG-CBOR encoding but signature from VD-001', delegation, {
      varsigHeader: hex(dagCborHeader),
    }),
    signature: vectors[0].signature,
    expect: { valid: false, code: 'unsupported_varsig' },
  });
}

// VD-005 — expired delegation (signature valid; exp in the past)
{
  const expired = { ...delegation, exp: 1700000000 };
  const td = buildDelegationTypedData({ payload: expired });
  const signature = await signTypedDataWithKey({ privateKey: PRIVATE_KEY, typedData: td });
  vectors.push({
    ...vectorBase('VD-005', 'delegation', 'invalid: delegation expired (exp 1700000000 < now 1790000000)', expired),
    signature,
    expect: { valid: false, code: 'expired' },
  });
}

// VD-006 — delegation with sub null (delegation may omit a subject)
{
  const subNull = { ...delegation, sub: null };
  const td = buildDelegationTypedData({ payload: subNull });
  const signature = await signTypedDataWithKey({ privateKey: PRIVATE_KEY, typedData: td });
  vectors.push({
    ...vectorBase('VD-006', 'delegation', 'valid: sub null encoded as empty string in typed data', subNull),
    typedData: toEthSignTypedData(td),
    signature,
    expect: { valid: true, signer: account.address },
  });
}

// VD-007 — signed with a different verifyingContract than the verifier expects
{
  const profileContract = '0x000000000000000000000000000000000000bEEF';
  const td = buildDelegationTypedData({ payload: delegation, verifyingContract: profileContract });
  const signature = await signTypedDataWithKey({ privateKey: PRIVATE_KEY, typedData: td });
  vectors.push({
    ...vectorBase('VD-007', 'delegation', 'invalid: signed with verifyingContract 0x…bEEF but verified against the zero-address default', delegation),
    signature,
    expect: { valid: false, code: 'signer_mismatch' },
  });
}

// VI-001 — valid invocation
{
  const invocation = {
    iss: ISSUER,
    sub: ISSUER,
    cmd: '/filecoin/pay/spend',
    args: { rail: 'filecoin-pay', amount: 12500000, provider: 'f01234' },
    prf: [],
    nonce: Uint8Array.from({ length: 16 }, (_, i) => 0xa0 + i),
    exp: 1893456000,
    iat: 1767225600,
  };
  const td = buildInvocationTypedData({ payload: invocation });
  const signature = await signTypedDataWithKey({ privateKey: PRIVATE_KEY, typedData: td });
  vectors.push({
    ...vectorBase('VI-001', 'invocation', 'valid EIP-712 invocation (argsHash + prfHash)', invocation),
    typedData: toEthSignTypedData(td),
    sigPayloadHash: sigPayloadHash(EIP712_VARSIG_HEADER, invocation, INVOCATION_TAG),
    signature,
    expect: { valid: true, signer: account.address },
  });
}

const doc = {
  spec: 'ucan-varsig-bridge eip712 v0.1',
  generatedAt: '2026-12-29',
  notes: [
    'Transferable test vectors for the EIP-712 varsig profile (specs/eip712-varsig.md).',
    'The signer key is the public Hardhat/Anvil test key #1; it holds nothing and is only for reproducibility.',
    `NOW used for time-bound checks in tests: ${NOW}.`,
    'varsigHeader for EIP-712 is provisional: 0x34 0x01 0xec 0x01 0xe7 0x01 0x1b 0x92 0xce 0x03 (0xE712 payload-encoding code is not registered).',
  ],
  signer: { address: account.address, privateKey: PRIVATE_KEY },
  domainDefaults: {
    name: 'UCAN',
    version: '1',
    verifyingContract: '0x0000000000000000000000000000000000000000',
  },
  vectors,
};

await writeFile(outPath, JSON.stringify(doc, null, 2) + '\n', 'utf8');
console.log(`wrote ${vectors.length} vectors -> ${outPath}`);
