# UCAN Varsig Bridge

**EIP-712 and WebAuthn varsig profiles for UCAN 1.0 — typed data, test vectors, and a Filecoin Pay agent reference flow.**

Status: **v0.1 proof of concept** (2026-12-29), responding to [Filecoin PGF R&D RFP 3](https://www.filpgf.io/rnd/#rfp-3):
*Bridging UCAN to Mainstream Web3, On-Chain Execution and AI Agents*.

A UCAN 1.0 delegation is signed over `DAG-CBOR(SigPayload)` with a varsig header.
That is fine for agents, and useless for a MetaMask user: the wallet shows an opaque
blob. This repository is the missing bridge — a readable EIP-712 typed-data profile
(plus the passkey/WebAuthn side) that keeps the signature bound to the exact UCAN
bytes, with executable evidence instead of prose.

## The gap (checked 2026-12-29)

| Where | What is missing |
|---|---|
| `ChainAgnostic/varsig` 1.0.1 README | zero mentions of EIP-712 and WebAuthn; no payload-encoding code for EIP-712 (issue [#27](https://github.com/ChainAgnostic/varsig/issues/27)) |
| varsig PR [#11](https://github.com/ChainAgnostic/varsig/pull/11) (WebAuthn type) | open since 2023-08-08, header still `TODO` |
| varsig PR [#13](https://github.com/ChainAgnostic/varsig/pull/13) (EIP-712/JWS vectors) | open since 2024-02-12 |
| varsig issues [#25](https://github.com/ChainAgnostic/varsig/issues/25)–[#28](https://github.com/ChainAgnostic/varsig/issues/28) | EIP712Domain, `verifyingContract`, encoding code, header commitment — all unanswered |
| `ucan-wg/receipt` PR [#2](https://github.com/ucan-wg/receipt/pull/2) | receipt spec rewrite is still an open PR |
| `ucan-wg/spec` fixtures/1.0.0 | delegation, invocation, policy — **no receipt fixtures**; no shared vectors across JS/Rust/Go |

## What is in this repository

| Path | What it is |
|---|---|
| `specs/eip712-varsig.md` | The profile: exact varsig header, EIP712Domain, typed-data structs for delegation and invocation, verification, security notes |
| `specs/webauthn-varsig.md` | WebAuthn side: varsig PR #11 recap, `challenge = multihash(sha256(DAG-CBOR(SigPayload)))`, what is and is not implemented |
| `src/varsig.js` | varsig v1 header codec (uvarint, secp256k1/SHA codes, provisional `0xE712` payload encoding) |
| `src/eip712.js` | Typed-data builders (delegation + invocation), `eth_signTypedData_v4` JSON, sign and verify via [viem](https://viem.sh) |
| `src/webauthn.js` | WebAuthn assertion verification (client data, flags, rpIdHash, P-256 signature) and challenge helper |
| `src/receipt.js` | Receipt payload builder following `ucan-wg/receipt` PR #2 (receipt = invocation of `/ucan/assert/receipt`) |
| `src/did.js` | `did:pkh:eip155:<chainId>:<address>` helpers |
| `vectors/eip712-vectors.json` | 8 deterministic vectors: valid delegation/invocation, wrong domain, tamper, header swap, expiry, null subject, verifyingContract mismatch |
| `vectors/ucan-spec-1.0.0-delegation.json` | Copy of the `ucan-wg/spec` 1.0.0 fixture used to round-trip the CBOR/envelope layer |
| `test/` | 26 `node --test` cases (vectors, varsig header vs. the UCAN README example, Ed25519 fixture signature, WebAuthn, receipt) |

## Quick start

```bash
npm install
npm test          # 26 tests
npm run vectors   # regenerate vectors/eip712-vectors.json
npm run demo      # prints a MetaMask-signable delegation + verifies it end to end
```

Node 22+.

## The profile at a glance

**varsig header** (provisional payload-encoding code `0xE712`):

```
34 01 EC 01 E7 01 1B 92 CE 03
│  │  │     │     │  └── EIP-712 payload encoding (0xE712, varint)
│  │  │     │     └───── keccak-256 (0x1B)
│  │  │     └─────────── secp256k1-pub (0xE7)
│  │  └───────────────── ECDSA (0xEC)
│  └──────────────────── varsig v1
└─────────────────────── varsig prefix 0x34
```

**EIP712Domain** — `name = "UCAN"`, `version = "1"`,
`chainId = the issuer did:pkh:eip155 chain`, `verifyingContract = profile-pinned
address or zero address`, no `salt`.

**`UcanDelegation` message** — `sigPayloadHash` (keccak256 of the whole
`SigPayload` CBOR, header included), `iss`, `aud`, `sub`, `cmd`, `nonce`, `nbf`,
`exp`, `policyHash`, `metaHash`.

**`UcanInvocation` message** — `sigPayloadHash`, `iss`, `sub`, `aud`, `cmd`,
`nonce`, `exp`, `iat`, `argsHash`, `prfHash`.

The verifier rebuilds the typed data from the envelope — it never trusts a
wallet-side copy — recovers the signer, and requires it to equal the address in
`iss`. `sigPayloadHash` covers the varsig header, so swapping the algorithm or
encoding breaks the signature (vector `VD-004`).

## Not in scope (matches RFP 3)

- a production agent framework or wallet product;
- new signature schemes beyond EIP-712 and WebAuthn;
- on-chain UCAN verification, or storing delegations/invocations/receipts on-chain.

## Roadmap (the grant proposal)

- **M1** — EIP-712 varsig profile + typed-data schemas; reference implementation; MetaMask signing demo; upstream PRs/answers on varsig #25–#28.
- **M2** — WebAuthn varsig support (build on PR #11) + finalised UCAN Receipt spec (help land PR #2; schema, refusal semantics, vectors).
- **M3** — Cross-language interop suite run against the live UCAN 1.0 libraries (iso-ucan JS, ucantone Go, rs-ucan Rust), disagreements filed upstream.
- **M4** — Filecoin Pay AI-agent reference flow: wallet owner delegates a 50 USDFC / 7-day cap, agent invokes, service validates the chain off-chain, receipt records what happened.

## References

- UCAN 1.0.0 — https://github.com/ucan-wg/spec
- UCAN Delegation 1.0.0 — https://github.com/ucan-wg/delegation
- UCAN Invocation 1.0.0 — https://github.com/ucan-wg/invocation
- varsig 1.0.1 — https://github.com/ChainAgnostic/varsig
- UCAN Receipt PR #2 — https://github.com/ucan-wg/receipt/pull/2
- Filecoin PGF R&D — https://www.filpgf.io/rnd/

## License

MIT
