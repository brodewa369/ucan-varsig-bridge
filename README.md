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
| `src/receipt.js` | Receipt payload builder + `verifyReceiptPayload` for `ucan-wg/receipt` PR #2 (receipt = invocation of `/ucan/assert/receipt`) |
| `src/did.js` | `did:pkh:eip155:<chainId>:<address>` helpers |
| `vectors/eip712-vectors.json` | 8 deterministic vectors: valid delegation/invocation, wrong domain, tamper, header swap, expiry, null subject, verifyingContract mismatch |
| `vectors/receipt-vectors.json` | 12 payload-level Receipt conformance vectors for `ucan-wg/receipt` PR #2 (c78f580): ok, refusal, result union, task mismatch, aud, exp, prf, cmd |
| `vectors/ucan-spec-1.0.0-delegation.json` | Copy of the `ucan-wg/spec` 1.0.0 fixture used to round-trip the CBOR/envelope layer |
| `test/` | 39 `node --test` cases (EIP-712 vectors, varsig header vs. the UCAN README example, Ed25519 fixture signature, WebAuthn, receipt + receipt vectors) |

## Quick start

```bash
npm install
npm test          # 39 tests
npm run vectors   # regenerate vectors/eip712-vectors.json
npm run vectors:receipt  # regenerate vectors/receipt-vectors.json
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

## Receipt conformance vectors (`ucan-wg/receipt` PR #2)

`vectors/receipt-vectors.json` holds 12 payload-level conformance vectors for
the draft at `c78f580` (signature-scheme neutral):

| ID | Expect | Covers |
|---|---|---|
| R-001 | valid | ok receipt: `ran` = Task CID, `out.ok`, `aud` omitted, `prf: []`, `exp: null` |
| R-002 | valid | refusal: `out = { error: { message } }` |
| R-003 / R-004 | invalid `invalid_result_union` | `out` with both / neither of `ok` and `error` |
| R-005 | invalid `task_mismatch` | `ran` is the CID of a different Task |
| R-006 | invalid `aud_must_be_omitted` | `aud` present |
| R-007 | invalid `expired` | `exp` non-null and `at >= exp` |
| R-008 | valid | `exp: null` semantics (permanent) at a later time |
| R-009 | invalid `missing_proof_chain` | `iss != sub` with `prf: []` |
| R-010 | invalid `prf_must_be_empty` | `iss == sub` with non-empty `prf` |
| R-011 | invalid `not_a_receipt` | `cmd` is not `/ucan/assert/receipt` |
| R-012 | invalid `missing_exp` | `exp` field absent |

Task CID = CIDv1(DAG-CBOR, SHA-256) of the map `{sub, cmd, args, nonce}` — the
worked example is in `task` (`preimage`, `taskCid`, `otherTaskCid`). `nonce` is
standard base64; `ran` and `prf` entries are CID strings.
`test/receipt-vectors.test.mjs` recomputes the Task CID and runs every vector
through `verifyReceiptPayload()`.

Cross-implementation check: Veridex at `bc61473` reproduced the worked Task CID
and matched all 12 accept/reject decisions (see the ucan-wg/receipt PR #2
discussion, 2026-12-29). R-009 is a payload-level rule check — it does not
exercise delegated proof-chain validation.

Proposed upstream location: `ucan-wg/receipt/fixtures/general/` (or
`fixtures/receipt-vectors.json`), sibling to `fixtures/same-task/` from PR #3.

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
