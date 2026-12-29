# EIP-712 varsig profile for UCAN 1.0

**Status:** DRAFT 0.1 — 2026-12-29
**Editors:** brodewa369 (UCAN Varsig Bridge)
**Related:** [UCAN 1.0.0][ucan] · [UCAN Delegation 1.0.0][delegation] · [UCAN Invocation 1.0.0][invocation] · [varsig 1.0.1][varsig] · varsig issues [#25][i25], [#26][i26], [#27][i27], [#28][i28] · varsig PR [#13][pr13]

This document specifies how a UCAN 1.0 envelope is signed as EIP-712 typed data, so
that an EVM wallet (MetaMask, Rabby, hardware wallets) can show the signer what they
are delegating, while the signature still commits to the exact UCAN `SigPayload`.
A reference implementation and test vectors live in this repository.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as
described in BCP 14 when they appear in all capitals.

---

## 1. The varsig header

A UCAN 1.0 envelope is `[signature bytes, SigPayload]` where
`SigPayload = { h: VarsigHeader, "ucan/<tag>@<version>": payload }` and the signature
covers `DAG-CBOR(SigPayload)` ([UCAN 1.0.0 § Envelope][ucan]).

For this profile `h` MUST be the following varsig v1 header:

```
0x34 0x01 0xEC 0x01 0xE7 0x01 0x1B 0x92 0xCE 0x03
```

| Segment | Bytes | Meaning |
|---|---|---|
| Prefix | `34` | varsig |
| Version | `01` | v1 |
| Signature algorithm | `EC 01` | ECDSA (multicodec 0xEC) |
| Curve | `E7 01` | secp256k1-pub (0xE7) |
| Hash | `1B` | keccak-256 (0x1B) |
| Payload encoding | `92 CE 03` | **provisional** EIP-712 (varint of `0xE712`) |

**The payload-encoding code is provisional.** varsig 1.0.1 defines payload encodings
for verbatim (`0x5F`), DAG-CBOR (`0x71`), DAG-JSON (`0x0129`) and EIP-191
(`0xE191` + sub-code), but nothing for "the payload is signed as an EIP-712
typed-data digest" (varsig issue [#27][i27]). This profile proposes a dedicated
multicodec `eip-712` payload-encoding entry and, until it is assigned, pins `0xE712`
(which mirrors `0xE191`). A verifier that implements this profile MUST require this
exact header; it MUST NOT accept another encoding code as EIP-712.

The header is **inside the signed bytes**: `sigPayloadHash` (below) is taken over
`DAG-CBOR(SigPayload)`, so the algorithm, curve, hash and encoding cannot be swapped
without invalidating the signature (varsig issue [#28][i28]).

---

## 2. EIP712Domain

The domain is NOT carried in the envelope; a verifier derives it from the issuer DID
and the profile configuration. It has exactly four fields — no `salt`:

| Field | Value |
|---|---|
| `name` | `"UCAN"` |
| `version` | `"1"` |
| `chainId` | the chain id of the issuer's `did:pkh:eip155:<chainId>:<address>` |
| `verifyingContract` | profile-defined address, default `0x0000000000000000000000000000000000000000` |

Rules:

- `iss` MUST be a `did:pkh:eip155:<chainId>:<address>` DID. A `chainId` in the
  EIP-712 domain different from the DID's chain id is a verification failure
  (`domain_mismatch`).
- `verifyingContract` is never chosen by the wallet. A profile (for example a
  Filecoin Pay settlement profile) MAY pin a contract address; when it does, a
  verifier configured with a non-zero value MUST reject a signature made with any
  other value. With no profile contract, the value is the zero address.
- `salt` MUST NOT be present.

This answers the questions in varsig issues [#25][i25] and [#26][i26] with a concrete
proposal: fixed name/version, chain id from the DID, zero-address fallback, domain
implied by header + issuer DID.

---

## 3. Typed data

### 3.1 `UcanDelegation`

`primaryType = "UcanDelegation"`

| Field | EIP-712 type | Derived from the delegation payload |
|---|---|---|
| `sigPayloadHash` | `bytes32` | `keccak256(DAG-CBOR(SigPayload))` |
| `iss` | `string` | `iss` |
| `aud` | `string` | `aud` |
| `sub` | `string` | `sub`, or `""` when `null` |
| `cmd` | `string` | `cmd` |
| `nonce` | `bytes` | `nonce` |
| `nbf` | `uint64` | `nbf`, or `0` when absent |
| `exp` | `uint64` | `exp`, or `0` when `null` |
| `policyHash` | `bytes32` | `keccak256(DAG-CBOR(pol))` |
| `metaHash` | `bytes32` | `keccak256(DAG-CBOR(meta))`, or `bytes32(0)` when absent |

### 3.2 `UcanInvocation`

`primaryType = "UcanInvocation"`

| Field | EIP-712 type | Derived from the invocation payload |
|---|---|---|
| `sigPayloadHash` | `bytes32` | `keccak256(DAG-CBOR(SigPayload))` |
| `iss` | `string` | `iss` |
| `sub` | `string` | `sub` |
| `aud` | `string` | `aud`, or `""` when absent |
| `cmd` | `string` | `cmd` |
| `nonce` | `bytes` | `nonce` |
| `exp` | `uint64` | `exp`, or `0` when `null` |
| `iat` | `uint64` | `iat`, or `0` when absent |
| `argsHash` | `bytes32` | `keccak256(DAG-CBOR(args))` |
| `prfHash` | `bytes32` | `keccak256(DAG-CBOR(prf))` |

The optional `cause` (receipt CID) is **not** a field of `UcanInvocation`: it is
provenance rather than authority and stays committed through `sigPayloadHash`.
A profile that wants it displayed can define a separate primaryType (same as
a profile that wants `asset`/limits visible).

### 3.3 Derivation rules

- `SigPayload = { h, "<tag>": payload }` with the tag `ucan/dlg@1.0.0` or
  `ucan/inv@1.0.0`; `DAG-CBOR` means the canonical encoding used by UCAN 1.0.
- The typed-data message MUST be derived from the envelope by the verifier. Wallets
  and libraries MUST NOT take a "display" message from another source; there is no
  second copy of the fields.
- `uint64` values MUST fit UCAN's 53-bit integer range. Seconds-resolution
  timestamps satisfy this.
- `0` is the sentinel for "absent" on `nbf`, `exp` (null) and `iat`. A verifier MUST
  treat `exp == 0` in the typed data as `exp: null` only when the payload field is
  `null`/absent.

---

## 4. Signing

The wallet signs with EIP-712 (`eth_signTypedData_v4`) over:

```json
{
  "types": {
    "EIP712Domain": [
      {"name": "name", "type": "string"},
      {"name": "version", "type": "string"},
      {"name": "chainId", "type": "uint256"},
      {"name": "verifyingContract", "type": "address"}
    ],
    "UcanDelegation": [
      {"name": "sigPayloadHash", "type": "bytes32"},
      {"name": "iss", "type": "string"},
      {"name": "aud", "type": "string"},
      {"name": "sub", "type": "string"},
      {"name": "cmd", "type": "string"},
      {"name": "nonce", "type": "bytes"},
      {"name": "nbf", "type": "uint64"},
      {"name": "exp", "type": "uint64"},
      {"name": "policyHash", "type": "bytes32"},
      {"name": "metaHash", "type": "bytes32"}
    ]
  },
  "primaryType": "UcanDelegation",
  "domain": {
    "name": "UCAN",
    "version": "1",
    "chainId": 314159,
    "verifyingContract": "0x0000000000000000000000000000000000000000"
  },
  "message": { "...": "derived per §3" }
}
```

The resulting signature MUST be the 65-byte canonical form `r || s || v` with
`v` in `{27, 28}` and low-S (`s <= n/2`), as required by varsig's canonical
signature rules. It goes in envelope position `0` unchanged; the `SigPayload` is
unchanged.

> The signature is an ECDSA signature over the EIP-712 digest, not over
> `DAG-CBOR(SigPayload)` directly. What binds the two is `sigPayloadHash` inside the
> signed struct.

---

## 5. Verification

A verifier that receives `[signature, sigPayload]` performs:

1. Decode `h = sigPayload.h`; require the exact §1 header (`unsupported_varsig`
   otherwise). Reject trailing bytes in `h`.
2. Locate the payload at the expected tag; require the tag that matches the type it
   is verifying (`invalid_payload` otherwise).
3. Rebuild the EIP-712 typed data from the payload and `h` using §2–§3
   (`sigPayloadHash` recomputed from the exact envelope bytes).
4. Recover the signer from `signature` and the typed-data digest
   (`invalid_signature` if recovery fails).
5. Parse `iss` as `did:pkh:eip155:<chainId>:<address>`; require the recovered address
   to equal `<address>` (`signer_mismatch`).
6. Check time bounds when validating a delegation: `nbf <= now <= exp` when present
   (`not_yet_valid`, `expired`).
7. Continue with the ordinary UCAN 1.0 validation (principal alignment, capabilities,
   policies, revocation, …).

Error codes used by this repository's reference implementation:
`unsupported_varsig`, `invalid_payload`, `invalid_signature`, `signer_mismatch`,
`not_yet_valid`, `expired`, `domain_mismatch` (surfaced as `signer_mismatch` when
recovery simply yields a different address).

A conforming verifier MUST NOT:
- trust an unverified `sigPayloadHash` or any field taken from the wallet view;
- accept a header whose payload encoding is not the EIP-712 code;
- accept a `chainId`/domain that does not match the issuer DID and profile.

---

## 6. Security considerations

- **Header/algorithm confusion.** Because `sigPayloadHash` covers the whole
  `SigPayload`, changing `h` (e.g. to DAG-CBOR, or to a different curve) changes the
  digest and the signature no longer recovers the issuer. Vector `VD-004` covers the
  naive header swap.
- **Replay across chains / apps.** The EIP-712 domain contributes the issuer's chain
  id and the profile's `verifyingContract`; a signature for one domain does not
  verify under another (vector `VD-002`, `VD-007`).
- **Policy visibility.** `pol` can be arbitrary IPLD, so the wallet sees only its
  hash. Wallets SHOULD render the decoded policy out-of-band when they understand it;
  they MUST still sign the hash-bound struct.
- **Off-chain verification only.** This profile does not put UCANs, delegations or
  receipts on-chain (RFP 3 out-of-scope). A contract may verify the same digest if a
  profile requires it; that is not part of this document.
- **Malleability.** Low-S and `v ∈ {27,28}` are required (varsig § Canonical
  Signatures); signers MUST normalise, verifiers MUST reject other forms.

---

## 7. Open questions

Tracked upstream rather than solved here:

- varsig **#25** — EIP712Domain: this document proposes fixed name/version/chainId/
  verifyingContract and "implied, not carried". Needs WG confirmation.
- varsig **#26** — `verifyingContract` for off-chain UCANs: zero-address fallback
  vs profile-pinned address.
- varsig **#27** — payload-encoding multicodec for EIP-712 (`0xE712` proposed,
  unregistered).
- varsig **#28** — full-`SigPayload` commitment (accepted here via
  `sigPayloadHash`).
- varsig **#27** discussion (2026-12-29): minikwave (Blockwave Labs) adopts
  §3.1/§3.2 as the canonical v0.2.0 target (`sigPayloadHash`, `nonce` as
  `bytes`, `metaHash`, `prfHash = keccak256(DAG-CBOR(prf))` over CID links in
  payload order); `cause` stays out of `UcanInvocation`.
- varsig **#13** — PR adding JWS + EIP-712 test vectors (open since 2024).
- varsig **#12** — whether detached signatures must cover the algorithm choice.
- delegation **#29** — delegation payloads carry no `prf`; derivations here do not
  add one.

## 8. Test vectors

`vectors/eip712-vectors.json` contains eight deterministic vectors (signer: the
public Hardhat test key #1):

| ID | Expect | What it covers |
|---|---|---|
| VD-001 | valid | delegation, chainId 314159, zero verifyingContract |
| VD-002 | invalid `signer_mismatch` | signed with domain chainId 1, issuer DID says 314159 |
| VD-003 | invalid `signer_mismatch` | `cmd` tampered after signing |
| VD-004 | invalid `unsupported_varsig` | header swapped to DAG-CBOR after signing |
| VD-005 | invalid `expired` | exp in the past |
| VD-006 | valid | delegation with `sub: null` |
| VD-007 | invalid `signer_mismatch` | signed with verifyingContract `0x…bEEF`, verified with zero address |
| VI-001 | valid | invocation (`argsHash`, `prfHash`) |

Run `npm test` (the suite re-verifies every vector and round-trips the
`ucan-wg/spec` 1.0.0 fixture to keep the CBOR/envelope layer honest).

---

[ucan]: https://github.com/ucan-wg/spec
[delegation]: https://github.com/ucan-wg/delegation
[invocation]: https://github.com/ucan-wg/invocation
[varsig]: https://github.com/ChainAgnostic/varsig
[i25]: https://github.com/ChainAgnostic/varsig/issues/25
[i26]: https://github.com/ChainAgnostic/varsig/issues/26
[i27]: https://github.com/ChainAgnostic/varsig/issues/27
[i28]: https://github.com/ChainAgnostic/varsig/issues/28
[pr13]: https://github.com/ChainAgnostic/varsig/pull/13
