# WebAuthn varsig for UCAN 1.0 — v0.1 notes

**Status:** DRAFT 0.1 — 2026-12-29
**Related:** varsig PR [#11][pr11] ("definition of a webauthn varsig type") · varsig 1.0.1 · [EIP-712 varsig profile][eip712]

This file records the WebAuthn (passkey) side of the varsig work: what the existing
PR proposes, how a UCAN `SigPayload` is bound to a WebAuthn assertion, and what this
repository implements today.

## 1. What varsig PR #11 already proposes

PR #11 adds a WebAuthn varig shape:

```
webauthn-varsig = webauthn-varsig-header client-data-length client-data-json
                  authenticator-data-length authenticator-data signature
```

- the `signature` field is itself a varsig body (e.g. the ES256 body for a P-256
  authenticator);
- the signed payload is the WebAuthn `challenge` in `clientDataJSON`, encoded as a
  **multihash** of the payload (the payload being encoded the way the inner varsig
  body says);
- verification extracts `clientDataJSON` and `authenticatorData`, checks the
  multihash, and verifies the assertion signature over
  `authenticatorData || SHA-256(clientDataJSON)`.

Open in that PR: the concrete `webauthn-varsig-header` value is still a `TODO`.

## 2. Binding to a UCAN SigPayload (proposal)

For UCAN 1.0 the natural payload is the `SigPayload`, not the inner payload alone —
same reasoning as the EIP-712 profile: the varsig header must be covered.

```
SigPayload     = { h: VarsigHeader, "ucan/<tag>@<version>": payload }
challenge      = base64url( 0x12 0x20 || sha256( DAG-CBOR(SigPayload) ) )   // 34-byte multihash
```

- `0x12 0x20` is the multihash prefix for SHA2-256 / 32 bytes.
- `base64url`, no padding, as required by WebAuthn's `clientDataJSON.challenge`.
- The inner signature varsig body is ES256 (P-256, SHA-256).

## 3. Verification (what `src/webauthn.js` does)

Given a WebAuthn assertion (`authenticatorData`, `clientDataJSON`, `signature`),
the expected challenge, RP id, origin and the credential's P-256 public key:

1. parse `clientDataJSON`; require `type == "webauthn.get"`;
2. require `challenge` to equal the expected challenge and `origin` the expected
   origin; reject `crossOrigin: true`;
3. `authenticatorData` MUST be at least 37 bytes;
   `rpIdHash == SHA-256(expectedRpId)`; flags bit 0x01 (UP) MUST be set; UV is
   required when the profile demands user verification;
4. verify the ECDSA P-256 / SHA-256 signature over
   `authenticatorData || SHA-256(clientDataJSON)`.

The module exports `webauthnChallengeForSigPayload(header, payload, tag)` and
`verifyWebAuthnAssertion({assertion, challenge, expectedRpId, expectedOrigin, publicKey})`.
Tests build a synthetic passkey assertion (P-256 key, 37-byte authenticator data,
clientDataJSON) and cover mismatches and tampering.

## 4. Not implemented yet (in the grant scope)

- A concrete outer `webauthn` varsig header/type value (the PR #11 `TODO`) and the
  exact byte layout of the envelope's `signature` field when it carries a WebAuthn
  assertion.
- Cross-language vectors and a browser (MetaMask passkey / platform authenticator)
  end-to-end demo.
- RP/origin trust policy for Filecoin services (what `rpId` a Filecoin Pay service
  is allowed to expect).

These are exactly the pieces the RFP 3 WebAuthn work item would close.

[pr11]: https://github.com/ChainAgnostic/varsig/pull/11
[eip712]: ./eip712-varsig.md
