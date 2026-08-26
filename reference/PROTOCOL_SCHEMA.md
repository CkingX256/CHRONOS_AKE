# CHRONOS-AKE Protocol Schema

All protocol objects use RFC 8949 deterministic CBOR. Hashes, signatures, AEAD associated data, and KDF inputs consume the same canonical bytes. A UDP payload larger than 1200 bytes is rejected before transmission.

## Common rules

- Byte strings are encoded as CBOR byte strings, never hexadecimal text on the wire.
- Integers are unsigned and minimally encoded.
- Maps are prohibited in signed protocol bodies. Signed bodies are fixed-order arrays beginning with a domain tag and schema version.
- Signatures and transport metadata are envelopes around signed bodies and are not silently included in a body hash.
- Authority identifiers in a quorum are distinct and strictly increasing.
- Pair identifiers, hashes, anchors, shares, commitments, X25519 public keys, and Ed25519 public keys are 32 bytes. Ed25519 signatures are 64 bytes. Sync/QER nonces are 32 bytes and ChaCha20-Poly1305 nonces are 12 bytes. A wrapped 32-byte share ciphertext is 48 bytes including its authentication tag.
- The transport envelope is `["CHRONOS-UDP", 1, kind, objectID, body]`; `objectID` is a 16-byte transport duplicate-suppression identifier and is not substituted for a protocol replay key.

## Fast Mode

`FastContext = ["CHRONOS-FAST-CONTEXT", 1, pairID, rootVersion, anchorHash, epoch, direction, action, sequence]`.

The packet key and AEAD associated data bind the exact canonical context. Replay identity is the SHA-256 digest of the complete canonical context. The replay row and release intent are committed before plaintext is released.

## Arbitration

- `M1 = ["CHRONOS-SYNC-M1", 1, pairID, baseAnchor, rootVersion, syncEpoch, nonceA, deltaA]`
- `M2 = ["CHRONOS-SYNC-M2", 1, H(M1), candidateAnchor, nonceB]`
- `FinalA = ["CHRONOS-SYNC-FINAL", 1, pairID, H(M1), H(M2), candidateAnchorHash]`

The responder stores the candidate as Pending after M2 and may make it Active only after verifying the exact FinalA signature.

Signed envelopes are fixed arrays: `["CHRONOS-SYNC-SIGNED-M1",1,M1,sigA]`, `["CHRONOS-SYNC-SIGNED-M2",1,M2,sigB]`, and `["CHRONOS-SYNC-SIGNED-FINAL",1,FinalA,sigA]`. The signed bytes are the canonical body, not the envelope.

## Two-Phase QER

`RecoveryIntent = ["CHRONOS-QER-INTENT", 1, pairID, rootVersion, certifiedAnchorHash, activation, expiry, authorizationDigest, nonce, orderedAuthorityIDs]`.

For authority `i`, sample an independent 32-byte `rho_i` and compute:

`c_i = H("QER-SHARE-COMMIT", rho_i)`.

The signed contribution body is:

`Rec_i = ["CHRONOS-QER-RECORD", 1, authorityID, RecoveryIntent, c_i, ciphertextA, ciphertextB]`.

Each endpoint verifies the authority signature, decrypts its ciphertext, and requires `H("QER-SHARE-COMMIT", decryptedShare) == c_i`.

For the strictly ordered selected records:

`M = H("QER-FINAL", RecoveryIntent, H(Rec_i1), ..., H(Rec_iq))`.

Final votes sign the exact 32-byte `M`. An honest authority durably stores `(pairID, rootVersion) -> M`; it may return the same signature again but must reject a different manifest.

The root uses the ordered shares as HKDF input and binds `pairID`, `rootVersion`, `certifiedAnchorHash`, `M`, ordered authority IDs, and ordered record digests in HKDF salt/info. Consequently, under collision resistance and the free-constructor abstraction, one accepted manifest determines one ordered record set, one accepted share set, and one Pair Root.

Concretely, IKM is `CanonicalCBOR(["CHRONOS-QER-ORDERED-SHARES",1,rho_i1,...,rho_iq])`; salt is `H("CHRONOS-QER-ROOT-SALT",pairID,rootVersion,certifiedAnchorHash,M)`; info is `["CHRONOS-QER-PAIR-ROOT",1,pairID,rootVersion,certifiedAnchorHash,M,orderedAuthorityIDs,orderedRecordDigests]`. The Tamarin free constructor uses this order.

## Durable state-machine order

- Fast receive: validate context/lease/AEAD, begin immediate transaction, insert unique replay key and release intent, commit, then release plaintext.
- Sync responder: `ACTIVE_OLD -> PENDING_CANDIDATE -> ACTIVE_NEW`; only valid FinalA crosses the second edge.
- Transition priority is `QER > SYNC > FAST`. QER requests cancellation of Sync in prepare; it waits for Sync already in atomic commit and then revalidates the resulting anchor.
