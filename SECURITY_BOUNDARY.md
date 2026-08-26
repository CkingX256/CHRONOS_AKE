# Security Boundary

This artifact separates the protocol theorem boundary, executable implementation tests, network emulation, and untested physical assumptions.

## Symbolic boundary

The positive Tamarin models cover Fast context binding/authentication/secrecy, Sync message provenance and pending-anchor ordering, and the `f=1, n=4, q=3` Two-Phase QER manifest/root/non-equivocation properties. The exact checker separately establishes quorum arithmetic through `f=50`, exhaustive quorum intersection for `f=1..4`, constructor order, canonical test vectors, commitments, and the Pending invariant. Exact checks are not Tamarin proofs.

The symbolic claims have these explicit exceptions:

- Disclosure of an endpoint decapsulation private key after an attacker has archived QER ciphertext is outside past-QER secrecy; the construction does not claim endpoint post-compromise secrecy for those archived ciphertexts.
- Later authority signing-key disclosure does not reveal an already erased resident share, but it can invalidate future non-equivocation if the compromised signer participates afterward.
- Resident-share erasure is an explicit state transition. A theorem requiring erasure does not apply before `ShareErased` occurs.
- Quorum non-equivocation requires at most `f` Byzantine authorities and an honest signer in the quorum intersection whose signing key and durable `SignOnce(pairID, rootVersion)` state were not compromised before the relevant final signature.
- Cryptographic primitives are modeled through idealized constructors/equations or standard library interfaces; implementation tests do not replace reductions for Ed25519, X25519, HKDF, ChaCha20-Poly1305, SHA-256, or canonical CBOR.

## Implementation boundary

SQLite durability uses WAL, `synchronous=FULL`, foreign keys, a busy timeout, and explicit `BEGIN IMMEDIATE` transactions. Durable replay insertion and release intent commit occur before application release. A crash after that commit may lose one delivery but may not cause a second release. Filesystem durability scenarios are executed on WSL's native ext4, then result artifacts are copied back to the Windows project directory.

Transition locking implements priority `QER > SYNC > FAST`. QER can durably request cancellation while Sync is in `PREPARE`; once Sync enters `COMMIT`, QER waits and must revalidate the resulting anchor. Crash or kill tests establish only the enumerated failpoints and observed SQLite/filesystem stack.

Lease validation uses an injected logical test clock and durable monotonic high-water. Peer traffic is not a lease-renewal input. A lease lifetime of exactly `2*Delta_clock` is retained only as a negative boundary case; the accepted configuration requires a strict inequality.

## Network and physical boundary

Mininet, OVSBridge, Linux network namespaces, TC/netem, independent processes, and UDP sockets provide controlled network emulation. They are not physical-hardware benchmarks, real wireless or satellite traces, RF/channel measurements, production deployment evidence, or silicon-PUF evidence. Profile names such as “LAN-like” and “satellite-like” describe only configured emulation parameters.

PUF helper calculations, where retained, are toy-model calculations generated from scripts. They do not establish entropy, unclonability, reliability, aging behavior, side-channel resistance, or fabrication-specific security for a silicon PUF.
