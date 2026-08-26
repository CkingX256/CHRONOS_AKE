"""Executable CHRONOS-AKE reference aligned with the formal message schema."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .cbor import dumps, loads
from .crypto import (
    SCHEMA_VERSION,
    canonical_hash,
    ed_public,
    hkdf,
    raw_ed_public,
    raw_x_public,
    unwrap_share,
    wrap_share,
)
from .durable import DurableStore
from .schema import DOMAIN_TAGS, FIXED_BYTE_LENGTHS, MAX_UDP_OBJECT_BYTES

TAG_ANCHOR = DOMAIN_TAGS["anchor"]
TAG_FAST_CONTEXT = DOMAIN_TAGS["fast_context"]
TAG_FAST_KEY = DOMAIN_TAGS["fast_key"]
TAG_FAST_DATA = DOMAIN_TAGS["fast_data"]
TAG_QER_INTENT = DOMAIN_TAGS["qer_intent"]
TAG_QER_COMMIT = DOMAIN_TAGS["qer_share_commit"]
TAG_QER_RECORD = DOMAIN_TAGS["qer_record"]
TAG_QER_RECORD_DIGEST = DOMAIN_TAGS["qer_record_digest"]
TAG_QER_FINAL = DOMAIN_TAGS["qer_final"]
TAG_QER_ROOT = DOMAIN_TAGS["qer_root"]
TAG_QER_ROOT_SALT = DOMAIN_TAGS["qer_root_salt"]
TAG_QER_ORDERED_SHARES = DOMAIN_TAGS["qer_ordered_shares"]
TAG_QER_WRAP_AAD = DOMAIN_TAGS["qer_wrap_aad"]
TAG_SYNC_M1 = DOMAIN_TAGS["sync_m1"]
TAG_SYNC_M2 = DOMAIN_TAGS["sync_m2"]
TAG_SYNC_FINAL = DOMAIN_TAGS["sync_final"]
TAG_LEASE = DOMAIN_TAGS["lease"]



def validate_lease_window(not_before: int, not_after: int, delta_clock: int) -> None:
    if delta_clock < 0 or not_after <= not_before:
        raise ValueError("invalid lease interval")
    if not_after - not_before <= 2 * delta_clock:
        raise ValueError("lease lifetime must be strictly greater than twice clock uncertainty")


def _strict_ids(values: Iterable[int]) -> tuple[int, ...]:
    result = tuple(values)
    if result != tuple(sorted(set(result))):
        raise ValueError("authority identifiers must be distinct and strictly ordered")
    return result


def _fixed_bytes(name: str, value: object) -> bytes:
    expected = int(FIXED_BYTE_LENGTHS[name])
    if not isinstance(value, bytes) or len(value) != expected:
        raise ValueError(f"{name} must be exactly {expected} bytes")
    return value


def _wire_size(body: object) -> int:
    encoded = dumps(body)
    if len(encoded) > MAX_UDP_OBJECT_BYTES:
        raise ValueError("protocol object exceeds 1200-byte UDP limit")
    return len(encoded)


@dataclass(frozen=True)
class Anchor:
    pair_id: bytes
    anchor_sequence: int
    root_version: int
    policy_epoch: int
    previous_anchor: bytes
    kind: str
    delta_a: bytes
    delta_b: bytes
    anchor_hash: bytes

    def __post_init__(self) -> None:
        _fixed_bytes("pair_id", self.pair_id)
        _fixed_bytes("anchor_hash", self.previous_anchor)
        _fixed_bytes("hash", self.delta_a)
        _fixed_bytes("hash", self.delta_b)
        _fixed_bytes("anchor_hash", self.anchor_hash)

    def body(self) -> list[object]:
        return [
            TAG_ANCHOR,
            SCHEMA_VERSION,
            self.pair_id,
            self.anchor_sequence,
            self.root_version,
            self.policy_epoch,
            self.previous_anchor,
            self.kind,
            self.delta_a,
            self.delta_b,
        ]


def make_anchor(
    pair_id: bytes,
    sequence: int,
    root_version: int,
    policy_epoch: int,
    previous_anchor: bytes,
    kind: str,
    delta_a: bytes,
    delta_b: bytes,
) -> Anchor:
    body = [
        TAG_ANCHOR,
        SCHEMA_VERSION,
        pair_id,
        sequence,
        root_version,
        policy_epoch,
        previous_anchor,
        kind,
        delta_a,
        delta_b,
    ]
    return Anchor(
        pair_id,
        sequence,
        root_version,
        policy_epoch,
        previous_anchor,
        kind,
        delta_a,
        delta_b,
        canonical_hash("CHRONOS-ANCHOR-ID", body),
    )


def anchor_from_body(body: object) -> Anchor:
    if not isinstance(body, list) or body[:2] != [TAG_ANCHOR, SCHEMA_VERSION] or len(body) != 10:
        raise ValueError("invalid anchor body")
    anchor = make_anchor(body[2], body[3], body[4], body[5], body[6], body[7], body[8], body[9])
    return anchor


@dataclass(frozen=True)
class RecoveryIntent:
    pair_id: bytes
    root_version: int
    certified_anchor_hash: bytes
    activation: int
    expiry: int
    authorization_digest: bytes
    nonce: bytes
    ordered_authority_ids: tuple[int, ...]

    def __post_init__(self) -> None:
        _strict_ids(self.ordered_authority_ids)
        _fixed_bytes("pair_id", self.pair_id)
        _fixed_bytes("anchor_hash", self.certified_anchor_hash)
        _fixed_bytes("hash", self.authorization_digest)
        _fixed_bytes("qer_nonce", self.nonce)
        if self.expiry <= self.activation:
            raise ValueError("QER expiry must follow activation")

    def body(self) -> list[object]:
        return [
            TAG_QER_INTENT,
            SCHEMA_VERSION,
            self.pair_id,
            self.root_version,
            self.certified_anchor_hash,
            self.activation,
            self.expiry,
            self.authorization_digest,
            self.nonce,
            list(self.ordered_authority_ids),
        ]

    @property
    def intent_id(self) -> bytes:
        return canonical_hash("CHRONOS-QER-INTENT-ID", self.body())


Wrapped = tuple[bytes, bytes, bytes]


@dataclass(frozen=True)
class ShareRecord:
    authority_id: int
    recovery_intent: RecoveryIntent
    share_commitment: bytes
    ciphertext_a: Wrapped
    ciphertext_b: Wrapped

    def __post_init__(self) -> None:
        _fixed_bytes("share_commitment", self.share_commitment)
        for wrapped in (self.ciphertext_a, self.ciphertext_b):
            if len(wrapped) != 3:
                raise ValueError("wrapped share must have three fields")
            _fixed_bytes("x25519_public_key", wrapped[0])
            _fixed_bytes("chacha20poly1305_nonce", wrapped[1])
            if not isinstance(wrapped[2], bytes) or len(wrapped[2]) != 48:
                raise ValueError("wrapped 32-byte share ciphertext must be 48 bytes")

    def body(self) -> list[object]:
        return [
            TAG_QER_RECORD,
            SCHEMA_VERSION,
            self.authority_id,
            self.recovery_intent.body(),
            self.share_commitment,
            list(self.ciphertext_a),
            list(self.ciphertext_b),
        ]

    @property
    def digest(self) -> bytes:
        return canonical_hash(TAG_QER_RECORD_DIGEST, self.body())


@dataclass(frozen=True)
class SignedShare:
    record: ShareRecord
    signature: bytes

    def envelope(self) -> list[object]:
        _fixed_bytes("ed25519_signature", self.signature)
        value = ["CHRONOS-QER-SIGNED-RECORD", SCHEMA_VERSION, self.record.body(), self.signature]
        _wire_size(value)
        return value


def qer_manifest_id(intent: RecoveryIntent, records: Iterable[ShareRecord]) -> bytes:
    ordered = tuple(records)
    ids = tuple(record.authority_id for record in ordered)
    if ids != intent.ordered_authority_ids:
        raise ValueError("manifest records do not match ordered selected authorities")
    return canonical_hash(TAG_QER_FINAL, intent.body(), *[record.digest for record in ordered])


def derive_qer_root(intent: RecoveryIntent, manifest_id: bytes, records: tuple[ShareRecord, ...], shares: tuple[bytes, ...]) -> bytes:
    if len(records) != len(shares) or not records:
        raise ValueError("root derivation requires the exact non-empty selected share set")
    ordered_ids = [record.authority_id for record in records]
    ikm = dumps([TAG_QER_ORDERED_SHARES, SCHEMA_VERSION, *shares])
    salt = canonical_hash(
        TAG_QER_ROOT_SALT,
        intent.pair_id,
        intent.root_version,
        intent.certified_anchor_hash,
        manifest_id,
    )
    info = [
        TAG_QER_ROOT,
        SCHEMA_VERSION,
        intent.pair_id,
        intent.root_version,
        intent.certified_anchor_hash,
        manifest_id,
        ordered_ids,
        [record.digest for record in records],
    ]
    return hkdf(ikm, salt, info)


@dataclass(frozen=True)
class RootBundle:
    intent: RecoveryIntent
    manifest_id: bytes
    shares: tuple[SignedShare, ...]
    final_votes: tuple[tuple[int, bytes], ...]


@dataclass(frozen=True)
class Lease:
    subject: str
    pair_id: bytes
    action: str
    anchor_hash: bytes
    policy_epoch: int
    not_before: int
    not_after: int
    lease_sequence: int
    signatures: tuple[tuple[int, bytes], ...]

    def __post_init__(self) -> None:
        _fixed_bytes("pair_id", self.pair_id)
        _fixed_bytes("anchor_hash", self.anchor_hash)

    def body(self) -> list[object]:
        return [
            TAG_LEASE,
            SCHEMA_VERSION,
            self.subject,
            self.pair_id,
            self.action,
            self.anchor_hash,
            self.policy_epoch,
            self.not_before,
            self.not_after,
            self.lease_sequence,
        ]


@dataclass(frozen=True)
class FastContext:
    pair_id: bytes
    root_version: int
    anchor_hash: bytes
    epoch: int
    direction: str
    action: str
    sequence: int

    def __post_init__(self) -> None:
        _fixed_bytes("pair_id", self.pair_id)
        _fixed_bytes("anchor_hash", self.anchor_hash)

    def body(self) -> list[object]:
        return [
            TAG_FAST_CONTEXT,
            SCHEMA_VERSION,
            self.pair_id,
            self.root_version,
            self.anchor_hash,
            self.epoch,
            self.direction,
            self.action,
            self.sequence,
        ]


@dataclass(frozen=True)
class FastPacket:
    sender: str
    context: FastContext
    lease: Lease
    final_a: bytes | None
    nonce: bytes
    ciphertext: bytes

    def __post_init__(self) -> None:
        _fixed_bytes("chacha20poly1305_nonce", self.nonce)
        if self.final_a is not None:
            _fixed_bytes("ed25519_signature", self.final_a)

    def envelope(self) -> list[object]:
        value = [
            "CHRONOS-FAST-PACKET",
            SCHEMA_VERSION,
            self.sender,
            self.context.body(),
            self.lease.body(),
            [[aid, sig] for aid, sig in self.lease.signatures],
            self.final_a,
            self.nonce,
            self.ciphertext,
        ]
        _wire_size(value)
        return value

    @classmethod
    def from_envelope(cls, value: object) -> "FastPacket":
        if not isinstance(value, list) or len(value) != 9 or value[:2] != ["CHRONOS-FAST-PACKET", SCHEMA_VERSION]:
            raise ValueError("invalid Fast packet envelope")
        sender, context_body, lease_body, signatures, final_a, nonce, ciphertext = value[2:]
        if not isinstance(context_body, list) or len(context_body) != 9 or context_body[:2] != [TAG_FAST_CONTEXT, SCHEMA_VERSION]:
            raise ValueError("invalid Fast context")
        context = FastContext(
            context_body[2], context_body[3], context_body[4], context_body[5],
            context_body[6], context_body[7], context_body[8],
        )
        if not isinstance(lease_body, list) or len(lease_body) != 10 or lease_body[:2] != [TAG_LEASE, SCHEMA_VERSION]:
            raise ValueError("invalid lease body")
        lease = Lease(
            lease_body[2], lease_body[3], lease_body[4], lease_body[5], lease_body[6],
            lease_body[7], lease_body[8], lease_body[9],
            tuple((int(item[0]), bytes(item[1])) for item in signatures),
        )
        packet = cls(str(sender), context, lease, bytes(final_a) if final_a is not None else None, bytes(nonce), bytes(ciphertext))
        packet.envelope()
        return packet


@dataclass(frozen=True)
class SyncM1:
    pair_id: bytes
    base_anchor: bytes
    root_version: int
    sync_epoch: int
    nonce_a: bytes
    delta_a: bytes
    signature: bytes

    def __post_init__(self) -> None:
        _fixed_bytes("pair_id", self.pair_id)
        _fixed_bytes("anchor_hash", self.base_anchor)
        _fixed_bytes("sync_nonce", self.nonce_a)
        _fixed_bytes("hash", self.delta_a)

    def body(self) -> list[object]:
        return [TAG_SYNC_M1, SCHEMA_VERSION, self.pair_id, self.base_anchor, self.root_version, self.sync_epoch, self.nonce_a, self.delta_a]

    def envelope(self) -> list[object]:
        _fixed_bytes("ed25519_signature", self.signature)
        value = ["CHRONOS-SYNC-SIGNED-M1", SCHEMA_VERSION, self.body(), self.signature]
        _wire_size(value)
        return value

    @classmethod
    def from_envelope(cls, value: object) -> "SyncM1":
        if not isinstance(value, list) or len(value) != 4 or value[:2] != ["CHRONOS-SYNC-SIGNED-M1", SCHEMA_VERSION]:
            raise ValueError("invalid M1 envelope")
        body, signature = value[2], value[3]
        if not isinstance(body, list) or len(body) != 8 or body[:2] != [TAG_SYNC_M1, SCHEMA_VERSION]:
            raise ValueError("invalid M1 body")
        return cls(body[2], body[3], body[4], body[5], body[6], body[7], signature)


@dataclass(frozen=True)
class SyncM2:
    m1_hash: bytes
    candidate_anchor: Anchor
    nonce_b: bytes
    signature: bytes

    def __post_init__(self) -> None:
        _fixed_bytes("hash", self.m1_hash)
        _fixed_bytes("sync_nonce", self.nonce_b)

    def body(self) -> list[object]:
        return [TAG_SYNC_M2, SCHEMA_VERSION, self.m1_hash, self.candidate_anchor.body(), self.nonce_b]

    def envelope(self) -> list[object]:
        _fixed_bytes("ed25519_signature", self.signature)
        value = ["CHRONOS-SYNC-SIGNED-M2", SCHEMA_VERSION, self.body(), self.signature]
        _wire_size(value)
        return value

    @classmethod
    def from_envelope(cls, value: object) -> "SyncM2":
        if not isinstance(value, list) or len(value) != 4 or value[:2] != ["CHRONOS-SYNC-SIGNED-M2", SCHEMA_VERSION]:
            raise ValueError("invalid M2 envelope")
        body, signature = value[2], value[3]
        if not isinstance(body, list) or len(body) != 5 or body[:2] != [TAG_SYNC_M2, SCHEMA_VERSION]:
            raise ValueError("invalid M2 body")
        return cls(body[2], anchor_from_body(body[3]), body[4], signature)


@dataclass(frozen=True)
class FinalA:
    pair_id: bytes
    m1_hash: bytes
    m2_hash: bytes
    candidate_anchor_hash: bytes
    signature: bytes

    def __post_init__(self) -> None:
        _fixed_bytes("pair_id", self.pair_id)
        _fixed_bytes("hash", self.m1_hash)
        _fixed_bytes("hash", self.m2_hash)
        _fixed_bytes("anchor_hash", self.candidate_anchor_hash)

    def body(self) -> list[object]:
        return [TAG_SYNC_FINAL, SCHEMA_VERSION, self.pair_id, self.m1_hash, self.m2_hash, self.candidate_anchor_hash]

    def envelope(self) -> list[object]:
        _fixed_bytes("ed25519_signature", self.signature)
        value = ["CHRONOS-SYNC-SIGNED-FINAL", SCHEMA_VERSION, self.body(), self.signature]
        _wire_size(value)
        return value

    @classmethod
    def from_envelope(cls, value: object) -> "FinalA":
        if not isinstance(value, list) or len(value) != 4 or value[:2] != ["CHRONOS-SYNC-SIGNED-FINAL", SCHEMA_VERSION]:
            raise ValueError("invalid FinalA envelope")
        body, signature = value[2], value[3]
        if not isinstance(body, list) or len(body) != 6 or body[:2] != [TAG_SYNC_FINAL, SCHEMA_VERSION]:
            raise ValueError("invalid FinalA body")
        return cls(body[2], body[3], body[4], body[5], signature)


class Authority:
    def __init__(self, authority_id: int, state_path: str | Path, corrupt: bool = False):
        self.authority_id = authority_id
        self.corrupt = corrupt
        self.store = DurableStore(state_path)
        row = self.store.connection.execute("SELECT value FROM metadata WHERE key='authority_signing_private'").fetchone()
        if row is None:
            self.signing_key = Ed25519PrivateKey.generate()
            raw = self.signing_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
            with self.store.transaction() as db:
                db.execute("INSERT INTO metadata(key,value) VALUES('authority_signing_private',?)", (raw,))
        else:
            self.signing_key = Ed25519PrivateKey.from_private_bytes(bytes(row[0]))
        self.public_key = raw_ed_public(self.signing_key.public_key())

    def contribute(self, intent: RecoveryIntent, public_a: bytes, public_b: bytes, split: bool = False) -> SignedShare:
        if self.authority_id not in intent.ordered_authority_ids:
            raise ValueError("authority not selected by recovery intent")
        if split and not self.corrupt:
            raise ValueError("split share is Byzantine-test-only")
        share_a = os.urandom(32)
        share_b = os.urandom(32) if split else share_a
        commitment = canonical_hash(TAG_QER_COMMIT, share_a)
        aad = dumps([TAG_QER_WRAP_AAD, SCHEMA_VERSION, intent.body(), self.authority_id])
        record = ShareRecord(
            self.authority_id,
            intent,
            commitment,
            wrap_share(share_a, public_a, intent.intent_id, self.authority_id, "A", aad),
            wrap_share(share_b, public_b, intent.intent_id, self.authority_id, "B", aad),
        )
        signature = self.signing_key.sign(dumps(record.body()))
        return SignedShare(record, signature)

    def final_vote(self, manifest_id: bytes, pair_id: bytes, root_version: int) -> bytes:
        if self.corrupt:
            return self.signing_key.sign(manifest_id)
        return self.store.sign_once(pair_id, root_version, manifest_id, self.signing_key.sign)


class AuthoritySet:
    def __init__(self, root: str | Path, f: int = 1, corrupt_ids: tuple[int, ...] = ()):
        self.f = f
        self.n = 3 * f + 1
        self.q = 2 * f + 1
        state_root = Path(root)
        self.authorities = [
            Authority(i, state_root / f"authority_{i}.sqlite", i in corrupt_ids)
            for i in range(self.n)
        ]
        self.public_keys = {authority.authority_id: authority.public_key for authority in self.authorities}

    def make_intent(
        self,
        pair_id: bytes,
        root_version: int,
        anchor_hash: bytes,
        activation: int,
        expiry: int,
        authority_ids: tuple[int, ...] | None = None,
        nonce: bytes | None = None,
        authorization_digest: bytes | None = None,
    ) -> RecoveryIntent:
        ids = _strict_ids(authority_ids or tuple(range(self.q)))
        if len(ids) != self.q:
            raise ValueError("exact QER quorum required")
        return RecoveryIntent(
            pair_id,
            root_version,
            anchor_hash,
            activation,
            expiry,
            authorization_digest or canonical_hash("CHRONOS-QER-AUTHORIZATION", pair_id, root_version, anchor_hash),
            nonce or os.urandom(32),
            ids,
        )

    def finalize(self, intent: RecoveryIntent, signed_shares: Iterable[SignedShare]) -> RootBundle:
        shares = tuple(sorted(signed_shares, key=lambda item: item.record.authority_id))
        ids = tuple(item.record.authority_id for item in shares)
        if ids != intent.ordered_authority_ids or len(ids) != self.q:
            raise ValueError("share set does not match exact selected quorum")
        for item in shares:
            if item.record.recovery_intent != intent:
                raise ValueError("share recovery intent mismatch")
            ed_public(self.public_keys[item.record.authority_id]).verify(item.signature, dumps(item.record.body()))
        manifest_id = qer_manifest_id(intent, tuple(item.record for item in shares))
        votes = tuple(
            (authority_id, self.authorities[authority_id].final_vote(manifest_id, intent.pair_id, intent.root_version))
            for authority_id in ids
        )
        return RootBundle(intent, manifest_id, shares, votes)

    def build_bundle(self, device_a: "Device", device_b: "Device", intent: RecoveryIntent) -> RootBundle:
        shares = tuple(
            self.authorities[authority_id].contribute(intent, device_a.kem_public, device_b.kem_public)
            for authority_id in intent.ordered_authority_ids
        )
        return self.finalize(intent, shares)

    def issue_lease(
        self,
        subject: str,
        pair_id: bytes,
        action: str,
        anchor_hash: bytes,
        policy_epoch: int,
        not_before: int,
        not_after: int,
        lease_sequence: int,
        authority_ids: tuple[int, ...] | None = None,
    ) -> Lease:
        ids = _strict_ids(authority_ids or tuple(range(self.q)))
        unsigned = Lease(subject, pair_id, action, anchor_hash, policy_epoch, not_before, not_after, lease_sequence, ())
        signatures = tuple((i, self.authorities[i].signing_key.sign(dumps(unsigned.body()))) for i in ids)
        return Lease(subject, pair_id, action, anchor_hash, policy_epoch, not_before, not_after, lease_sequence, signatures)


class Device:
    def __init__(self, name: str, public_keys: dict[int, bytes], state_path: str | Path):
        self.name = name
        self.authority_public_keys = public_keys
        self.store = DurableStore(state_path)
        key_rows = dict(self.store.connection.execute("SELECT key,value FROM metadata").fetchall())
        if b"" == key_rows.get("kem_private", b"not-empty"):
            raise ValueError("invalid persisted KEM key")
        if "kem_private" in key_rows:
            self.kem_private = X25519PrivateKey.from_private_bytes(bytes(key_rows["kem_private"]))
            self.history_private = Ed25519PrivateKey.from_private_bytes(bytes(key_rows["history_private"]))
        else:
            self.kem_private = X25519PrivateKey.generate()
            self.history_private = Ed25519PrivateKey.generate()
            kem_raw = self.kem_private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
            history_raw = self.history_private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
            with self.store.transaction() as db:
                db.execute("INSERT INTO metadata(key,value) VALUES('kem_private',?)", (kem_raw,))
                db.execute("INSERT INTO metadata(key,value) VALUES('history_private',?)", (history_raw,))
        self.kem_public = raw_x_public(self.kem_private.public_key())
        self.history_public = raw_ed_public(self.history_private.public_key())
        self.roots: dict[tuple[bytes, int], tuple[bytes, int, int, bytes]] = {}
        self.active_anchors: dict[bytes, Anchor] = {}
        self.pending: dict[bytes, tuple[Anchor, bytes, bytes]] = {}
        self.deltas: dict[bytes, list[bytes]] = {}
        self._load_durable_state()

    @staticmethod
    def _anchor_from_body(body: list[object]) -> Anchor:
        return anchor_from_body(body)

    def _load_durable_state(self) -> None:
        for pair_id, version, anchor_hash, sealed_root, activation, expiry in self.store.connection.execute(
            "SELECT pair_id,root_version,anchor_hash,sealed_root,activation,expiry FROM roots"
        ):
            self.roots[(bytes(pair_id), int(version))] = (bytes(anchor_hash), int(activation), int(expiry), bytes(sealed_root))
        for pair_id, active_anchor, pending_anchor, pending_m1_hash, pending_final_body in self.store.connection.execute(
            "SELECT pair_id,active_anchor,pending_anchor,pending_m1_hash,pending_final_body FROM anchors"
        ):
            pair = bytes(pair_id)
            self.active_anchors[pair] = self._anchor_from_body(loads(bytes(active_anchor)))
            if pending_anchor is not None:
                candidate = self._anchor_from_body(loads(bytes(pending_anchor)))
                if pending_m1_hash is None or pending_final_body is None:
                    raise ValueError("incomplete persisted pending-anchor context")
                self.pending[pair] = (
                    candidate,
                    bytes(pending_m1_hash),
                    loads(bytes(pending_final_body)),
                )
        for pair_id, _sequence, event_hash in self.store.connection.execute(
            "SELECT pair_id,sequence,event_hash FROM local_delta ORDER BY pair_id,sequence"
        ):
            self.deltas.setdefault(bytes(pair_id), []).append(bytes(event_hash))

    def install_root_bundle(self, bundle: RootBundle, role: str, q: int) -> bytes:
        if role not in {"A", "B"}:
            raise ValueError("invalid endpoint role")
        if len(bundle.shares) != q or len(bundle.final_votes) != q:
            raise ValueError("wrong QER quorum cardinality")
        records = tuple(item.record for item in bundle.shares)
        if qer_manifest_id(bundle.intent, records) != bundle.manifest_id:
            raise ValueError("QER final manifest mismatch")
        vote_ids = _strict_ids(aid for aid, _ in bundle.final_votes)
        if vote_ids != bundle.intent.ordered_authority_ids:
            raise ValueError("wrong QER final-vote quorum")
        for aid, signature in bundle.final_votes:
            ed_public(self.authority_public_keys[aid]).verify(signature, bundle.manifest_id)
        accepted = []
        aad = None
        for signed in bundle.shares:
            record = signed.record
            ed_public(self.authority_public_keys[record.authority_id]).verify(signed.signature, dumps(record.body()))
            aad = dumps([TAG_QER_WRAP_AAD, SCHEMA_VERSION, bundle.intent.body(), record.authority_id])
            wrapped = record.ciphertext_a if role == "A" else record.ciphertext_b
            share = unwrap_share(wrapped, self.kem_private, bundle.intent.intent_id, record.authority_id, role, aad)
            if canonical_hash(TAG_QER_COMMIT, share) != record.share_commitment:
                raise ValueError("QER share does not match signed commitment")
            accepted.append(share)
        root = derive_qer_root(bundle.intent, bundle.manifest_id, records, tuple(accepted))
        key = (bundle.intent.pair_id, bundle.intent.root_version)
        with self.store.transaction() as db:
            db.execute(
                "INSERT INTO roots(pair_id,root_version,anchor_hash,sealed_root,activation,expiry,installed_ns) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(pair_id,root_version) DO UPDATE SET anchor_hash=excluded.anchor_hash,sealed_root=excluded.sealed_root,activation=excluded.activation,expiry=excluded.expiry,installed_ns=excluded.installed_ns",
                (bundle.intent.pair_id, bundle.intent.root_version, bundle.intent.certified_anchor_hash, root, bundle.intent.activation, bundle.intent.expiry, time.time_ns()),
            )
        self.roots[key] = (bundle.intent.certified_anchor_hash, bundle.intent.activation, bundle.intent.expiry, root)
        return root

    def set_anchor(self, anchor: Anchor) -> None:
        with self.store.transaction() as db:
            db.execute(
                "INSERT INTO anchors(pair_id,active_anchor,pending_anchor,pending_m1_hash,pending_final_body,generation) VALUES(?,?,NULL,NULL,NULL,?) "
                "ON CONFLICT(pair_id) DO UPDATE SET active_anchor=excluded.active_anchor,pending_anchor=NULL,pending_m1_hash=NULL,pending_final_body=NULL,generation=excluded.generation",
                (anchor.pair_id, dumps(anchor.body()), anchor.anchor_sequence),
            )
            db.execute("DELETE FROM local_delta WHERE pair_id=?", (anchor.pair_id,))
        self.active_anchors[anchor.pair_id] = anchor
        self.deltas[anchor.pair_id] = []

    def append_delta(self, pair_id: bytes, event: bytes) -> None:
        _fixed_bytes("pair_id", pair_id)
        _fixed_bytes("hash", event)
        with self.store.transaction() as db:
            row = db.execute("SELECT max(sequence) FROM local_delta WHERE pair_id=?", (pair_id,)).fetchone()
            sequence = 0 if row[0] is None else int(row[0]) + 1
            db.execute(
                "INSERT INTO local_delta(pair_id,sequence,event_hash) VALUES(?,?,?)",
                (pair_id, sequence, event),
            )
        self.deltas.setdefault(pair_id, []).append(event)

    def delta_root(self, pair_id: bytes) -> bytes:
        return canonical_hash("CHRONOS-DELTA", pair_id, self.deltas.get(pair_id, []))

    def verify_lease(self, lease: Lease, observed_wall: int, q: int) -> None:
        valid = set()
        for aid, signature in lease.signatures:
            ed_public(self.authority_public_keys[aid]).verify(signature, dumps(lease.body()))
            valid.add(aid)
        if len(valid) < q:
            raise ValueError("lease quorum too small")
        effective = self.store.effective_time(lease.pair_id, observed_wall, lease.lease_sequence)
        if not lease.not_before <= effective <= lease.not_after:
            raise ValueError("expired lease")

    def fast_key(self, context: FastContext) -> bytes:
        anchor_hash, activation, expiry, root = self.roots[(context.pair_id, context.root_version)]
        if not activation <= context.epoch <= expiry:
            raise ValueError("inactive root")
        return hkdf(root, canonical_hash("CHRONOS-FAST-SALT", context.body()), [TAG_FAST_KEY, SCHEMA_VERSION, context.body()])

    def make_fast_packet(self, pair_id: bytes, epoch: int, direction: str, action: str, sequence: int, payload: bytes, lease: Lease, q: int, final_a: bytes | None = None) -> FastPacket:
        anchor = self.active_anchors[pair_id]
        self.verify_lease(lease, epoch, q)
        if (lease.subject, lease.pair_id, lease.action, lease.anchor_hash) != (self.name, pair_id, action, anchor.anchor_hash):
            raise ValueError("lease scope mismatch")
        context = FastContext(pair_id, anchor.root_version, anchor.anchor_hash, epoch, direction, action, sequence)
        key = self.fast_key(context)
        nonce = os.urandom(12)
        aad = dumps([TAG_FAST_DATA, SCHEMA_VERSION, self.name, context.body(), canonical_hash("CHRONOS-LEASE-DIGEST", lease.body(), lease.signatures), final_a])
        packet = FastPacket(self.name, context, lease, final_a, nonce, ChaCha20Poly1305(key).encrypt(nonce, payload, aad))
        packet.envelope()
        self.append_delta(pair_id, canonical_hash("CHRONOS-FAST-EVENT", packet.envelope()))
        return packet

    def receive_fast(self, packet: FastPacket, observed_wall: int, q: int, peer_history_public: bytes, failpoint: str | None = None) -> bytes:
        context = packet.context
        self.verify_lease(packet.lease, observed_wall, q)
        if (packet.lease.subject, packet.lease.pair_id, packet.lease.action) != (packet.sender, context.pair_id, context.action):
            raise ValueError("lease sender scope mismatch")
        active = self.active_anchors[context.pair_id]
        if context.anchor_hash != active.anchor_hash:
            pending = self.pending.get(context.pair_id)
            if pending is None or context.anchor_hash != pending[0].anchor_hash or packet.final_a is None:
                raise ValueError("unknown or mismatched Certified Anchor")
            ed_public(peer_history_public).verify(packet.final_a, dumps(pending[2]))
            self.set_anchor(pending[0])
            del self.pending[context.pair_id]
        key = self.fast_key(context)
        aad = dumps([TAG_FAST_DATA, SCHEMA_VERSION, packet.sender, context.body(), canonical_hash("CHRONOS-LEASE-DIGEST", packet.lease.body(), packet.lease.signatures), packet.final_a])
        plaintext = ChaCha20Poly1305(key).decrypt(packet.nonce, packet.ciphertext, aad)
        replay_id = canonical_hash("CHRONOS-REPLAY", context.body())
        release_id = canonical_hash("CHRONOS-RELEASE", replay_id, packet.nonce, packet.ciphertext)
        if failpoint == "before_replay_commit":
            raise RuntimeError("failpoint:before_replay_commit")
        self.store.commit_replay_before_release(replay_id, release_id, canonical_hash("CHRONOS-PLAINTEXT", plaintext))
        if failpoint == "after_replay_commit":
            raise RuntimeError("failpoint:after_replay_commit")
        self.store.mark_released(release_id)
        self.append_delta(context.pair_id, canonical_hash("CHRONOS-FAST-EVENT", packet.envelope()))
        return plaintext

    def create_sync_m1(self, pair_id: bytes, epoch: int) -> SyncM1:
        anchor = self.active_anchors[pair_id]
        base = SyncM1(pair_id, anchor.anchor_hash, anchor.root_version, epoch, os.urandom(32), self.delta_root(pair_id), b"")
        return SyncM1(base.pair_id, base.base_anchor, base.root_version, base.sync_epoch, base.nonce_a, base.delta_a, self.history_private.sign(dumps(base.body())))

    def accept_sync_m1(self, message: SyncM1, peer_history_public: bytes) -> SyncM2:
        anchor = self.active_anchors[message.pair_id]
        if message.base_anchor != anchor.anchor_hash or message.root_version != anchor.root_version:
            raise ValueError("M1 base mismatch")
        ed_public(peer_history_public).verify(message.signature, dumps(message.body()))
        candidate = make_anchor(message.pair_id, anchor.anchor_sequence + 1, anchor.root_version, anchor.policy_epoch, anchor.anchor_hash, "MERGE", message.delta_a, self.delta_root(message.pair_id))
        m1_hash = canonical_hash("CHRONOS-SYNC-M1-HASH", message.body())
        base = SyncM2(m1_hash, candidate, os.urandom(32), b"")
        result = SyncM2(base.m1_hash, base.candidate_anchor, base.nonce_b, self.history_private.sign(dumps(base.body())))
        m2_hash = canonical_hash("CHRONOS-SYNC-M2-HASH", result.body())
        expected_final_body = FinalA(
            message.pair_id, m1_hash, m2_hash, candidate.anchor_hash, b""
        ).body()
        with self.store.transaction() as db:
            changed = db.execute(
                "UPDATE anchors SET pending_anchor=?,pending_m1_hash=?,pending_final_body=? WHERE pair_id=?",
                (dumps(candidate.body()), m1_hash, dumps(expected_final_body), message.pair_id),
            ).rowcount
            if changed != 1:
                raise ValueError("missing durable base anchor for pending proposal")
        self.pending[message.pair_id] = (candidate, m1_hash, expected_final_body)
        return result

    def install_sync_m2(self, m1: SyncM1, m2: SyncM2, peer_history_public: bytes) -> FinalA:
        expected_m1 = canonical_hash("CHRONOS-SYNC-M1-HASH", m1.body())
        if m2.m1_hash != expected_m1:
            raise ValueError("M2 proposal mismatch")
        ed_public(peer_history_public).verify(m2.signature, dumps(m2.body()))
        self.set_anchor(m2.candidate_anchor)
        m2_hash = canonical_hash("CHRONOS-SYNC-M2-HASH", m2.body())
        base = FinalA(m1.pair_id, expected_m1, m2_hash, m2.candidate_anchor.anchor_hash, b"")
        body = base.body()
        return FinalA(base.pair_id, base.m1_hash, base.m2_hash, base.candidate_anchor_hash, self.history_private.sign(dumps(body)))

    def accept_final_a(self, final: FinalA, peer_history_public: bytes) -> None:
        pending = self.pending.get(final.pair_id)
        if pending is None:
            raise ValueError("no pending anchor")
        candidate, m1_hash, _ = pending
        if final.m1_hash != m1_hash or final.candidate_anchor_hash != candidate.anchor_hash:
            raise ValueError("FinalA pending context mismatch")
        ed_public(peer_history_public).verify(final.signature, dumps(final.body()))
        self.set_anchor(candidate)
        del self.pending[final.pair_id]


def bootstrap_pair(device_a: Device, device_b: Device, authorities: AuthoritySet, expiry: int = 1000) -> tuple[bytes, Anchor, RootBundle]:
    pair_id = canonical_hash("CHRONOS-PAIR", device_a.name, device_b.name, os.urandom(32))
    zero = b"\x00" * 32
    genesis = make_anchor(pair_id, 0, 0, 0, zero, "GENESIS", canonical_hash("GEN-A", device_a.history_public, device_a.kem_public), canonical_hash("GEN-B", device_b.history_public, device_b.kem_public))
    intent = authorities.make_intent(pair_id, 0, genesis.anchor_hash, 0, expiry)
    bundle = authorities.build_bundle(device_a, device_b, intent)
    device_a.install_root_bundle(bundle, "A", authorities.q)
    device_b.install_root_bundle(bundle, "B", authorities.q)
    device_a.set_anchor(genesis)
    device_b.set_anchor(genesis)
    return pair_id, genesis, bundle
