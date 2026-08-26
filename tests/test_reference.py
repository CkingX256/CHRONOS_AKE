from __future__ import annotations

from dataclasses import replace

import pytest

from chronos.crypto import canonical_hash
from chronos.durable import ReplayError, SignOnceError
from chronos.protocol import (
    AuthoritySet,
    Device,
    Lease,
    RootBundle,
    bootstrap_pair,
    FastPacket,
    FinalA,
    SyncM1,
    SyncM2,
    make_anchor,
    qer_manifest_id,
    validate_lease_window,
)


def setup_pair(tmp_path, corrupt=()):
    authorities = AuthoritySet(tmp_path / "authorities", f=1, corrupt_ids=corrupt)
    a = Device("A", authorities.public_keys, tmp_path / "a.sqlite")
    b = Device("B", authorities.public_keys, tmp_path / "b.sqlite")
    pair_id, genesis, _ = bootstrap_pair(a, b, authorities, expiry=200)
    return authorities, a, b, pair_id, genesis


def test_honest_qer_same_root(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    intent = authorities.make_intent(pair_id, 1, genesis.anchor_hash, 1, 200)
    bundle = authorities.build_bundle(a, b, intent)
    assert a.install_root_bundle(bundle, "A", authorities.q) == b.install_root_bundle(bundle, "B", authorities.q)


def test_split_share_rejected(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path, corrupt=(0,))
    intent = authorities.make_intent(pair_id, 1, genesis.anchor_hash, 1, 200)
    shares = []
    for authority_id in intent.ordered_authority_ids:
        shares.append(authorities.authorities[authority_id].contribute(intent, a.kem_public, b.kem_public, split=authority_id == 0))
    bundle = authorities.finalize(intent, shares)
    assert len(a.install_root_bundle(bundle, "A", authorities.q)) == 32
    with pytest.raises(ValueError, match="signed commitment"):
        b.install_root_bundle(bundle, "B", authorities.q)


def test_same_intent_record_equivocation_cannot_get_two_final_qcs(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path, corrupt=(0,))
    intent = authorities.make_intent(pair_id, 1, genesis.anchor_hash, 1, 200)
    shares = [authorities.authorities[i].contribute(intent, a.kem_public, b.kem_public) for i in intent.ordered_authority_ids]
    first = authorities.finalize(intent, shares)
    replacement = authorities.authorities[0].contribute(intent, a.kem_public, b.kem_public)
    second_records = [replacement, shares[1], shares[2]]
    assert qer_manifest_id(intent, tuple(item.record for item in shares)) != qer_manifest_id(intent, tuple(item.record for item in second_records))
    with pytest.raises(SignOnceError):
        authorities.finalize(intent, second_records)
    assert len(first.final_votes) == authorities.q


def test_manifest_tamper_rejected(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    intent = authorities.make_intent(pair_id, 1, genesis.anchor_hash, 1, 200)
    bundle = authorities.build_bundle(a, b, intent)
    tampered = RootBundle(bundle.intent, canonical_hash("TAMPER"), bundle.shares, bundle.final_votes)
    with pytest.raises(ValueError, match="final manifest mismatch"):
        a.install_root_bundle(tampered, "A", authorities.q)


def test_fast_honest_replay_and_restart(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    lease = authorities.issue_lease("A", pair_id, "telemetry", genesis.anchor_hash, 0, 0, 100, 1)
    packet = a.make_fast_packet(pair_id, 10, "A2B", "telemetry", 1, b"hello", lease, authorities.q)
    assert FastPacket.from_envelope(packet.envelope()) == packet
    assert b.receive_fast(packet, 10, authorities.q, a.history_public) == b"hello"
    with pytest.raises(ReplayError):
        b.receive_fast(packet, 10, authorities.q, a.history_public)
    b.store.close()
    restarted = Device("B", authorities.public_keys, tmp_path / "b.sqlite")
    with pytest.raises(ReplayError):
        restarted.receive_fast(packet, 10, authorities.q, a.history_public)


def test_replay_commit_precedes_release(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    lease = authorities.issue_lease("A", pair_id, "x", genesis.anchor_hash, 0, 0, 100, 1)
    packet = a.make_fast_packet(pair_id, 5, "A2B", "x", 1, b"x", lease, authorities.q)
    with pytest.raises(RuntimeError, match="after_replay_commit"):
        b.receive_fast(packet, 5, authorities.q, a.history_public, failpoint="after_replay_commit")
    assert b.store.connection.execute("SELECT count(*) FROM replay_state").fetchone()[0] == 1
    assert b.store.connection.execute("SELECT count(*) FROM release_ledger WHERE released_ns IS NOT NULL").fetchone()[0] == 0
    with pytest.raises(ReplayError):
        b.receive_fast(packet, 5, authorities.q, a.history_public)


def test_expired_and_insufficient_lease_rejected(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    lease = authorities.issue_lease("A", pair_id, "x", genesis.anchor_hash, 0, 0, 5, 1)
    with pytest.raises(ValueError, match="expired lease"):
        a.make_fast_packet(pair_id, 6, "A2B", "x", 1, b"x", lease, authorities.q)
    short = replace(lease, signatures=lease.signatures[:2])
    with pytest.raises(ValueError, match="lease quorum"):
        a.make_fast_packet(pair_id, 2, "A2B", "x", 2, b"x", short, authorities.q)


def test_old_anchor_transplant_rejected(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    old_lease = authorities.issue_lease("A", pair_id, "x", genesis.anchor_hash, 0, 0, 100, 1)
    old_packet = a.make_fast_packet(pair_id, 5, "A2B", "x", 1, b"old", old_lease, authorities.q)
    candidate = make_anchor(pair_id, 1, 0, 0, genesis.anchor_hash, "MERGE", b"a" * 32, b"b" * 32)
    a.set_anchor(candidate)
    b.set_anchor(candidate)
    with pytest.raises(ValueError, match="Certified Anchor"):
        b.receive_fast(old_packet, 5, authorities.q, a.history_public)


def test_pending_anchor_barrier(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    a.append_delta(pair_id, canonical_hash("A-DELTA"))
    b.append_delta(pair_id, canonical_hash("B-DELTA"))
    m1 = a.create_sync_m1(pair_id, 10)
    assert SyncM1.from_envelope(m1.envelope()) == m1
    m2 = b.accept_sync_m1(m1, a.history_public)
    assert SyncM2.from_envelope(m2.envelope()) == m2
    assert b.active_anchors[pair_id].anchor_hash == genesis.anchor_hash
    assert pair_id in b.pending
    final = a.install_sync_m2(m1, m2, b.history_public)
    assert FinalA.from_envelope(final.envelope()) == final
    assert a.active_anchors[pair_id].anchor_hash == m2.candidate_anchor.anchor_hash
    assert b.active_anchors[pair_id].anchor_hash == genesis.anchor_hash
    b.accept_final_a(final, a.history_public)
    assert b.active_anchors[pair_id].anchor_hash == m2.candidate_anchor.anchor_hash


def test_pending_anchor_context_survives_restart(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    a.append_delta(pair_id, canonical_hash("A-DELTA"))
    b.append_delta(pair_id, canonical_hash("B-DELTA"))
    m1 = a.create_sync_m1(pair_id, 10)
    m2 = b.accept_sync_m1(m1, a.history_public)
    final = a.install_sync_m2(m1, m2, b.history_public)
    b.store.close()
    restarted = Device("B", authorities.public_keys, tmp_path / "b.sqlite")
    assert restarted.active_anchors[pair_id].anchor_hash == genesis.anchor_hash
    assert restarted.pending[pair_id][0].anchor_hash == m2.candidate_anchor.anchor_hash
    restarted.accept_final_a(final, a.history_public)
    assert restarted.active_anchors[pair_id].anchor_hash == m2.candidate_anchor.anchor_hash


def test_reroot_independent_of_exposed_old_root(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    old = a.roots[(pair_id, 0)][3]
    intent = authorities.make_intent(pair_id, 1, genesis.anchor_hash, 10, 200)
    bundle = authorities.build_bundle(a, b, intent)
    new = a.install_root_bundle(bundle, "A", authorities.q)
    assert new != old


def test_clock_rollback_cannot_revive_lease(tmp_path):
    authorities, a, b, pair_id, genesis = setup_pair(tmp_path)
    lease = authorities.issue_lease("A", pair_id, "x", genesis.anchor_hash, 0, 0, 60, 1)
    with pytest.raises(ValueError, match="expired lease"):
        a.verify_lease(lease, 61, authorities.q)
    with pytest.raises(ValueError, match="expired lease"):
        a.verify_lease(lease, -120, authorities.q)


def test_lease_sequence_highwater_rejects_older_lease(tmp_path):
    authorities, a, _b, pair_id, genesis = setup_pair(tmp_path)
    newer = authorities.issue_lease("A", pair_id, "x", genesis.anchor_hash, 0, 0, 100, 2)
    older = authorities.issue_lease("A", pair_id, "x", genesis.anchor_hash, 0, 0, 100, 1)
    a.verify_lease(newer, 10, authorities.q)
    with pytest.raises(ValueError, match="stale lease sequence"):
        a.verify_lease(older, 11, authorities.q)


def test_strict_lease_uncertainty_boundary():
    validate_lease_window(0, 60, 20)
    with pytest.raises(ValueError, match="strictly greater"):
        validate_lease_window(0, 40, 20)
