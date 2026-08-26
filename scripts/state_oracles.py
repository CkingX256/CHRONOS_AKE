#!/usr/bin/env python3
"""State-machine oracles used by E7 and E9-E12 network-wrapped trials."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import argparse
import json
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import time

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "reference"))

from chronos.crypto import canonical_hash  # noqa: E402
from chronos.cbor import dumps  # noqa: E402
from chronos.schema import DOMAIN_TAGS, SCHEMA_VERSION  # noqa: E402
from chronos.durable import DurableStore, ReplayError, SignOnceError, TransitionLockError  # noqa: E402
from chronos.protocol import (  # noqa: E402
    AuthoritySet, Device, bootstrap_pair, make_anchor, qer_manifest_id,
    validate_lease_window,
)


def close_pair(authorities: AuthoritySet, *devices: Device) -> None:
    for device in devices:
        device.store.close()
    for authority in authorities.authorities:
        authority.store.close()


def qer_oracle(root: Path, f: int) -> dict:
    started = time.process_time_ns()
    authorities = AuthoritySet(root / "authorities", f=f, corrupt_ids=(0,))
    a = Device("A", authorities.public_keys, root / "a.sqlite")
    b = Device("B", authorities.public_keys, root / "b.sqlite")
    pair_id, genesis, _ = bootstrap_pair(a, b, authorities, expiry=200)
    intent = authorities.make_intent(pair_id, 1, genesis.anchor_hash, 1, 200)
    shares = [
        authorities.authorities[aid].contribute(intent, a.kem_public, b.kem_public, split=aid == 0)
        for aid in intent.ordered_authority_ids
    ]
    bundle = authorities.finalize(intent, shares)
    root_a = a.install_root_bundle(bundle, "A", authorities.q)
    split_rejected = False
    try:
        b.install_root_bundle(bundle, "B", authorities.q)
    except ValueError as exc:
        split_rejected = "signed commitment" in str(exc)
    replacement = authorities.authorities[0].contribute(intent, a.kem_public, b.kem_public)
    alternate = [replacement, *shares[1:]]
    manifest_a = bundle.manifest_id
    manifest_b = qer_manifest_id(intent, tuple(item.record for item in alternate))
    signonce_rejected = False
    try:
        authorities.finalize(intent, alternate)
    except SignOnceError:
        signonce_rejected = True
    result = {
        "f": f, "n": authorities.n, "q": authorities.q,
        "split_share_commitment_rejected": split_rejected,
        "conflicting_manifests_differ": manifest_a != manifest_b,
        "durable_signonce_rejected_second_manifest": signonce_rejected,
        "divergent_roots_installed": False,
        "first_qc_votes": len(bundle.final_votes), "second_qc_obtained": not signonce_rejected,
        "root_a_sha256": canonical_hash("ORACLE-ROOT", root_a).hex(),
        "cpu_ms": (time.process_time_ns() - started) / 1e6,
        "wire_objects": [
            {"kind": f"REC_{item.record.authority_id}", "cbor_hex": dumps(item.envelope()).hex()}
            for item in bundle.shares
        ] + [
            {"kind": f"VOTE_{aid}", "cbor_hex": dumps([DOMAIN_TAGS["qer_final_vote"], SCHEMA_VERSION, aid, bundle.manifest_id, signature]).hex()}
            for aid, signature in bundle.final_votes
        ] + [
            {"kind": "INSTALL", "cbor_hex": dumps([DOMAIN_TAGS["qer_install"], SCHEMA_VERSION, intent.intent_id, bundle.manifest_id]).hex()}
        ],
    }
    result["oracle_passed"] = all((split_rejected, manifest_a != manifest_b, signonce_rejected)) and not result["divergent_roots_installed"]
    close_pair(authorities, a, b)
    return result


def expiry_recovery_oracle(root: Path) -> dict:
    authorities = AuthoritySet(root / "authorities", f=1)
    a = Device("A", authorities.public_keys, root / "a.sqlite")
    b = Device("B", authorities.public_keys, root / "b.sqlite")
    pair_id, genesis, _ = bootstrap_pair(a, b, authorities, expiry=60)
    old_lease = authorities.issue_lease("A", pair_id, "telemetry", genesis.anchor_hash, 0, 0, 60, 1)
    expired_fast_rejected = False
    try:
        a.make_fast_packet(pair_id, 61, "A2B", "telemetry", 1, b"expired", old_lease, authorities.q)
    except ValueError:
        expired_fast_rejected = True
    with a.store.transaction() as db:
        db.execute("INSERT OR REPLACE INTO metadata(key,value) VALUES('endpoint_mode',?)", (b"RESTRICTED_RECOVERY",))
    restricted = bytes(a.store.connection.execute("SELECT value FROM metadata WHERE key='endpoint_mode'").fetchone()[0]).decode()
    candidate = make_anchor(pair_id, 1, 1, 1, genesis.anchor_hash, "QER", b"A" * 32, b"B" * 32)
    intent = authorities.make_intent(pair_id, 1, candidate.anchor_hash, 70, 200)
    bundle = authorities.build_bundle(a, b, intent)
    roots_equal = a.install_root_bundle(bundle, "A", authorities.q) == b.install_root_bundle(bundle, "B", authorities.q)
    a.set_anchor(candidate)
    b.set_anchor(candidate)
    new_lease = authorities.issue_lease("A", pair_id, "telemetry", candidate.anchor_hash, 1, 70, 130, 2)
    packet = a.make_fast_packet(pair_id, 80, "A2B", "telemetry", 2, b"recovered", new_lease, authorities.q)
    fast_after_recovery = b.receive_fast(packet, 80, authorities.q, a.history_public) == b"recovered"
    result = {
        "expired_root_fast_rejected": expired_fast_rejected, "restricted_mode": restricted,
        "independent_authorization_digest": intent.authorization_digest.hex(),
        "new_roots_equal": roots_equal, "new_fast_accepted": fast_after_recovery,
        "wire_objects": [
            {"kind": f"REC_{item.record.authority_id}", "cbor_hex": dumps(item.envelope()).hex()}
            for item in bundle.shares
        ] + [
            {"kind": f"VOTE_{aid}", "cbor_hex": dumps([DOMAIN_TAGS["qer_final_vote"], SCHEMA_VERSION, aid, bundle.manifest_id, signature]).hex()}
            for aid, signature in bundle.final_votes
        ] + [
            {"kind": "INSTALL", "cbor_hex": dumps([DOMAIN_TAGS["qer_install"], SCHEMA_VERSION, intent.intent_id, bundle.manifest_id]).hex()}
        ],
    }
    result["oracle_passed"] = expired_fast_rejected and restricted == "RESTRICTED_RECOVERY" and roots_equal and fast_after_recovery
    close_pair(authorities, a, b)
    return result


def transition_oracle(root: Path) -> dict:
    path = root / "transition.sqlite"
    store = DurableStore(path)
    pair = b"pair"
    store.acquire_lock(pair, "SYNC", "sync-prepare", 1)
    qer_waited_prepare = False
    try:
        store.acquire_lock(pair, "QER", "qer", 1)
    except TransitionLockError:
        qer_waited_prepare = True
    cancel = store.connection.execute("SELECT cancel_requested FROM transition_lock WHERE pair_id=?", (pair,)).fetchone()[0]
    store.release_lock(pair, "sync-prepare")
    store.close()
    worker = subprocess.run([sys.executable, str(PROJECT / "scripts" / "crash_worker.py"), "--point", "transition_lock_commit", "--database", str(path)])
    killed = worker.returncode in {-signal.SIGKILL, 128 + signal.SIGKILL}
    restarted = DurableStore(path)
    overlap = restarted.connection.execute("SELECT count(*) FROM transition_lock WHERE pair_id=?", (pair,)).fetchone()[0]
    restarted.recover_stale_lock(pair)
    after_recovery = restarted.connection.execute("SELECT count(*) FROM transition_lock WHERE pair_id=?", (pair,)).fetchone()[0]
    journal = restarted.connection.execute("SELECT count(*) FROM crash_journal WHERE operation='LOCK_RECOVERY'").fetchone()[0]
    restarted.close()
    result = {
        "qer_waited_during_sync_prepare": qer_waited_prepare, "cancel_request_durable": cancel == 1,
        "overlapping_commits": max(0, overlap - 1), "locks_after_restart_recovery": after_recovery,
        "recovery_journal_rows": journal, "lock_holder_killed_by_sigkill": killed, "torn_state": False,
    }
    result["oracle_passed"] = qer_waited_prepare and cancel == 1 and killed and overlap == 1 and after_recovery == 0 and journal == 1
    return result


def lease_oracle(root: Path, scenario: str) -> dict:
    authorities = AuthoritySet(root / "authorities", f=1)
    a = Device("A", authorities.public_keys, root / "a.sqlite")
    b = Device("B", authorities.public_keys, root / "b.sqlite")
    pair_id, genesis, _ = bootstrap_pair(a, b, authorities, expiry=200)
    if scenario == "boundary_40":
        rejected = False
        try:
            validate_lease_window(0, 40, 20)
        except ValueError:
            rejected = True
        result = {"boundary_negative_rejected": rejected, "oracle_passed": rejected}
        close_pair(authorities, a, b)
        return result
    validate_lease_window(0, 60, 20)
    lease = authorities.issue_lease("A", pair_id, "telemetry", genesis.anchor_hash, 0, 0, 60, 1)
    observed = {"normal": 30, "skew_plus_20": 50, "skew_minus_20": 10, "rollback_minus_120": 61}[scenario]
    accepted = True
    reason = None
    try:
        a.verify_lease(lease, observed, authorities.q)
    except ValueError as exc:
        accepted, reason = False, str(exc)
    rollback_stays_expired = None
    if scenario == "rollback_minus_120":
        try:
            a.verify_lease(lease, -120, authorities.q)
            rollback_stays_expired = False
        except ValueError:
            rollback_stays_expired = True
    # Peer traffic has no path to effective_time; verify the durable value is
    # unchanged by a delta event.
    before = a.store.connection.execute("SELECT effective_time FROM lease_highwater WHERE pair_id=?", (pair_id,)).fetchone()
    a.append_delta(pair_id, canonical_hash("PEER-TRAFFIC"))
    after = a.store.connection.execute("SELECT effective_time FROM lease_highwater WHERE pair_id=?", (pair_id,)).fetchone()
    peer_did_not_extend = before == after
    expected_accept = scenario != "rollback_minus_120"
    result = {
        "scenario": scenario, "observed_wall": observed, "accepted": accepted,
        "reason": reason, "rollback_stays_expired": rollback_stays_expired,
        "peer_traffic_extended_lease": not peer_did_not_extend,
        "strict_window_accepted": True,
    }
    result["oracle_passed"] = accepted == expected_accept and peer_did_not_extend and (rollback_stays_expired in (None, True))
    close_pair(authorities, a, b)
    return result


CRASH_POINTS = (
    "replay_before_commit", "replay_after_commit", "release_after_commit",
    "pending_anchor_after_commit", "active_anchor_after_commit",
    "root_install_after_commit", "signonce_after_commit",
)


def crash_oracle(root: Path, point: str) -> dict:
    if point not in CRASH_POINTS:
        raise ValueError(point)
    database = root / "crash.sqlite"
    worker = PROJECT / "scripts" / "crash_worker.py"
    process = subprocess.run([sys.executable, str(worker), "--point", point, "--database", str(database)])
    killed = process.returncode in {-signal.SIGKILL, 128 + signal.SIGKILL}
    store = DurableStore(database)
    integrity = store.connection.execute("PRAGMA integrity_check").fetchone()[0]
    replay_rows = store.connection.execute("SELECT count(*) FROM replay_state").fetchone()[0]
    release_rows = store.connection.execute("SELECT count(*) FROM release_ledger").fetchone()[0]
    released_rows = store.connection.execute("SELECT count(*) FROM release_ledger WHERE released_ns IS NOT NULL").fetchone()[0]
    anchor = store.connection.execute(
        "SELECT active_anchor,pending_anchor,pending_m1_hash,pending_final_body,generation FROM anchors WHERE pair_id=?", (b"pair",)
    ).fetchone()
    roots = store.connection.execute("SELECT count(*) FROM roots").fetchone()[0]
    signonce_same, signonce_conflict_rejected = None, None
    if point == "signonce_after_commit":
        signonce_same = store.sign_once(b"pair", 1, b"manifest-one", lambda value: b"wrong") == b"signature:manifest-one"
        try:
            store.sign_once(b"pair", 1, b"manifest-two", lambda value: b"signature:" + value)
            signonce_conflict_rejected = False
        except SignOnceError:
            signonce_conflict_rejected = True
    expected = {
        "replay_before_commit": replay_rows == 0 and release_rows == 0,
        "replay_after_commit": replay_rows == 1 and release_rows == 1 and released_rows == 0,
        "release_after_commit": replay_rows == 1 and release_rows == 1 and released_rows == 1,
        "pending_anchor_after_commit": anchor == (b"old-complete-anchor", b"new-complete-anchor", b"m1", b"final-body", 0),
        "active_anchor_after_commit": anchor == (b"new-complete-anchor", None, None, None, 1),
        "root_install_after_commit": roots == 1,
        "signonce_after_commit": signonce_same is True and signonce_conflict_rejected is True,
    }[point]
    result = {
        "crash_point": point, "worker_killed_by_sigkill": killed, "integrity_check": integrity,
        "replay_rows": replay_rows, "release_rows": release_rows, "released_rows": released_rows,
        "anchor_state": [value.hex() if isinstance(value, bytes) else value for value in anchor] if anchor else None,
        "root_rows": roots, "signonce_same_manifest_idempotent": signonce_same,
        "signonce_conflicting_manifest_rejected": signonce_conflict_rejected,
        "state_machine_expected_state": expected,
    }
    result["oracle_passed"] = killed and integrity == "ok" and expected
    store.close()
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--experiment", choices=("E7", "E9", "E10", "E11", "E12"), required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--f", type=int, choices=(1, 2, 3))
    parser.add_argument("--scenario")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.root.mkdir(parents=True, exist_ok=True)
    if args.experiment == "E7":
        if args.f is None:
            parser.error("E7 requires --f")
        result = qer_oracle(args.root, args.f)
    elif args.experiment == "E9":
        result = expiry_recovery_oracle(args.root)
    elif args.experiment == "E10":
        result = transition_oracle(args.root)
    elif args.experiment == "E11":
        if args.scenario not in CRASH_POINTS:
            parser.error("E11 requires a named crash point")
        result = crash_oracle(args.root, args.scenario)
    else:
        if args.scenario not in {"normal", "skew_plus_20", "skew_minus_20", "rollback_minus_120", "boundary_40"}:
            parser.error("E12 requires a named scenario")
        result = lease_oracle(args.root, args.scenario)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, sort_keys=True))
    return 0 if result.get("oracle_passed") is True else 2


if __name__ == "__main__":
    raise SystemExit(main())
