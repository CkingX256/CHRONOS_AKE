import pytest

from chronos.durable import DurableStore, SignOnceError, TransitionLockError
from chronos.crypto import canonical_hash
from chronos.protocol import AuthoritySet, Device, bootstrap_pair


def test_signonce_survives_restart(tmp_path):
    path = tmp_path / "authority.sqlite"
    store = DurableStore(path)
    signature = store.sign_once(b"p", 1, b"m1", lambda value: b"sig:" + value)
    store.close()
    restarted = DurableStore(path)
    assert restarted.sign_once(b"p", 1, b"m1", lambda value: b"wrong") == signature
    with pytest.raises(SignOnceError):
        restarted.sign_once(b"p", 1, b"m2", lambda value: b"sig:" + value)


def test_transition_lock_and_recovery(tmp_path):
    store = DurableStore(tmp_path / "device.sqlite")
    store.acquire_lock(b"p", "SYNC", "sync-owner", 1)
    with pytest.raises(TransitionLockError):
        store.acquire_lock(b"p", "QER", "qer-owner", 1)
    assert store.connection.execute("SELECT cancel_requested FROM transition_lock").fetchone()[0] == 1
    store.recover_stale_lock(b"p")
    store.acquire_lock(b"p", "QER", "qer-owner", 2)
    store.set_lock_phase(b"p", "qer-owner", "COMMIT")
    store.release_lock(b"p", "qer-owner")


def test_local_delta_persists_and_anchor_install_resets(tmp_path):
    authorities = AuthoritySet(tmp_path / "authorities", f=1)
    a = Device("A", authorities.public_keys, tmp_path / "a.sqlite")
    b = Device("B", authorities.public_keys, tmp_path / "b.sqlite")
    pair_id, genesis, _ = bootstrap_pair(a, b, authorities, expiry=100)
    event = canonical_hash("DURABLE-DELTA")
    a.append_delta(pair_id, event)
    a.store.close()
    restarted = Device("A", authorities.public_keys, tmp_path / "a.sqlite")
    assert restarted.deltas[pair_id] == [event]
    restarted.set_anchor(genesis)
    assert restarted.deltas[pair_id] == []
    assert restarted.store.connection.execute("SELECT count(*) FROM local_delta").fetchone()[0] == 0
