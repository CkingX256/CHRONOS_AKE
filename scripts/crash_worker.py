#!/usr/bin/env python3
"""Single-operation worker intentionally killed at one E11 crash point."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import signal
import sys

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "reference"))

from chronos.durable import DurableStore  # noqa: E402


def die() -> None:
    os.kill(os.getpid(), signal.SIGKILL)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--point", required=True)
    parser.add_argument("--database", type=Path, required=True)
    args = parser.parse_args()
    store = DurableStore(args.database)
    pair, replay, release = b"pair", b"replay", b"release"
    if args.point == "replay_before_commit":
        die()
    if args.point in {"replay_after_commit", "release_after_commit"}:
        store.commit_replay_before_release(replay, release, b"plaintext-hash")
        if args.point == "replay_after_commit":
            die()
        store.mark_released(release)
        die()
    if args.point == "pending_anchor_after_commit":
        with store.transaction() as db:
            db.execute(
                "INSERT INTO anchors(pair_id,active_anchor,pending_anchor,pending_m1_hash,pending_final_body,generation) VALUES(?,?,?,?,?,?)",
                (pair, b"old-complete-anchor", b"new-complete-anchor", b"m1", b"final-body", 0),
            )
        die()
    if args.point == "active_anchor_after_commit":
        with store.transaction() as db:
            db.execute(
                "INSERT INTO anchors(pair_id,active_anchor,pending_anchor,pending_m1_hash,pending_final_body,generation) VALUES(?,?,NULL,NULL,NULL,?)",
                (pair, b"new-complete-anchor", 1),
            )
        die()
    if args.point == "root_install_after_commit":
        with store.transaction() as db:
            db.execute(
                "INSERT INTO roots(pair_id,root_version,anchor_hash,sealed_root,activation,expiry,installed_ns) VALUES(?,?,?,?,?,?,?)",
                (pair, 1, b"anchor", b"sealed-root", 10, 100, 1),
            )
        die()
    if args.point == "signonce_after_commit":
        store.sign_once(pair, 1, b"manifest-one", lambda value: b"signature:" + value)
        die()
    if args.point == "transition_lock_commit":
        store.acquire_lock(pair, "QER", "qer-crash-owner", 2)
        store.set_lock_phase(pair, "qer-crash-owner", "COMMIT")
        die()
    raise ValueError(args.point)


if __name__ == "__main__":
    raise SystemExit(main())
