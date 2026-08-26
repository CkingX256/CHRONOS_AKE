"""Crash-consistent SQLite state for endpoints and authorities."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Iterator


class ReplayError(ValueError):
    pass


class SignOnceError(ValueError):
    pass


class TransitionLockError(ValueError):
    pass


SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (
  key TEXT PRIMARY KEY,
  value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS replay_state (
  replay_id BLOB PRIMARY KEY,
  accepted_ns INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS release_ledger (
  release_id BLOB PRIMARY KEY,
  replay_id BLOB NOT NULL UNIQUE,
  plaintext_hash BLOB NOT NULL,
  committed_ns INTEGER NOT NULL,
  released_ns INTEGER,
  FOREIGN KEY(replay_id) REFERENCES replay_state(replay_id)
);
CREATE TABLE IF NOT EXISTS anchors (
  pair_id BLOB PRIMARY KEY,
  active_anchor BLOB NOT NULL,
  pending_anchor BLOB,
  pending_m1_hash BLOB,
  pending_final_body BLOB,
  generation INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS roots (
  pair_id BLOB NOT NULL,
  root_version INTEGER NOT NULL,
  anchor_hash BLOB NOT NULL,
  sealed_root BLOB NOT NULL,
  activation INTEGER NOT NULL,
  expiry INTEGER NOT NULL,
  installed_ns INTEGER NOT NULL,
  PRIMARY KEY(pair_id, root_version)
);
CREATE TABLE IF NOT EXISTS local_delta (
  pair_id BLOB NOT NULL,
  sequence INTEGER NOT NULL,
  event_hash BLOB NOT NULL,
  PRIMARY KEY(pair_id, sequence)
);
CREATE TABLE IF NOT EXISTS transition_lock (
  pair_id BLOB PRIMARY KEY,
  mode TEXT NOT NULL,
  owner TEXT NOT NULL,
  phase TEXT NOT NULL,
  generation INTEGER NOT NULL,
  acquired_ns INTEGER NOT NULL,
  cancel_requested INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS authority_signonce (
  pair_id BLOB NOT NULL,
  root_version INTEGER NOT NULL,
  manifest_id BLOB NOT NULL,
  signature BLOB NOT NULL,
  committed_ns INTEGER NOT NULL,
  PRIMARY KEY(pair_id, root_version)
);
CREATE TABLE IF NOT EXISTS lease_highwater (
  pair_id BLOB PRIMARY KEY,
  effective_time INTEGER NOT NULL,
  lease_sequence INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS crash_journal (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pair_id BLOB,
  operation TEXT NOT NULL,
  phase TEXT NOT NULL,
  detail TEXT NOT NULL,
  created_ns INTEGER NOT NULL
);
"""


class DurableStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute("PRAGMA foreign_keys=ON")
        self.connection.execute("PRAGMA busy_timeout=30000")
        self.connection.executescript(SCHEMA)
        # Forward-only local migration for databases created by the initial
        # closure prototype.  SQLite has no ADD COLUMN IF NOT EXISTS, so use
        # table_info while preserving every existing row.
        anchor_columns = {
            str(row[1]) for row in self.connection.execute("PRAGMA table_info(anchors)")
        }
        if "pending_m1_hash" not in anchor_columns:
            self.connection.execute("ALTER TABLE anchors ADD COLUMN pending_m1_hash BLOB")
        if "pending_final_body" not in anchor_columns:
            self.connection.execute("ALTER TABLE anchors ADD COLUMN pending_final_body BLOB")

    def close(self) -> None:
        self.connection.close()

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            yield self.connection
        except BaseException:
            self.connection.execute("ROLLBACK")
            raise
        else:
            self.connection.execute("COMMIT")

    def journal(self, operation: str, phase: str, detail: dict, pair_id: bytes | None = None) -> None:
        with self.transaction() as db:
            db.execute(
                "INSERT INTO crash_journal(pair_id,operation,phase,detail,created_ns) VALUES(?,?,?,?,?)",
                (pair_id, operation, phase, json.dumps(detail, sort_keys=True), time.time_ns()),
            )

    def commit_replay_before_release(
        self, replay_id: bytes, release_id: bytes, plaintext_hash: bytes
    ) -> None:
        now = time.time_ns()
        try:
            with self.transaction() as db:
                db.execute(
                    "INSERT INTO replay_state(replay_id,accepted_ns) VALUES(?,?)",
                    (replay_id, now),
                )
                db.execute(
                    "INSERT INTO release_ledger(release_id,replay_id,plaintext_hash,committed_ns) VALUES(?,?,?,?)",
                    (release_id, replay_id, plaintext_hash, now),
                )
        except sqlite3.IntegrityError as exc:
            raise ReplayError("replay") from exc

    def mark_released(self, release_id: bytes) -> None:
        with self.transaction() as db:
            row = db.execute(
                "SELECT released_ns FROM release_ledger WHERE release_id=?", (release_id,)
            ).fetchone()
            if row is None or row[0] is not None:
                raise ReplayError("unknown or already released")
            db.execute(
                "UPDATE release_ledger SET released_ns=? WHERE release_id=?",
                (time.time_ns(), release_id),
            )

    def sign_once(
        self,
        pair_id: bytes,
        root_version: int,
        manifest_id: bytes,
        signer,
    ) -> bytes:
        with self.transaction() as db:
            row = db.execute(
                "SELECT manifest_id,signature FROM authority_signonce WHERE pair_id=? AND root_version=?",
                (pair_id, root_version),
            ).fetchone()
            if row is not None:
                if row[0] != manifest_id:
                    raise SignOnceError("honest authority final-manifest SignOnce violation")
                return bytes(row[1])
            signature = signer(manifest_id)
            db.execute(
                "INSERT INTO authority_signonce(pair_id,root_version,manifest_id,signature,committed_ns) VALUES(?,?,?,?,?)",
                (pair_id, root_version, manifest_id, signature, time.time_ns()),
            )
            return signature

    def effective_time(self, pair_id: bytes, observed_wall: int, lease_sequence: int) -> int:
        with self.transaction() as db:
            row = db.execute(
                "SELECT effective_time,lease_sequence FROM lease_highwater WHERE pair_id=?",
                (pair_id,),
            ).fetchone()
            if row is not None and lease_sequence < int(row[1]):
                raise ValueError("stale lease sequence")
            current = max(observed_wall, int(row[0]) if row else observed_wall)
            current_sequence = max(lease_sequence, int(row[1]) if row else lease_sequence)
            db.execute(
                "INSERT INTO lease_highwater(pair_id,effective_time,lease_sequence) VALUES(?,?,?) "
                "ON CONFLICT(pair_id) DO UPDATE SET effective_time=excluded.effective_time,lease_sequence=excluded.lease_sequence",
                (pair_id, current, current_sequence),
            )
            return current

    def acquire_lock(self, pair_id: bytes, mode: str, owner: str, generation: int) -> None:
        priority = {"FAST": 1, "SYNC": 2, "QER": 3}
        if mode not in priority:
            raise ValueError("unknown transition mode")
        held_description: str | None = None
        with self.transaction() as db:
            row = db.execute(
                "SELECT mode,phase FROM transition_lock WHERE pair_id=?", (pair_id,)
            ).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO transition_lock(pair_id,mode,owner,phase,generation,acquired_ns) VALUES(?,?,?,?,?,?)",
                    (pair_id, mode, owner, "PREPARE", generation, time.time_ns()),
                )
                return
            held_mode, phase = row
            if mode == "QER" and held_mode == "SYNC" and phase == "PREPARE":
                db.execute(
                    "UPDATE transition_lock SET cancel_requested=1 WHERE pair_id=?", (pair_id,)
                )
            # Raise only after the transaction commits: QER's cancellation
            # request is durable even though it does not yet own the lock.
            held_description = f"transition lock held by {held_mode}:{phase}"
        raise TransitionLockError(held_description or "transition lock held")

    def set_lock_phase(self, pair_id: bytes, owner: str, phase: str) -> None:
        if phase not in {"PREPARE", "COMMIT"}:
            raise ValueError("invalid transition phase")
        with self.transaction() as db:
            changed = db.execute(
                "UPDATE transition_lock SET phase=? WHERE pair_id=? AND owner=?",
                (phase, pair_id, owner),
            ).rowcount
            if changed != 1:
                raise TransitionLockError("transition lock ownership lost")

    def release_lock(self, pair_id: bytes, owner: str) -> None:
        with self.transaction() as db:
            changed = db.execute(
                "DELETE FROM transition_lock WHERE pair_id=? AND owner=?", (pair_id, owner)
            ).rowcount
            if changed != 1:
                raise TransitionLockError("transition lock ownership lost")

    def recover_stale_lock(self, pair_id: bytes) -> None:
        with self.transaction() as db:
            row = db.execute(
                "SELECT phase FROM transition_lock WHERE pair_id=?", (pair_id,)
            ).fetchone()
            if row is not None:
                db.execute("DELETE FROM transition_lock WHERE pair_id=?", (pair_id,))
                db.execute(
                    "INSERT INTO crash_journal(pair_id,operation,phase,detail,created_ns) VALUES(?,?,?,?,?)",
                    (pair_id, "LOCK_RECOVERY", row[0], "{}", time.time_ns()),
                )
