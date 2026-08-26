"""Durable state used by endpoint and authority namespace processes."""
from __future__ import annotations

import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "reference"))
from chronos.durable import DurableStore, SignOnceError, TransitionLockError  # noqa: E402,F401
