from __future__ import annotations

from pathlib import Path
import sys


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    from statistics_common import effective_loss
finally:
    sys.path.remove(str(SCRIPTS))


def test_effective_loss_falls_back_when_optional_value_is_null() -> None:
    assert effective_loss({"loss": 0.3, "matched_iid_loss": None}) == 0.3


def test_effective_loss_uses_e4_matched_value() -> None:
    assert effective_loss({"loss": 0.8, "matched_iid_loss": 0.125}) == 0.125


def test_effective_loss_accepts_serialized_numbers() -> None:
    assert effective_loss({"loss": "0.01"}) == 0.01
