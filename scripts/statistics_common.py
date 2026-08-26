"""Pure helpers shared by evidence-generating statistics scripts."""
from __future__ import annotations


def effective_loss(config: dict) -> float:
    """Use E4's matched IID loss only when it is actually populated."""
    matched = config.get("matched_iid_loss")
    return float(config["loss"] if matched is None else matched)
