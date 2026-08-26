#!/usr/bin/env python3
"""Capture the reproducibility environment without inventing a Git revision."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

PROJECT = Path(__file__).resolve().parents[1]


def capture(command: list[str]) -> dict:
    try:
        result = subprocess.run(command, text=True, capture_output=True, timeout=60)
        return {
            "command": command,
            "exit_code": result.returncode,
            "output": (result.stdout + result.stderr).strip(),
        }
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return {"command": command, "exit_code": None, "error": repr(exc)}


def main() -> int:
    source = json.loads((PROJECT / "SOURCE_MANIFEST.json").read_text(encoding="utf-8"))
    commands = [
        [sys.executable, "--version"], ["tamarin-prover", "--version"], ["maude", "--version"],
        ["mn", "--version"], ["ovs-vsctl", "--version"], ["tc", "-V"],
        ["tcpdump", "--version"], ["tshark", "--version"], ["latexmk", "-v"],
        ["pdflatex", "--version"], ["pdftoppm", "-v"],
    ]
    data = {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": None,
        "source_tree_sha256": source["source_tree_sha256"],
        "platform": platform.platform(),
        "kernel": platform.release(),
        "python": sys.version,
        "uid": os.getuid() if hasattr(os, "getuid") else None,
        "executables": {name: shutil.which(name) for name in ("tamarin-prover", "maude", "mn", "ovs-vsctl", "tc", "tcpdump", "tshark", "latexmk", "pdftoppm")},
        "versions": [capture(command) for command in commands],
    }
    target = PROJECT / "results" / "environment.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
