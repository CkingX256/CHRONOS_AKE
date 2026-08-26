#!/usr/bin/env python3
"""Finalize per-cell SHA-256 maps after dispatchers and logs are closed."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def main() -> int:
    cells_updated = 0
    for experiment in (f"E{i}" for i in range(13)):
        root = PROJECT / "results" / experiment
        cells = sorted(path for path in root.glob("cell-*") if path.is_dir())
        if not cells and (root / "summary.json").exists():
            cells = [root]
        for cell in cells:
            summary_path = cell / "summary.json"
            if not summary_path.exists():
                continue
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            summary["artifact_hashes"] = {
                path.relative_to(cell).as_posix(): digest(path)
                for path in sorted(cell.rglob("*"))
                if path.is_file() and path != summary_path
            }
            summary["hashes_finalized_at"] = datetime.now(timezone.utc).isoformat()
            summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
            cells_updated += 1
    print(json.dumps({"cells_updated": cells_updated}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
