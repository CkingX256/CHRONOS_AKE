#!/usr/bin/env python3
"""Create a deterministic closure ZIP only after the full audit passes."""
from __future__ import annotations

import json
from pathlib import Path
import zipfile

PROJECT = Path(__file__).resolve().parents[1]
TARGET = PROJECT.parent / f"{PROJECT.name}.zip"
EXCLUDE_PARTS = {"__pycache__", ".pytest_cache", "tmp"}
EXCLUDE_SUFFIXES = {".pyc", ".aux", ".bbl", ".blg", ".fls", ".fdb_latexmk", ".synctex.gz"}


def main() -> int:
    audit_path = PROJECT / "results" / "artifact_audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    if audit.get("overall_passed") is not True:
        raise SystemExit("refusing ZIP: full artifact audit is not true")
    files = []
    for path in PROJECT.rglob("*"):
        relative = path.relative_to(PROJECT)
        if not path.is_file() or any(part in EXCLUDE_PARTS for part in relative.parts):
            continue
        if any(path.name.endswith(suffix) for suffix in EXCLUDE_SUFFIXES):
            continue
        files.append(path)
    with zipfile.ZipFile(TARGET, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(files, key=lambda item: item.relative_to(PROJECT).as_posix()):
            relative = Path(PROJECT.name) / path.relative_to(PROJECT)
            info = zipfile.ZipInfo(relative.as_posix(), date_time=(2026, 8, 22, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o100755 if path.suffix == ".sh" else 0o100644
            info.external_attr = mode << 16
            archive.writestr(info, path.read_bytes())
    print(TARGET)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
