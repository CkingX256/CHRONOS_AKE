#!/usr/bin/env python3
"""Deterministic source-tree and legacy-input SHA-256 manifests."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SOURCE_ROOTS = ("formal", "manuscript", "mininet", "reference", "scripts", "tests")
IGNORED_PARTS = {"__pycache__", ".pytest_cache", "results", "output", "tmp", "generated", "build", "rendered_pages"}
IGNORED_NAMES = {"render_verification.json"}
IGNORED_SUFFIXES = {".pyc", ".aux", ".bbl", ".blg", ".fls", ".fdb_latexmk", ".log", ".out", ".synctex.gz"}


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_files() -> list[Path]:
    paths: list[Path] = []
    for root_name in SOURCE_ROOTS:
        root = PROJECT / root_name
        if not root.exists():
            continue
        for path in root.rglob("*"):
            relative = path.relative_to(PROJECT)
            if not path.is_file() or path.name in IGNORED_NAMES or any(part in IGNORED_PARTS for part in relative.parts):
                continue
            if any(path.name.endswith(suffix) for suffix in IGNORED_SUFFIXES):
                continue
            paths.append(path)
    for name in ("requirements.txt", "README.md"):
        path = PROJECT / name
        if path.exists():
            paths.append(path)
    return sorted(set(paths), key=lambda value: value.relative_to(PROJECT).as_posix())


def tree_manifest() -> dict:
    files = {
        path.relative_to(PROJECT).as_posix(): file_digest(path)
        for path in source_files()
    }
    combined = hashlib.sha256()
    for relative, digest in files.items():
        combined.update(relative.encode("utf-8"))
        combined.update(b"\x00")
        combined.update(digest.encode("ascii"))
        combined.update(b"\n")
    return {"algorithm": "sha256", "git_commit": None, "source_tree_sha256": combined.hexdigest(), "files": files}


def legacy_manifest() -> dict:
    root = PROJECT / "legacy"
    files = {
        path.relative_to(PROJECT).as_posix(): file_digest(path)
        for path in sorted(root.rglob("*")) if path.is_file() and path.name != "MANIFEST.sha256.json"
    }
    return {
        "classification": "LEGACY INPUT; NOT A NEW VERIFICATION RESULT",
        "algorithm": "sha256",
        "files": files,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--print", action="store_true", dest="print_only")
    args = parser.parse_args()
    manifest = tree_manifest()
    if not args.print_only:
        (PROJECT / "SOURCE_MANIFEST.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (PROJECT / "legacy" / "MANIFEST.sha256.json").write_text(
            json.dumps(legacy_manifest(), indent=2) + "\n", encoding="utf-8"
        )
    print(manifest["source_tree_sha256"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
