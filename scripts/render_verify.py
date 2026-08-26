#!/usr/bin/env python3
"""Render every manuscript page and fail on blank/corrupt/clipped pages."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess

import matplotlib.image as mpimg
import numpy as np

PROJECT = Path(__file__).resolve().parents[1]
PDF = PROJECT / "output" / "pdf" / "CHRONOS_AKE_TDSC.pdf"
RENDER = PROJECT / "manuscript" / "rendered_pages"


def main() -> int:
    if not PDF.exists():
        raise SystemExit(f"missing {PDF}")
    if RENDER.exists():
        shutil.rmtree(RENDER)
    RENDER.mkdir(parents=True)
    info = subprocess.run(["pdfinfo", str(PDF)], text=True, capture_output=True, check=True).stdout
    page_line = next(line for line in info.splitlines() if line.startswith("Pages:"))
    expected_pages = int(page_line.split(":", 1)[1].strip())
    subprocess.run(["pdftoppm", "-r", "144", "-png", str(PDF), str(RENDER / "page")], check=True)
    pages = sorted(RENDER.glob("page-*.png"))
    records = []
    errors = []
    if len(pages) != expected_pages:
        errors.append(f"expected {expected_pages} pages, rendered {len(pages)}")
    for index, path in enumerate(pages, 1):
        image = mpimg.imread(path)
        rgb = image[..., :3]
        ink = np.any(rgb < .985, axis=2)
        ink_fraction = float(ink.mean())
        # Ignore a 2-pixel rasterization rim; significant ink immediately at
        # the remaining boundary suggests clipping or an out-of-page object.
        boundary = np.concatenate((ink[2, :], ink[-3, :], ink[:, 2], ink[:, -3]))
        boundary_fraction = float(boundary.mean())
        passed = ink_fraction > .003 and boundary_fraction < .02
        if not passed:
            errors.append(f"page {index}: ink={ink_fraction:.6f}, boundary={boundary_fraction:.6f}")
        records.append({"page": index, "path": path.relative_to(PROJECT).as_posix(), "width": int(image.shape[1]), "height": int(image.shape[0]), "ink_fraction": ink_fraction, "boundary_ink_fraction": boundary_fraction, "passed": passed})
    result = {"pdf": PDF.relative_to(PROJECT).as_posix(), "pdfinfo": info, "expected_pages": expected_pages, "rendered_pages": len(pages), "pages": records, "errors": errors, "all_pages_verified": not errors}
    (PROJECT / "manuscript" / "render_verification.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"pages": len(pages), "all_pages_verified": not errors, "errors": errors}, indent=2))
    return 0 if not errors else 2


if __name__ == "__main__":
    raise SystemExit(main())
