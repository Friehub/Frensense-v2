# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
BUNDLE_SOURCE = ROOT / "frensense-bundler/src/format/frc.rs"
BUNDLES_PAGE = ROOT / "docs-site/bundles.md"


def main() -> None:
    source = BUNDLE_SOURCE.read_text(encoding="utf-8")
    match = re.search(r"pub const BUNDLE_VERSION: u32 = (\d+);", source)
    if match is None:
        raise SystemExit(f"Could not find BUNDLE_VERSION in {BUNDLE_SOURCE}")

    expected = (
        f"Current `.frc` envelope version: **{match.group(1)}** "
        "(`BUNDLE_VERSION`)."
    )
    page = BUNDLES_PAGE.read_text(encoding="utf-8")
    if expected not in page:
        raise SystemExit(
            f"{BUNDLES_PAGE} is stale; expected this line from {BUNDLE_SOURCE}:\n"
            f"{expected}"
        )
    print(f"Bundle format documentation matches BUNDLE_VERSION {match.group(1)}.")


if __name__ == "__main__":
    main()
