# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
# The envelope version lives in the bundler's format module, which is split into
# submodules (header, decode, tests). Search the module rather than one file, so
# moving the constant does not break the docs build.
FORMAT_DIR = ROOT / "frensense-bundler/src/format"
BUNDLES_PAGE = ROOT / "docs-site/bundles.md"

VERSION_RE = re.compile(r"pub const BUNDLE_VERSION: u32 = (\d+);")


def find_bundle_version() -> tuple[Path, int]:
    for path in sorted(FORMAT_DIR.rglob("*.rs")):
        match = VERSION_RE.search(path.read_text(encoding="utf-8"))
        if match is not None:
            return path, int(match.group(1))
    raise SystemExit(
        f"Could not find `pub const BUNDLE_VERSION: u32 = ...` under {FORMAT_DIR}"
    )


def main() -> None:
    source, version = find_bundle_version()
    expected = f"Current `.frc` envelope version: **{version}** (`BUNDLE_VERSION`)."
    page = BUNDLES_PAGE.read_text(encoding="utf-8")
    if expected not in page:
        raise SystemExit(
            f"{BUNDLES_PAGE} is stale; expected this line from {source}:\n{expected}"
        )
    print(f"Bundle format documentation matches BUNDLE_VERSION {version}.")


if __name__ == "__main__":
    main()
