#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing
"""Artifact-format ratchet (ROADMAP Phase 6.3).

A `.frc` bundle stores `LearnedFactEntry` / `HintKind` values by *variant
position* (bincode is positional). So a bundle is only decodable by an engine
whose fact vocabulary matches the one it was built against. Two version
numbers encode that contract, and this script keeps them honest:

  FACT_VOCABULARY_FINGERPRINT   FNV-1a over the ordered serialized fact
                                vocabulary (frensense-engine). Moves whenever
                                a variant is added, removed, reordered or
                                renamed.
  BUNDLE_VERSION                the `.frc` envelope version (frensense-bundler).
                                Must move whenever the fingerprint moves, so
                                an older binary refuses a newer bundle by a
                                clean version gate instead of an opaque serde
                                decode error.

The invariants, checked against a committed baseline (.github/scripts/format-baseline.json):

  vocabulary_moved   the fingerprint changed since the baseline was recorded.
                     Fails unless the bundle version ALSO changed in the same
                     diff, and the changelog acknowledges it.
  bundle_version     informational echo of the current envelope version.

This is a *source* check: it reads the committed constants, so it needs no
build. It is the prose-and-numbers half of the ratchet; the byte-level half
lives in frensense-engine (tests::vocabulary_fingerprint_is_committed) and the
golden v6 bundle test in frensense-bundler.

Usage:
  .github/scripts/format-ratchet.py            check against baseline (CI mode)
  .github/scripts/format-ratchet.py --update   rewrite baseline with current values
  .github/scripts/format-ratchet.py --verbose  show the parsed constants and changelog
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
BASELINE = Path(__file__).resolve().parent / "format-baseline.json"

VOCAB_FILE = (
    ROOT
    / "frensense-engine"
    / "src"
    / "analysis"
    / "taint"
    / "facts"
    / "vocabulary.rs"
)
FRC_FILE = ROOT / "frensense-bundler" / "src" / "format" / "frc" / "header.rs"
BUNDLER_CHANGELOG = ROOT / "frensense-bundler" / "CHANGELOG.md"
SVFG_ARTIFACT_FILE = (
    ROOT / "frensense-engine" / "src" / "graph" / "svfg" / "artifact.rs"
)
ENGINE_CHANGELOG = ROOT / "frensense-engine" / "CHANGELOG.md"

# `pub const FACT_VOCABULARY_FINGERPRINT: u64 = 0x4994_27a8_ed94_e470;`
VOCAB_RE = re.compile(
    r"FACT_VOCABULARY_FINGERPRINT[^=]*=\s*(0x[0-9a-fA-F_]+|\d+)"
)
# `pub const BUNDLE_VERSION: u32 = 7;`
BUNDLE_RE = re.compile(r"BUNDLE_VERSION[^=]*=\s*(\d+)")
# `pub const IR_FINGERPRINT: u64 = 0x7b63_84dc_d567_cff3;`
IR_FP_RE = re.compile(r"IR_FINGERPRINT[^=]*=\s*(0x[0-9a-fA-F_]+|\d+)")
# `pub const SVFG_SCHEMA_VERSION: u16 = 1;`
SVFG_VER_RE = re.compile(r"SVFG_SCHEMA_VERSION[^=]*=\s*(\d+)")


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def parse_constants() -> tuple[str, int, str, int]:
    """Return (vocab_fp, bundle_version, svfg_ir_fp, svfg_schema_version)."""
    vocab_src = read_text(VOCAB_FILE)
    m = VOCAB_RE.search(vocab_src)
    if not m:
        raise SystemExit(f"ERROR: FACT_VOCABULARY_FINGERPRINT not found in {VOCAB_FILE}")
    fingerprint = hex(int(m.group(1).replace("_", ""), 0))

    frc_src = read_text(FRC_FILE)
    m = BUNDLE_RE.search(frc_src)
    if not m:
        raise SystemExit(f"ERROR: BUNDLE_VERSION not found in {FRC_FILE}")
    bundle_version = int(m.group(1))

    svfg_src = read_text(SVFG_ARTIFACT_FILE)
    m = IR_FP_RE.search(svfg_src)
    if not m:
        raise SystemExit(f"ERROR: IR_FINGERPRINT not found in {SVFG_ARTIFACT_FILE}")
    svfg_ir_fp = hex(int(m.group(1).replace("_", ""), 0))

    m = SVFG_VER_RE.search(svfg_src)
    if not m:
        raise SystemExit(f"ERROR: SVFG_SCHEMA_VERSION not found in {SVFG_ARTIFACT_FILE}")
    svfg_schema_version = int(m.group(1))

    return fingerprint, bundle_version, svfg_ir_fp, svfg_schema_version


def changelog_mentions(value: str, path: Path = BUNDLER_CHANGELOG) -> bool:
    """Whether `path` textually acknowledges `value`."""
    return value in read_text(path)


def git_diff_has_change(path: Path) -> bool:
    """Whether `path` differs from HEAD in the working tree or last commit."""
    try:
        rel = path.relative_to(ROOT)
    except ValueError:
        rel = path
    for args in (
        ["git", "diff", "--quiet", "HEAD", "--", str(rel)],
        ["git", "diff", "--quiet", "--", str(rel)],
    ):
        try:
            if subprocess.run(
                args, cwd=ROOT, capture_output=True, check=False
            ).returncode != 0:
                return True
        except OSError:
            # No git available; fall back to the baseline comparison alone.
            return False
    return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Artifact-format ratchet (fingerprint must move with bundle version)."
    )
    parser.add_argument("--update", action="store_true", help="rewrite baseline")
    parser.add_argument("--verbose", action="store_true", help="show parsed values")
    args = parser.parse_args()

    fingerprint, bundle_version, svfg_ir_fp, svfg_schema_version = parse_constants()
    current = {
        "fact_vocabulary_fingerprint": fingerprint,
        "bundle_version": bundle_version,
        "svfg_ir_fingerprint": svfg_ir_fp,
        "svfg_schema_version": svfg_schema_version,
    }

    if args.update:
        BASELINE.write_text(
            json.dumps(current, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"baseline updated: {BASELINE.relative_to(ROOT)}")
        for k in sorted(current):
            print(f"  {k}: {current[k]}")
        return 0

    if not BASELINE.is_file():
        print(f"ERROR: missing baseline {BASELINE}", file=sys.stderr)
        return 1
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))

    if args.verbose:
        print(f"  fingerprint:        {fingerprint}")
        print(f"  bundle version:     {bundle_version}")
        print(f"  changelog mentions bundle version: {changelog_mentions(str(bundle_version))}")
        print(f"  svfg ir fp:         {svfg_ir_fp}")
        print(f"  svfg schema ver:    {svfg_schema_version}")

    failed = False

    # Invariant 1: a moved fingerprint implies a moved bundle version.
    base_fp = baseline.get("fact_vocabulary_fingerprint")
    base_bv = baseline.get("bundle_version")
    if base_fp is not None and fingerprint != base_fp:
        if bundle_version == base_bv:
            print(
                f"FAIL vocabulary_moved: fingerprint {base_fp} -> {fingerprint} "
                f"but BUNDLE_VERSION is still {bundle_version}. A bundle built "
                f"with the new vocabulary is unreadable by the binary that "
                f"still speaks {base_fp}. Bump BUNDLE_VERSION in "
                f"frensense-bundler/src/format/frc.rs."
            )
            failed = True
        else:
            print(
                f"ok   vocabulary_moved: fingerprint {base_fp} -> {fingerprint} "
                f"with BUNDLE_VERSION {base_bv} -> {bundle_version}"
            )
            # Invariant 2: the changelog must acknowledge the new version.
            if not changelog_mentions(str(bundle_version)):
                print(
                    f"FAIL changelog_stale: BUNDLE_VERSION {bundle_version} does "
                    f"not appear in frensense-bundler/CHANGELOG.md. Record the "
                    f"bump (and the compatibility consequence) in the same PR."
                )
                failed = True
            elif args.verbose:
                print("  changelog acknowledges the new bundle version")
    elif base_fp is not None:
        print(f"ok   vocabulary: unchanged ({fingerprint})")
    else:
        print(f"ok   vocabulary: first run ({fingerprint})")

    # Informational: bundle version never regresses silently.
    if base_bv is not None and bundle_version != base_bv and fingerprint == base_fp:
        print(
            f"note bundle_version {base_bv} -> {bundle_version} without a "
            f"vocabulary change (layout-only bump) - confirm it is intended."
        )

    # Invariant 3: a moved SVFG IR fingerprint implies a moved SVFG schema version
    # and a changelog entry in frensense-engine/CHANGELOG.md.
    base_svfg_fp = baseline.get("svfg_ir_fingerprint")
    base_svfg_ver = baseline.get("svfg_schema_version")
    if base_svfg_fp is not None and svfg_ir_fp != base_svfg_fp:
        if svfg_schema_version == base_svfg_ver:
            print(
                f"FAIL svfg_schema_moved: IR_FINGERPRINT {base_svfg_fp} -> {svfg_ir_fp} "
                f"but SVFG_SCHEMA_VERSION is still {svfg_schema_version}. Bump "
                f"SVFG_SCHEMA_VERSION in frensense-engine/src/graph/svfg/artifact.rs."
            )
            failed = True
        else:
            print(
                f"ok   svfg_schema_moved: {base_svfg_fp} -> {svfg_ir_fp} "
                f"with SVFG_SCHEMA_VERSION {base_svfg_ver} -> {svfg_schema_version}"
            )
            if not changelog_mentions("SVFG_SCHEMA_VERSION", ENGINE_CHANGELOG):
                print(
                    "FAIL engine_changelog_stale: SVFG_SCHEMA_VERSION bump not "
                    "acknowledged in frensense-engine/CHANGELOG.md."
                )
                failed = True
    elif base_svfg_fp is not None:
        print(f"ok   svfg_ir: unchanged ({svfg_ir_fp})")
    else:
        print(f"ok   svfg_ir: first run ({svfg_ir_fp})")

    if failed:
        print(
            "\nArtifact-format contract violated. When the fact vocabulary "
            "changes: bump BUNDLE_VERSION, update FACT_VOCABULARY_FINGERPRINT, "
            "regenerate the default pack, and note it in the bundler "
            "changelog (see docs/FORMATS.md).",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
