#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub

"""Generate the built-in rules card data from `frensense capabilities --json`.

The docs-site `BuiltInRules` card renders one tab per language and lists the
built-in rule cards that language can actually exercise. The source of truth is
the binary itself: `capabilities --json` reads the embedded default pack and
the rule-card catalogue, so the page cannot drift from what ships.

Usage:
    python3 docs-site/scripts/sync_rules_card.py --binary target/release/frensense
    python3 docs-site/scripts/sync_rules_card.py --check --binary target/release/frensense
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs-site" / ".vitepress" / "data" / "builtin-rules.json"

# Display order for the language tabs. Languages the binary reports that are
# not listed here are appended in sorted order.
LANGUAGE_ORDER = ["typescript", "javascript", "python", "go", "rust", "c"]


def capabilities(binary: Path) -> dict[str, object]:
    if not binary.is_file():
        raise SystemExit(
            f"binary not found: {binary}\n"
            "Build it first: cargo build --bin frensense"
        )
    try:
        result = subprocess.run(
            [str(binary), "capabilities", "--json"],
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.strip() or exc.stdout.strip()
        raise SystemExit(f"{binary} capabilities --json failed: {detail}") from exc
    return json.loads(result.stdout)


def build_card(report: dict[str, object]) -> dict[str, object]:
    engine = report.get("engine", {})
    raw_languages = report.get("languages", {})
    if not isinstance(engine, dict) or not isinstance(raw_languages, dict):
        raise SystemExit("capabilities report is missing engine/languages")

    classes = report.get("classes", [])
    if not isinstance(classes, list):
        raise SystemExit("capabilities report is missing classes")

    ordered = [name for name in LANGUAGE_ORDER if name in raw_languages]
    ordered += sorted(name for name in raw_languages if name not in ordered)

    languages: list[dict[str, object]] = []
    for name in ordered:
        vocab = raw_languages[name]
        if not isinstance(vocab, dict):
            continue
        sinks = vocab.get("sinks", {})
        sources = vocab.get("sources", {})
        sanitizers = vocab.get("sanitizers", {})
        languages.append(
            {
                "id": name,
                "sinks": int(sinks.get("total", 0)) if isinstance(sinks, dict) else 0,
                "sources": int(sources.get("total", 0))
                if isinstance(sources, dict)
                else 0,
                "sanitizers": int(sanitizers.get("total", 0))
                if isinstance(sanitizers, dict)
                else 0,
            }
        )

    taint_rules: list[dict[str, object]] = []
    check_rules: list[dict[str, object]] = []
    for row in classes:
        if not isinstance(row, dict):
            continue
        kind = row.get("kind")
        card = {
            "id": row.get("id", ""),
            "title": row.get("title", ""),
            "cwe": row.get("cwe", []),
        }
        if kind == "taint":
            card["role"] = row.get("role")
            card["sinks_by_language"] = row.get("sinks_by_language", {})
            taint_rules.append(card)
        elif kind == "check":
            check_rules.append(card)

    for lang in languages:
        lang_id = lang["id"]
        lang["taint_rule_count"] = sum(
            1
            for rule in taint_rules
            if int(rule.get("sinks_by_language", {}).get(lang_id, 0)) > 0
        )

    return {
        "engine_version": engine.get("version", ""),
        "default_pack": engine.get("default_pack", {}),
        "languages": languages,
        "taint_rules": taint_rules,
        "check_rules": check_rules,
        "total_rules": len(taint_rules) + len(check_rules),
    }


def render(card: dict[str, object]) -> str:
    return json.dumps(card, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--binary",
        type=Path,
        default=ROOT / "target" / "release" / "frensense",
        help="path to the frensense binary (default: target/release/frensense)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the committed rules card is current instead of writing it",
    )
    args = parser.parse_args()

    report = capabilities(args.binary)
    wanted = render(build_card(report))
    current = OUT.read_text(encoding="utf-8") if OUT.is_file() else ""

    if args.check:
        if current != wanted:
            print(
                f"FAIL {OUT.relative_to(ROOT)} is stale.\n"
                "     Run: python3 docs-site/scripts/sync_rules_card.py "
                "--binary <frensense>",
                file=sys.stderr,
            )
            return 1
        print(f"ok   {OUT.relative_to(ROOT)} matches the binary's built-in rules")
        return 0

    if current == wanted:
        print(f"ok   {OUT.relative_to(ROOT)} is already current")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(wanted, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
