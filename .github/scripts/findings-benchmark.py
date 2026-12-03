#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
# Use in proprietary products without GPL obligations needs a separate license: https://friehub.cloud/licensing

"""Findings benchmark: what the built binary reports on real codebases.

Unit tests pin engine internals against hand-written snippets. This runs the
shipped `frensense` binary over pinned open-source projects - code nobody wrote
for the scanner - and compares every finding it reports to a committed
baseline. A PR that changes detection behaviour either keeps that set exactly
or says so by updating the baseline in the same PR, where a reviewer can see
whether a new finding is a true positive or a false one.

Repos and commits come from `frensense-bench/repos.toml`; the clone is a
verified shallow fetch of the pinned 40-character SHA, so a run is
reproducible and the checkout is never silently older than its pin.

Findings are identified by `repo::file::symbol::rule` (not the fingerprint,
which embeds the rule id, so a deliberate rename shows up as a change rather
than hiding inside a hash).

usage:
  python3 .github/scripts/findings-benchmark.py --update          # lock in
  python3 .github/scripts/findings-benchmark.py --check           # CI gate
  python3 .github/scripts/findings-benchmark.py --check --repos flask,express
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "frensense-bench" / "suites"))

import manifest  # noqa: E402
from pinned import PinnedRepo, clone_repo  # noqa: E402

BASELINE = ROOT / "frensense-bench" / "findings-baseline.json"
SCORECARD = ROOT / "frensense-bench" / "findings-scorecard.json"
CACHE = ROOT / "target" / "real-repos"

# The PR gate keeps this set small enough to finish in a couple of minutes:
# five ecosystems, each repo picked because its code exercises a different
# part of the engine (WSGI routing, callback middleware, C buffers, Go
# handlers, Rust ownership). The full list runs in the nightly benchmark.
DEFAULT_REPOS = ("flask", "express", "zlib", "gin", "axum")


def load_repos(names: tuple[str, ...]) -> list[PinnedRepo]:
    by_name = {
        entry["name"]: PinnedRepo(
            name=entry["name"],
            url=entry["url"],
            commit=entry["commit"],
            lang=entry["lang"],
            targets=tuple(entry["targets"]),
            note=entry.get("note", ""),
            timeout=entry.get("timeout"),
        )
        for entry in manifest.repos()
    }
    unknown = [name for name in names if name not in by_name]
    if unknown:
        raise SystemExit(
            f"unknown repo(s) {unknown}; repos.toml has {sorted(by_name)}"
        )
    return [by_name[name] for name in names]


def find_binary(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit)
        if not path.is_absolute():
            path = ROOT / path
        if not path.exists():
            raise SystemExit(f"no binary at {path}")
        return path
    for candidate in (
        ROOT / "target" / "release" / "frensense",
        ROOT / "target" / "debug" / "frensense",
    ):
        if candidate.exists() and os.access(candidate, os.X_OK):
            return candidate
    raise SystemExit(
        "no frensense binary found; build one "
        "(`cargo build --release --bin frensense`) or pass --binary"
    )


def scan_repo(binary: Path, repo: PinnedRepo, checkout: Path) -> dict[str, object]:
    """Scan every target in one invocation so cross-file calls link."""
    targets = [str(checkout / target) for target in repo.targets]
    result = subprocess.run(
        [str(binary), *targets, "--json", "--no-progress"],
        capture_output=True,
        text=True,
        cwd=checkout,
        timeout=repo.timeout or 900,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"{repo.name}: scan exited {result.returncode}: {result.stderr.strip()[:400]}"
        )
    payload = result.stdout.strip()
    advisories = []
    if payload:
        data = json.loads(payload)
        advisories = data.get("advisories") or data.get("findings") or []

    def portable(value: str) -> str:
        """Nothing machine-specific may reach the baseline.

        The checkout lives in a different directory on every machine and on
        CI, so both the file and the enclosing symbol are made relative to it;
        a symbol that still looks like an absolute path keeps only its name.
        """
        value = value.replace(prefix, "").replace(ROOT.as_posix() + "/", "")
        if value.startswith("/"):
            value = Path(value).name
        return value.strip() or "<top>"

    prefix = checkout.as_posix() + "/"
    findings = set()
    for advisory in advisories:
        path = portable(advisory.get("file_path", ""))
        symbol = portable(advisory.get("enclosing_symbol") or "<top>")
        rule = advisory.get("rule_id") or "<unknown>"
        findings.add(f"{repo.name}::{path}::{symbol}::{rule}")
    return {
        "commit": repo.commit,
        "findings": sorted(findings),
    }


def collect(binary: Path, repos: list[PinnedRepo], jobs: int) -> dict[str, dict[str, object]]:
    def one(repo: PinnedRepo):
        checkout = clone_repo(repo, CACHE)
        return repo.name, scan_repo(binary, repo, checkout)

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        return dict(pool.map(one, repos))


def totals(results: dict[str, dict[str, object]]) -> dict[str, object]:
    repo_counts = {name: len(r["findings"]) for name, r in results.items()}
    return {
        "repos": len(results),
        "findings": sum(repo_counts.values()),
        "repos_with_findings": sum(1 for count in repo_counts.values() if count),
    }


def markdown(results: dict[str, dict[str, object]]) -> str:
    lines = [
        "## Findings benchmark",
        "",
        "| repo | pin | findings |",
        "| --- | --- | --- |",
    ]
    for name in sorted(results):
        pin = str(results[name]["commit"])[:12]
        lines.append(f"| {name} | `{pin}` | {len(results[name]['findings'])} |")
    summary = totals(results)
    lines.append("")
    lines.append(
        f"**{summary['findings']} finding(s)** across {summary['repos']} pinned "
        f"codebase(s)."
    )
    return "\n".join(lines)


def write_baseline(results: dict[str, dict[str, object]], binary: Path) -> None:
    payload = {
        "meta": {
            "tool": "findings-benchmark",
            "version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "identity": "repo::file::symbol::rule",
            "repos_toml": "frensense-bench/repos.toml",
            "binary": binary.name,
        },
        "totals": totals(results),
        "repos": {name: results[name] for name in sorted(results)},
    }
    BASELINE.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(f"baseline written: {BASELINE.relative_to(ROOT)} ({len(results)} repos)")


def check(results: dict[str, dict[str, object]], allow_removed: bool) -> int:
    if not BASELINE.exists():
        raise SystemExit(f"no baseline at {BASELINE.relative_to(ROOT)}; run --update")
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    recorded: dict[str, dict[str, object]] = baseline.get("repos", {})

    failures: list[str] = []
    improvements: list[str] = []

    missing = sorted(set(recorded) - set(results))
    added = sorted(set(results) - set(recorded))
    if missing and not allow_removed:
        failures.append(
            "repos in the baseline are not in this run: "
            + ", ".join(missing)
            + " (pass --repos with them, or --allow-removed)"
        )
    if added:
        failures.append(
            "repos have no baseline entry: "
            + ", ".join(added)
            + " (run --update and commit the result)"
        )
    for name in sorted(set(recorded) & set(results)):
        pinned = recorded[name].get("commit")
        if pinned != results[name]["commit"]:
            failures.append(
                f"{name}: pin moved {str(pinned)[:12]} -> {str(results[name]['commit'])[:12]} "
                "without re-running --update (a moved pin is a new baseline)"
            )
            continue
        before = set(recorded[name].get("findings", []))
        now = set(results[name]["findings"])
        lost = sorted(before - now)
        gained = sorted(now - before)
        if lost:
            failures.append(
                f"{name}: {len(lost)} finding(s) no longer reported (recall regression)"
            )
            failures.extend(f"    - {item}" for item in lost)
        if gained:
            failures.append(
                f"{name}: {len(gained)} new finding(s) on real code (review, then lock in)"
            )
            failures.extend(f"    + {item}" for item in gained)
        if not lost and not gained:
            improvements.append(f"{name}: unchanged ({len(now)} finding(s))")

    print(markdown(results))
    summary = totals(results)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as handle:
            handle.write(markdown(results) + "\n")

    if failures:
        print(f"\nFAIL: {len(failures)} problem(s) against {BASELINE.relative_to(ROOT)}")
        for item in failures:
            print(f"  {item}")
        print(
            "\nIf every difference is intended, run "
            "`python3 .github/scripts/findings-benchmark.py --update` and commit "
            "frensense-bench/findings-baseline.json with the change."
        )
        return 1

    print(f"\nok: {summary['findings']} finding(s) match {BASELINE.relative_to(ROOT)}")
    return 0


def write_scorecard(results: dict[str, dict[str, object]], binary: Path) -> None:
    payload = {
        "meta": {
            "tool": "findings-benchmark",
            "version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "binary": binary.name,
        },
        "totals": totals(results),
        "repos": {name: results[name] for name in sorted(results)},
    }
    SCORECARD.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare against the baseline (CI)")
    parser.add_argument("--update", action="store_true", help="rewrite the baseline")
    parser.add_argument("--binary", help="path to the frensense binary")
    parser.add_argument(
        "--repos",
        default=",".join(DEFAULT_REPOS),
        help=f"comma-separated repos.toml names (default: {','.join(DEFAULT_REPOS)})",
    )
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 2))
    parser.add_argument(
        "--allow-removed",
        action="store_true",
        help="do not fail when a baseline repo is absent from this run",
    )
    args = parser.parse_args()
    if args.check == args.update:
        parser.error("pass exactly one of --check or --update")

    names = tuple(name.strip() for name in args.repos.split(",") if name.strip())
    repos = load_repos(names)
    binary = find_binary(args.binary)
    results = collect(binary, repos, args.jobs)
    write_scorecard(results, binary)
    if args.update:
        write_baseline(results, binary)
        print(markdown(results))
        return 0
    return check(results, args.allow_removed)


if __name__ == "__main__":
    sys.exit(main())
