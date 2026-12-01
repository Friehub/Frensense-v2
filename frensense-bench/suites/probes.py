#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
"""Engine capability probes, run through the real `frensense` binary.

    python3 suites/probes.py engine  --bin target/release/frensense [--report out.md] [--json out.json]
    python3 suites/probes.py selftest --bin target/release/frensense
    python3 suites/probes.py bundler --bin target/release/frensense   (see bundler_probes.py)

Exit status: 0 = every probe behaved as declared, 1 = a regression, an
unexpected failure, or a known gap that now passes (PROMOTE: delete its entry
in probe_gen.GAPS), 2 = the harness itself failed.

A probe suite that can pass vacuously is worse than none, so `selftest` runs the
generated probes against a blind scanner (reports nothing) and a noisy one
(reports everything) and requires the runner to flag both.
"""

import argparse
import collections
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe_gen  # noqa: E402

PASS, KNOWN, PROMOTE, UNEXPECTED = "pass", "known-gap", "PROMOTE", "UNEXPECTED"


def write_probes(root: Path, probes) -> None:
    for p in probes:
        d = root / p.id.replace("/", "__")
        d.mkdir(parents=True)
        for rel, text in p.files.items():
            (d / rel).write_text(text)


def scan(binary: str, target: Path, extra: List[str] = ()) -> List[dict]:
    r = subprocess.run([binary, str(target), "--json", *extra], capture_output=True, text=True, timeout=900)
    if r.returncode not in (0, 1):
        raise RuntimeError(f"scan failed rc={r.returncode}: {r.stderr[:400]}")
    try:
        return json.loads(r.stdout).get("advisories", [])
    except json.JSONDecodeError as e:
        raise RuntimeError(f"scan output is not JSON: {e}: {r.stdout[:200]}")


def scan_cwd(binary: str, cwd: Path, name: str) -> List[dict]:
    p = subprocess.run([binary, name, "--json"], capture_output=True, text=True, timeout=300, cwd=cwd)
    if p.returncode not in (0, 1):
        raise RuntimeError(f"single-file scan failed rc={p.returncode}: {p.stderr[:300]}")
    return json.loads(p.stdout).get("advisories", [])


def classify(p, found: bool) -> str:
    ok = found if p.expect == "finding" else not found
    if ok:
        return PROMOTE if p.gap else PASS
    return KNOWN if p.gap else UNEXPECTED


def run_engine(binary: str, probes, keep: bool = False, workers: int = 8) -> Tuple[List[dict], List[str]]:
    """Scan every probe in its own directory.

    One batch scan is wrong for probes: the engine collapses identical findings
    across files (same rule, enclosing function and sink), so a hundred probes
    that share `function get(u){ eval(u) }` would report once and the other 99
    would look like misses.
    """
    from concurrent.futures import ThreadPoolExecutor

    tmp = Path(tempfile.mkdtemp(prefix="fxprobe_"))
    try:
        write_probes(tmp, probes)

        def one(p):
            d = tmp / p.id.replace("/", "__")
            project = sorted({a["rule_id"] for a in scan(binary, d)})
            # single-file mode: a bare file name from inside the directory. The two
            # modes must agree; a verdict that depends on how the path was typed is a bug.
            single = None
            if len(p.files) == 1:
                name = next(iter(p.files))
                single = bool(scan_cwd(binary, d, name))
            return project, single

        with ThreadPoolExecutor(workers) as ex:
            results = list(ex.map(one, probes))
        rows, warns = [], []
        for p, (r, single) in zip(probes, results):
            rows.append(dict(id=p.id, expect=p.expect, found=bool(r), rules=r, single=single, status=classify(p, bool(r)), gap=p.gap, dims=p.dims))
            if single is not None and single != bool(r) and not p.mode_gap:
                warns.append(f"mode disagreement {p.id}: project={bool(r)} single-file={single}")
            if single is not None and single == bool(r) and p.mode_gap:
                warns.append(f"PROMOTE {p.id}: modes now agree, remove its MODE_GAPS entry ({p.mode_gap})")
        return rows, warns
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------------ report


def matrix(rows: List[dict]) -> str:
    sym = {PASS: "ok", KNOWN: "gap", PROMOTE: "PROMOTE", UNEXPECTED: "FAIL"}
    out = []
    for axis, key_row, key_col in (("receiver", "receiver", "context"), ("flow", "flow", "lang")):
        for lang in ("js", "ts", "py") if axis == "receiver" else (None,):
            sel = [r for r in rows if r["dims"]["axis"] == axis and (lang is None or r["dims"]["lang"] == lang)]
            if not sel:
                continue
            cols = sorted({r["dims"][key_col] for r in sel})
            rowsn = sorted({r["dims"][key_row] for r in sel})
            out.append(f"\n### {axis}" + (f" ({lang})" if lang else "") + "\n")
            out.append("| " + key_row + " | " + " | ".join(cols) + " |")
            out.append("|---|" + "---|" * len(cols))
            for rn in rowsn:
                cells = []
                for c in cols:
                    rs = [r for r in sel if r["dims"][key_row] == rn and r["dims"][key_col] == c]
                    cnt = collections.Counter(r["status"] for r in rs)
                    bad = cnt[UNEXPECTED] + cnt[PROMOTE]
                    extra = " ".join(f"{v} {sym[k]}" for k, v in cnt.items() if k != PASS)
                    cell = f"{cnt[PASS]}/{len(rs)}" + (f" ({extra})" if extra else "")
                    cells.append(f"**{cell}**" if bad else cell)
                out.append(f"| {rn} | " + " | ".join(cells) + " |")
    return "\n".join(out)


def summarize(rows: List[dict]) -> str:
    c = collections.Counter(r["status"] for r in rows)
    fn = sum(1 for r in rows if r["expect"] == "finding" and not r["found"])
    fp = sum(1 for r in rows if r["expect"] == "quiet" and r["found"])
    return f"{len(rows)} probes: {c[PASS]} pass, {c[KNOWN]} known-gap, {c[PROMOTE]} PROMOTE, {c[UNEXPECTED]} UNEXPECTED  (missed findings {fn}, false alarms {fp})"


def cmd_engine(a) -> int:
    probes = probe_gen.all_probes()
    if a.only:
        probes = [p for p in probes if a.only in p.id]
    rows, warns = run_engine(a.bin, probes)
    print(summarize(rows))
    for w in warns:
        print("WARNING:", w)
    bad = [r for r in rows if r["status"] in (PROMOTE, UNEXPECTED)]
    for r in bad[: a.show]:
        print(f"  {r['status']:10} {r['id']}  expect={r['expect']} rules={r['rules']}")
    if len(bad) > a.show:
        print(f"  ... {len(bad) - a.show} more (see --json)")
    if a.json:
        Path(a.json).write_text(json.dumps(rows, indent=1))
    if a.report:
        Path(a.report).write_text("# Engine probe matrix\n\n" + summarize(rows) + "\n" + matrix(rows) + "\n")
    return 1 if bad or warns else 0


def cmd_selftest(a) -> int:
    """The runner must notice a blind scanner and a noisy one."""
    probes = probe_gen.all_probes()
    for p in probes:
        p.gap = p.mode_gap = None  # selftest judges the runner, not the engine's known gaps
    tmp = Path(tempfile.mkdtemp(prefix="fxself_"))
    try:
        for name, payload in (("blind", '{"advisories": []}'), ("noisy", None)):
            stub = tmp / f"{name}.sh"
            if payload is not None:
                stub.write_text(f"#!/bin/sh\necho '{payload}'\n")
            else:  # report one advisory per file under the target
                stub.write_text(
                    "#!/bin/sh\nfind \"$1\" -type f | python3 -c \"import sys,json;"
                    "print(json.dumps({'advisories':[{'rule_id':'x','file_path':l.strip()} for l in sys.stdin]}))\"\n"
                )
            stub.chmod(0o755)
            rows, _ = run_engine(str(stub), probes)
            bad = [r for r in rows if r["status"] in (UNEXPECTED, PROMOTE)]
            kind = "missed findings" if name == "blind" else "false alarms"
            want = sum(1 for r in rows if r["expect"] == ("finding" if name == "blind" else "quiet"))
            print(f"selftest {name}: {len(bad)}/{len(rows)} flagged as {kind} (expected {want})")
            if len(bad) != want:
                print("selftest FAILED: the runner passed a scanner it should have rejected")
                return 2
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["engine", "selftest", "bundler"])
    ap.add_argument("--bin", required=True)
    ap.add_argument("--only", help="substring of probe ids to run")
    ap.add_argument("--report")
    ap.add_argument("--json")
    ap.add_argument("--show", type=int, default=40)
    ap.add_argument("--corpus", help="bundler mode: probe directory (default probes/bundler/battery)")
    a = ap.parse_args()
    try:
        if a.mode == "engine":
            return cmd_engine(a)
        if a.mode == "selftest":
            return cmd_selftest(a)
        import bundler_probes

        return bundler_probes.main(a)
    except RuntimeError as e:
        print("harness error:", e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
