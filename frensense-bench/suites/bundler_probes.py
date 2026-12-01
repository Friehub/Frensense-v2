#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
"""Bundler probes: build a real `.frc` from a corpus, then use it.

    python3 suites/probes.py bundler --bin target/release/frensense [--corpus DIR] [--json out.json]

Unit tests of the bundler cannot see the failures that matter, because they
never take the bundle through the consumer. This runs the whole path: build the
bundle with `frensense bundle`, scan held-out files with `-b`, and compare with
what the corpus declares in `expected.json`.

Checks
  family     a family expected to teach must publish a fact (learn report)
  case       held-out file: `finding` must be reported with the bundle, `quiet` must not
  variant    generated from every family that taught something:
               - sibling extensions (.js/.jsx/.mjs/.cjs/.ts/.tsx/.mts/.cts): a fact taught
                 on one must apply to all of them
               - package control: the same code on another package must stay quiet
  invariant  build is deterministic; `bundle` refuses a corpus that fails lint;
             no family is skipped silently; no pattern ships for a family that
             taught nothing

Statuses follow probes.py: pass, known-gap (declared with an issue), PROMOTE
(a declared gap now passes: delete it), UNEXPECTED (a new failure).
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

PASS, KNOWN, PROMOTE, UNEXPECTED = "pass", "known-gap", "PROMOTE", "UNEXPECTED"
HERE = Path(__file__).resolve().parent
DEFAULT = HERE.parent / "probes" / "bundler" / "battery"
JS_GROUP = {"js", "jsx", "mjs", "cjs"}
TS_GROUP = {"ts", "tsx", "mts", "cts"}


def run(cmd, env=None, cwd=None, timeout=900):
    e = dict(os.environ)
    e.update(env or {})
    return subprocess.run(cmd, capture_output=True, text=True, env=e, cwd=cwd, timeout=timeout)


def scan(binary: str, target: Path, bundle: Optional[Path]) -> List[dict]:
    cmd = [binary, str(target), "--json"] + (["-b", str(bundle)] if bundle else [])
    r = run(cmd)
    if r.returncode not in (0, 1):
        raise RuntimeError(f"scan failed rc={r.returncode}: {r.stderr[:300]}")
    return json.loads(r.stdout).get("advisories", [])


def scan_file(binary: str, name: str, text: str, bundle: Optional[Path], work: Path) -> bool:
    d = Path(tempfile.mkdtemp(dir=work))
    (d / name).write_text(text)
    return bool(scan(binary, d, bundle))


def status(ok: bool, gap: Optional[str]) -> str:
    return (PROMOTE if gap else PASS) if ok else (KNOWN if gap else UNEXPECTED)


def family_index(corpus: Path) -> Dict[str, dict]:
    """family id -> {lang_dir, ext, positive, negative} for the files under the corpus."""
    out = {}
    for pos in sorted(corpus.rglob("*_positive.*")):
        stem = pos.name.rsplit("_positive.", 1)[0]
        neg = pos.with_name(f"{stem}_negative.{pos.suffix[1:]}")
        out[stem] = dict(ext=pos.suffix[1:], positive=pos, negative=neg if neg.exists() else None)
    return out


def metadata(text: str, key: str) -> Optional[str]:
    m = re.search(rf"^\s*(?:#|//|<!--)\s*{re.escape(key)}:\s*(.+?)\s*$", text, re.M)
    return m.group(1) if m else None


def group_of(ext: str) -> str:
    return "js" if ext in JS_GROUP else "ts" if ext in TS_GROUP else ext


def main(a) -> int:
    corpus_root = Path(getattr(a, "corpus", None) or DEFAULT)
    corpus, cases = corpus_root / "corpus", corpus_root / "cases"
    exp = json.loads((corpus_root / "expected.json").read_text())
    work = Path(tempfile.mkdtemp(prefix="fxbundle_"))
    rows: List[dict] = []

    def add(kind, ident, ok, gap, detail=""):
        rows.append(dict(kind=kind, id=ident, status=status(ok, gap), gap=gap, detail=detail))

    try:
        out1, out2, report = work / "a.frc", work / "b.frc", work / "report.json"
        b1 = run([a.bin, "bundle", str(corpus), str(out1)], env={"FXREPORT": str(report)})
        if b1.returncode != 0:
            raise RuntimeError(f"bundle build failed: {b1.stderr[-400:]}")
        run([a.bin, "bundle", str(corpus), str(out2)])
        info = run([a.bin, "bundle", "info", str(out1)])
        rep = json.loads(report.read_text())
        taught = {f for fact in rep["facts"] for f in fact["families"]}
        nothing = set(rep["summary"]["families_that_taught_nothing"])
        fams = family_index(corpus)

        # ---- invariants
        gaps = exp.get("invariants", {})
        add("invariant", "bundle_roundtrip", info.returncode == 0, None, "bundle info reads the file back")
        add("invariant", "deterministic_build", out1.read_bytes() == out2.read_bytes(), None)
        lint = run([a.bin, "lint", str(corpus), "--classes", str(corpus / "bug_classes.json"), "--json"])
        lint_errors = 0
        try:
            lint_errors = sum(1 for i in json.loads(lint.stdout).get("issues", []) if i.get("level", "").lower() == "error")
        except Exception:
            pass
        # the corpus is only a meaningful test of this if lint actually objects to it
        add("invariant", "lint_gates_build", not (lint_errors > 0 and b1.returncode == 0), gaps.get("lint_gates_build", {}).get("gap"), f"lint errors={lint_errors}, bundle rc={b1.returncode}")
        add("invariant", "no_silent_family_skip", rep["summary"]["families"] == len(fams), gaps.get("no_silent_family_skip", {}).get("gap"), f"report families={rep['summary']['families']}, families in corpus (incl. unsupported extensions)={len(fams)}")
        m = re.search(r"Pattern Count:\s+(\d+)", info.stdout)
        patterns = int(m.group(1)) if m else -1
        add("invariant", "no_empty_patterns", patterns == rep["summary"]["families"] - len(nothing), gaps.get("no_empty_patterns", {}).get("gap"), f"patterns shipped={patterns}, families that taught something={rep['summary']['families'] - len(nothing)}")

        # ---- families
        for fid, e in exp["families"].items():
            did = fid in taught
            add("family", fid, did == e["teaches"], e.get("gap"), e.get("why", ""))

        # ---- held-out cases
        for name, e in exp["cases"].items():
            text = (cases / name).read_text()
            with_b = scan_file(a.bin, name, text, out1, work)
            base = scan_file(a.bin, name, text, None, work)
            ok = with_b if e["expect"] == "finding" else not with_b
            add("case", name, ok, e.get("gap"), f"base={base} with-bundle={with_b} expect={e['expect']}")

        # ---- generated variants
        kinds = {f["key"].split(":")[0]: f for f in rep["facts"]}
        for fact in rep["facts"]:
            sink = fact["key"].startswith(("sink:", "language_sink"))
            san = "sanitizer" in fact["key"].split(":")[0]
            for fid in fact["families"]:
                fam = fams.get(fid)
                if not fam or fam["ext"] not in JS_GROUP | TS_GROUP:
                    continue
                src = (fam["positive"] if sink else fam["negative"]).read_text() if (sink or san) else None
                if src is None:
                    continue
                for ext in sorted(JS_GROUP | TS_GROUP):
                    gap = "gap-08" if group_of(ext) != group_of(fam["ext"]) else None
                    got = scan_file(a.bin, f"v.{ext}", src, out1, work)
                    add("variant", f"{fid}/sibling-ext.{ext}", got if sink else not got, gap, f"{'positive must alert' if sink else 'negative must stay quiet'} as .{ext}")
                if sink:
                    pkg = metadata(fam["positive"].read_text(), "package")
                    if pkg:
                        other = "zz_other" if "_" in pkg or "-" not in pkg else "zz-other"
                        ctl = src.replace(pkg, other)
                        for ext in (fam["ext"],):
                            got = scan_file(a.bin, f"v.{ext}", ctl, out1, work)
                            add("variant", f"{fid}/other-package-control", not got, None, f"`{pkg}` -> `{other}` must stay quiet")

        # ---- report
        from collections import Counter

        c = Counter(r["status"] for r in rows)
        print(f"{len(rows)} bundler probes: {c[PASS]} pass, {c[KNOWN]} known-gap, {c[PROMOTE]} PROMOTE, {c[UNEXPECTED]} UNEXPECTED")
        bad = [r for r in rows if r["status"] in (PROMOTE, UNEXPECTED)]
        for r in bad:
            print(f"  {r['status']:10} {r['kind']}/{r['id']}  {r['detail']}")
        if getattr(a, "json", None):
            Path(a.json).write_text(json.dumps(rows, indent=1))
        if getattr(a, "report", None):
            lines = ["# Bundler probe results", "", f"{len(rows)} probes: {c[PASS]} pass, {c[KNOWN]} known-gap, {c[PROMOTE]} PROMOTE, {c[UNEXPECTED]} UNEXPECTED", "", "| kind | probe | status | issue | detail |", "|---|---|---|---|---|"]
            for r in rows:
                if r["status"] != PASS or r["kind"] in ("invariant", "family"):
                    lines.append(f"| {r['kind']} | {r['id']} | {r['status']} | {r['gap'] or ''} | {r['detail']} |")
            Path(a.report).write_text("\n".join(lines) + "\n")
        return 1 if bad else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)
