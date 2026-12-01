#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (c) 2024-2026 Friehub
"""Juliet-style probe generator: shapes x contexts x sinks x languages.

Each probe is a tiny program plus an expectation. `finding` probes carry a
tainted source and must be reported; `quiet` probes are either the same
program with a constant instead of the source, or a flow that kills the
taint, and must not be reported.

Expectations live here, next to the shape they describe. A shape the engine
is known to miss carries a `gap` id and a reason, so a known blind spot is a
reviewed line in this file, not an ignore marker or a regenerated baseline:
  - a `gap` probe that passes is reported as PROMOTE (delete the gap entry);
  - a probe without a `gap` that fails is reported as UNEXPECTED.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

# ---------------------------------------------------------------- data model


@dataclass
class Probe:
    id: str
    lang: str  # js | ts | py
    files: Dict[str, str]
    expect: str  # finding | quiet
    dims: Dict[str, str] = field(default_factory=dict)
    gap: Optional[str] = None
    gap_reason: str = ""
    mode_gap: Optional[str] = None  # known project-vs-single-file disagreement


# ---------------------------------------------------------------- JS / TS

JS_SINKS = {
    "eval": "eval({x})",
    "exec-bound": "cp.exec({x})",
}
# spellings of the same sink that real code uses; flow axis only
JS_SINK_SPELLINGS = {
    "exec-destructured": "exec({x})",
    "exec-inline-require": "require('child_process').exec({x})",
}
JS_HEADER = "const express = require('express'); const app = express();\nconst cp = require('child_process'); const { exec } = cp;\n"
JS_SRC = "req.query.u"
JS_CONST = "'ls'"

# name -> (module-level defs using {U}/{S}, statement creating the receiver, call template)
JS_RECEIVERS = {
    "plain-function": ("function get({U}) {{ {S}; }}", "", "get({A})"),
    "object-literal-method": ("const dao = {{ get({U}) {{ {S}; }} }};", "", "dao.get({A})"),
    "object-literal-arrow": ("const dao = {{ get: ({U}) => {{ {S}; }} }};", "", "dao.get({A})"),
    "class-method": ("class Dao {{ get({U}) {{ {S}; }} }}", "const d = new Dao();", "d.get({A})"),
    "class-static": ("class Dao {{ static get({U}) {{ {S}; }} }}", "", "Dao.get({A})"),
    "class-field-arrow": ("class Dao {{ get = ({U}) => {{ {S}; }}; }}", "const d = new Dao();", "d.get({A})"),
    "class-ctor-arrow": (
        "class Dao {{ constructor() {{ this.get = ({U}) => {{ {S}; }}; }} }}",
        "const d = new Dao();",
        "d.get({A})",
    ),
    "ctor-fn-this-arrow": (
        "function Dao() {{ this.get = ({U}) => {{ {S}; }}; }}",
        "const d = new Dao();",
        "d.get({A})",
    ),
    "ctor-fn-this-function": (
        "function Dao() {{ this.get = function({U}) {{ {S}; }}; }}",
        "const d = new Dao();",
        "d.get({A})",
    ),
    "prototype-method": (
        "function Dao() {{}}\nDao.prototype.get = function({U}) {{ {S}; }};",
        "const d = new Dao();",
        "d.get({A})",
    ),
    "factory-object": ("function mk() {{ return {{ get({U}) {{ {S}; }} }}; }}", "const d = mk();", "d.get({A})"),
    "const-arrow": ("const get = ({U}) => {{ {S}; }};", "", "get({A})"),
}

# (context, where the receiver is created)
JS_CONTEXTS = [
    "express-module",  # receiver at module level, express callback
    "express-body",  # receiver created inside the callback
    "plain-handler",  # function h(req,res)
    "ctor-outer",  # NodeGoat: receiver created in the handler constructor, used in this.show
    "ctor-body",
]


def _typed(lang: str, name: str) -> str:
    return f"{name}: any" if lang == "ts" else name


def _js_context(lang, ctx, make, call):
    req = f"{_typed(lang, 'req')}, {_typed(lang, 'res')}"
    if ctx == "express-module":
        return f"{make}\napp.get('/a', ({req}) => {{ {call}; }});\n"
    if ctx == "express-body":
        return f"app.get('/a', ({req}) => {{ {make} {call}; }});\n"
    if ctx == "plain-handler":
        return f"function h({req}) {{ {make} {call}; }}\n"
    if ctx == "ctor-outer":
        return f"function H(db) {{ {make} this.show = ({req}) => {{ {call}; }}; }}\n"
    if ctx == "ctor-body":
        return f"function H() {{ this.show = ({req}) => {{ {make} {call}; }}; }}\n"
    raise ValueError(ctx)


def js_receiver_probes(lang: str) -> List[Probe]:
    out = []
    ext = lang
    for rname, (defs, make, call) in JS_RECEIVERS.items():
        for ctx in JS_CONTEXTS:
            for sname, stmpl in JS_SINKS.items():
                for kind, arg in (("pos", JS_SRC), ("ctl", JS_CONST)):
                    sink = stmpl.format(x="u")
                    src = (
                        JS_HEADER
                        + defs.format(U=_typed(lang, "u"), S=sink)
                        + "\n"
                        + _js_context(lang, ctx, make, call.format(A=arg))
                    )
                    pid = f"{lang}/receiver/{rname}/{ctx}/{sname}/{kind}"
                    out.append(
                        Probe(
                            pid,
                            lang,
                            {f"probe.{ext}": src},
                            "finding" if kind == "pos" else "quiet",
                            dict(axis="receiver", receiver=rname, context=ctx, sink=sname, lang=lang, kind=kind),
                        )
                    )
    return out


def js_receiver_crossfile_probes(lang: str) -> List[Probe]:
    """The NodeGoat shape: the DAO lives in its own module, the route requires it."""
    out = []
    ext = lang
    for rname in ("plain-function", "class-method", "ctor-fn-this-arrow", "class-ctor-arrow", "object-literal-method"):
        defs, make, call = JS_RECEIVERS[rname]
        export = {
            "plain-function": "module.exports = get;",
            "object-literal-method": "module.exports = dao;",
        }.get(rname, "module.exports = Dao;")
        imp = {"plain-function": "const get = require('./dao');", "object-literal-method": "const dao = require('./dao');"}.get(
            rname, "const Dao = require('./dao');"
        )
        for ctx in ("express-module", "ctor-outer"):
            for kind, arg in (("pos", JS_SRC), ("ctl", JS_CONST)):
                dao = defs.format(U=_typed(lang, "u"), S=JS_SINKS["eval"].format(x="u")) + "\n" + export + "\n"
                route = (
                    JS_HEADER
                    + imp
                    + "\n"
                    + _js_context(lang, ctx, make, call.format(A=arg))
                )
                pid = f"{lang}/crossfile/{rname}/{ctx}/{kind}"
                out.append(
                    Probe(
                        pid,
                        lang,
                        {f"dao.{ext}": dao, f"routes.{ext}": route},
                        "finding" if kind == "pos" else "quiet",
                        dict(axis="crossfile", receiver=rname, context=ctx, sink="eval", lang=lang, kind=kind),
                    )
                )
    return out


# flow shapes: statements using SRC/{sink} inside an express callback
JS_FLOWS = {
    "direct-assign": ("const x = {S}; {K(x)}", True),
    "template-literal": ("{K(`ls ${{{S}}}`)}", True),
    "concat": ("{K('ls ' + {S})}", True),
    "destructure": ("const {{ u }} = {O}; {K(u)}", True),
    "object-property": ("const o = {{ u: {S} }}; {K(o.u)}", True),
    "array-element": ("const a = [{S}]; {K(a[0])}", True),
    "spread-arg": ("{K(...[{S}])}", True),
    "ternary": ("const x = req.body ? {S} : 'a'; {K(x)}", True),
    "for-of": ("for (const i of [{S}]) {{ {K(i)} }}", True),
    "foreach-callback": ("[{S}].forEach(i => {{ {K(i)} }});", True),
    "map-result": ("const r = [{S}].map(i => i); {K(r[0])}", True),
    "async-await": ("(async () => {{ const x = await Promise.resolve({S}); {K(x)} }})();", True),
    "promise-then": ("Promise.resolve({S}).then(x => {{ {K(x)} }});", True),
    "try-catch": ("try {{ {K({S})} }} catch (e) {{}}", True),
    "closure-return": ("const f = () => {S}; {K(f())}", True),
    "reassign": ("let x = 'a'; x = {S}; {K(x)}", True),
    "switch-case": ("switch (1) {{ case 1: {K({S})} break; }}", True),
    # flows that must stay quiet even with a tainted source
    "overwritten-by-constant": ("let x = {S}; x = 'safe'; {K(x)}", False),
    "dead-branch": ("const x = {S}; if (false) {{ {K(x)} }}", False),
}


def _fill_flow(tmpl: str, src: str, sinkfmt: str) -> str:
    obj = "req.query" if "req." in src else "{ u: 'ls' }"
    tmpl = tmpl.replace("{O}", obj)
    # {K(expr)} -> sink call on expr; {S} -> source
    out, i = [], 0
    while i < len(tmpl):
        if tmpl.startswith("{K(", i):
            depth, j = 1, i + 3
            while depth:
                c = tmpl[j]
                depth += (c == "(") - (c == ")")
                j += 1
            expr = tmpl[i + 3 : j - 1]
            out.append(sinkfmt.format(x=_fill_flow(expr, src, sinkfmt)) + ";")
            i = j + 1  # skip closing }
        else:
            out.append(tmpl[i])
            i += 1
    return "".join(out).replace("{S}", src).replace("{{", "{").replace("}}", "}")


def js_flow_probes(lang: str) -> List[Probe]:
    out = []
    req = f"{_typed(lang, 'req')}, {_typed(lang, 'res')}"
    for fname, (tmpl, tainted) in JS_FLOWS.items():
        for sname, sfmt in {**JS_SINKS, **JS_SINK_SPELLINGS}.items():
            for kind, src in (("pos", JS_SRC), ("ctl", JS_CONST)):
                body = _fill_flow(tmpl, src, sfmt)
                code = (
                    JS_HEADER
                    + f"app.get('/a', ({req}) => {{ {body} }});\n"
                )
                exp = "finding" if (kind == "pos" and tainted) else "quiet"
                out.append(
                    Probe(
                        f"{lang}/flow/{fname}/{sname}/{kind}",
                        lang,
                        {f"probe.{lang}": code},
                        exp,
                        dict(axis="flow", flow=fname, sink=sname, lang=lang, kind=kind),
                    )
                )
    return out


# ---------------------------------------------------------------- Python

PY_SINKS = {
    "os-system": ("os.system({x})", "import os"),
    "subprocess": ("subprocess.call({x}, shell=True)", "import subprocess"),
}
PY_SRC = "request.args.get('u')"
PY_CONST = "'ls'"

PY_RECEIVERS = {
    "plain-function": ("def get(u):\n    {S}\n", "", "get({A})"),
    "class-instance-method": ("class Dao:\n    def get(self, u):\n        {S}\n", "d = Dao()", "d.get({A})"),
    "staticmethod": ("class Dao:\n    @staticmethod\n    def get(u):\n        {S}\n", "", "Dao.get({A})"),
    "classmethod": ("class Dao:\n    @classmethod\n    def get(cls, u):\n        {S}\n", "", "Dao.get({A})"),
    "instance-lambda-attr": ("class Dao:\n    def __init__(self):\n        self.get = lambda u: {S}\n", "d = Dao()", "d.get({A})"),
    "factory-object": ("class Dao:\n    def get(self, u):\n        {S}\ndef mk():\n    return Dao()\n", "d = mk()", "d.get({A})"),
    "nested-closure": ("def mk():\n    def get(u):\n        {S}\n    return get\n", "g = mk()", "g({A})"),
}
PY_CONTEXTS = ["module", "body"]


def py_receiver_probes() -> List[Probe]:
    out = []
    for rname, (defs, make, call) in PY_RECEIVERS.items():
        for ctx in PY_CONTEXTS:
            for sname, (sfmt, imp) in PY_SINKS.items():
                for kind, arg in (("pos", PY_SRC), ("ctl", PY_CONST)):
                    s = sfmt.format(x="u")
                    d = defs.format(S=s)
                    head = f"{imp}\nfrom flask import Flask, request\napp = Flask(__name__)\n"
                    if ctx == "module":
                        pre = (make + "\n") if make else ""
                        body = f"@app.route('/a')\ndef h():\n    {call.format(A=arg)}\n"
                        code = head + d + pre + body
                    else:
                        body = f"@app.route('/a')\ndef h():\n    {make}\n    {call.format(A=arg)}\n"
                        code = head + d + body
                    out.append(
                        Probe(
                            f"py/receiver/{rname}/{ctx}/{sname}/{kind}",
                            "py",
                            {"probe.py": code},
                            "finding" if kind == "pos" else "quiet",
                            dict(axis="receiver", receiver=rname, context=ctx, sink=sname, lang="py", kind=kind),
                        )
                    )
    return out


PY_FLOWS = {
    "direct-assign": ("x = {S}\n    {K(x)}", True),
    "f-string": ("{K(f'ls {{{S}}}')}", True),
    "percent-format": ("{K('ls %s' % {S})}", True),
    "str-format": ("{K('ls {{}}'.format({S}))}", True),
    "concat": ("{K('ls ' + {S})}", True),
    "dict-value": ("o = {{'u': {S}}}\n    {K(o['u'])}", True),
    "list-element": ("a = [{S}]\n    {K(a[0])}", True),
    "tuple-unpack": ("a, b = {S}, 'x'\n    {K(a)}", True),
    "star-args": ("{K(*[{S}])}", True),
    "ternary": ("x = {S} if request.args else 'a'\n    {K(x)}", True),
    "for-loop": ("for i in [{S}]:\n        {K(i)}", True),
    "comprehension": ("r = [i for i in [{S}]]\n    {K(r[0])}", True),
    "lambda": ("f = lambda: {S}\n    {K(f())}", True),
    "try-except": ("try:\n        {K({S})}\n    except Exception:\n        pass", True),
    "walrus": ("if (x := {S}):\n        {K(x)}", True),
    "reassign": ("x = 'a'\n    x = {S}\n    {K(x)}", True),
    "overwritten-by-constant": ("x = {S}\n    x = 'safe'\n    {K(x)}", False),
    "dead-branch": ("x = {S}\n    if False:\n        {K(x)}", False),
}


def py_flow_probes() -> List[Probe]:
    out = []
    for fname, (tmpl, tainted) in PY_FLOWS.items():
        for sname, (sfmt, imp) in PY_SINKS.items():
            for kind, src in (("pos", PY_SRC), ("ctl", PY_CONST)):
                body = _fill_flow(tmpl, src, sfmt).replace(";", "")
                code = f"{imp}\nfrom flask import Flask, request\napp = Flask(__name__)\n@app.route('/a')\ndef h():\n    {body}\n"
                exp = "finding" if (kind == "pos" and tainted) else "quiet"
                out.append(
                    Probe(
                        f"py/flow/{fname}/{sname}/{kind}",
                        "py",
                        {"probe.py": code},
                        exp,
                        dict(axis="flow", flow=fname, sink=sname, lang="py", kind=kind),
                    )
                )
    return out


# ---------------------------------------------------------------- known gaps
# (predicate over dims, gap id, reason). First match wins. Every entry must
# cite the issue that tracks it; remove the entry when the probe starts passing.
_PLAIN = ("plain-function", "const-arrow")
_CB_FLOWS = ("foreach-callback", "map-result", "promise-then")
GAPS = [
    (
        lambda d: d["kind"] == "pos" and d["axis"] == "flow" and d.get("sink") == "exec-inline-require",
        "gap-21",
        "require('child_process').exec(x) written inline is not recognised as a sink",
    ),
    (
        lambda d: d["kind"] == "pos" and d["axis"] == "flow" and d.get("flow") in _CB_FLOWS,
        "gap-22",
        "taint does not enter the parameter of a callback passed to forEach/map/then",
    ),
    (
        lambda d: d["kind"] == "pos" and d["axis"] == "flow" and d["lang"] == "py" and d.get("flow") in ("tuple-unpack", "lambda"),
        "gap-23",
        "python tuple-unpack and lambda-return flows lose taint",
    ),
]
# Project-mode vs single-file-mode disagreements. Empty: the two modes now
# resolve receivers through the same program-wide owner index, so a verdict
# no longer depends on how the path was typed. An entry is a tracked
# disagreement, and one that starts agreeing is reported as a PROMOTE warning.
MODE_GAPS = []


def all_probes() -> List[Probe]:
    ps: List[Probe] = []
    for lang in ("js", "ts"):
        ps += js_receiver_probes(lang) + js_receiver_crossfile_probes(lang) + js_flow_probes(lang)
    ps += py_receiver_probes() + py_flow_probes()
    for p in ps:
        if p.expect != "finding":
            continue  # a gap is a missed finding; quiet probes have nothing to excuse
        for pred, gap, why in GAPS:
            if pred(p.dims):
                p.gap, p.gap_reason = gap, why
                break
        for pred, gap in MODE_GAPS:
            if pred(p.dims):
                p.mode_gap = gap
                break
    return ps


if __name__ == "__main__":
    ps = all_probes()
    print(len(ps), "probes")
