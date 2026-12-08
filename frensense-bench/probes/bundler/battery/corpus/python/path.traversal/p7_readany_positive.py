# [frensense]
# cwe: CWE-22
# class: path.traversal
# package: acme_files
# severity: high
# observation: tainted value reaches an unsafe call
# impact: attacker controls the operation
# improvement: validate or use the safe API
# purpose: knowledge
# shape: direct
# source: synthetic: battery demo family
import acme_files
from flask import request

def get():
    n = request.args.get('n')
    return acme_files.read_any(n)
