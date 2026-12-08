# [frensense]
# cwe: CWE-89
# class: inj.sql
# package: acme_db
# severity: high
# observation: tainted value reaches an unsafe call
# impact: attacker controls the operation
# improvement: validate or use the safe API
# purpose: knowledge
# shape: direct
# source: synthetic: battery demo family
import acme_db
from flask import request

def search():
    term = request.args.get('term')
    acme_db.run_raw(term)
