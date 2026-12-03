# [frensense]
# cwe: CWE-89
# class: inj.sql
# package: acme_db3
# severity: high
# observation: tainted value reaches an unsafe call
# impact: attacker controls the operation
# improvement: validate or use the safe API
# purpose: knowledge
# shape: direct
# source: synthetic: battery demo family
import acme_db3
from flask import request

def find():
    q = request.args.get('q')
    acme_db3.run_it(q)
