# [frensense]
# cwe: CWE-89
# class: inj.sql
# package: acme_db2
# severity: high
# observation: tainted value reaches an unsafe call
# impact: attacker controls the operation
# improvement: validate or use the safe API
# purpose: knowledge
# shape: direct
# source: synthetic: battery demo family
import acme_db2
from flask import request

def find():
    conn = acme_db2.connect()
    q = request.args.get('q')
    conn.execute_raw(q)
