# [frensense]
# cwe: CWE-78
# class: inj.command
# package: acme_web
# severity: high
# observation: tainted value reaches an unsafe call
# impact: attacker controls the operation
# improvement: validate or use the safe API
# purpose: knowledge
# shape: direct
# source: synthetic: battery demo family
import os
import acme_web

def run():
    c = acme_web.query_param('c')
    os.system(c)
