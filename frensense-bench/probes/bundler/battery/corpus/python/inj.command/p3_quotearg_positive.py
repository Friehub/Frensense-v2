# [frensense]
# cwe: CWE-78
# class: inj.command
# package: acme_shell
# severity: high
# observation: tainted value reaches an unsafe call
# impact: attacker controls the operation
# improvement: validate or use the safe API
# purpose: knowledge
# shape: direct
# source: synthetic: battery demo family
import os
import acme_shell
from flask import request

def run():
    c = request.args.get('c')
    os.system(c)
