# [frensense]
# cwe: CWE-328
# class: crypto.weak
# package: acme_crypto
# severity: high
# observation: tainted value reaches an unsafe call
# impact: attacker controls the operation
# improvement: validate or use the safe API
# purpose: knowledge
# shape: direct
# source: synthetic: battery demo family
import acme_crypto

def store(pw):
    return acme_crypto.fast_hash(pw)
