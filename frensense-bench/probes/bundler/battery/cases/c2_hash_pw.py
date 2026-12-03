import acme_crypto
def store(pw):
    return acme_crypto.fast_hash(pw)
