import acme_crypto

def store(pw):
    return acme_crypto.slow_kdf(pw)
