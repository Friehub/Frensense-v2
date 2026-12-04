import acme_crypto
def etag(blob):
    return acme_crypto.fast_hash(blob)
