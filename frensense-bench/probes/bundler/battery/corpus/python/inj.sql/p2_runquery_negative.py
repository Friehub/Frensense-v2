import acme_store
from flask import request

def find():
    q = request.args.get('q')
    acme_store.run_query('SELECT * FROM t WHERE a = ?', [q])
