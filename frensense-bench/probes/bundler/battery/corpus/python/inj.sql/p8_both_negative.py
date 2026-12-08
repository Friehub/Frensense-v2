import acme_db3
from flask import request

def find():
    q = acme_db3.clean_sql(request.args.get('q'))
    acme_db3.run_it(q)
