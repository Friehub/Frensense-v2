import acme_db2
from flask import request
def get_conn():
    return acme_db2.connect()
def f():
    get_conn().execute_raw(request.args['q'])
