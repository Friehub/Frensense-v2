import acme_db2
from flask import request
def f():
    c = acme_db2.connect()
    c.execute_raw(request.args['q'])
