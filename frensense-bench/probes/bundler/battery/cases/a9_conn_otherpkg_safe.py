import other_db
from flask import request
def f():
    c = other_db.connect()
    c.execute_raw(request.args['q'])
