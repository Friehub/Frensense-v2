import other_db
from flask import request
def f():
    other_db.run_raw(request.args.get('x'))
