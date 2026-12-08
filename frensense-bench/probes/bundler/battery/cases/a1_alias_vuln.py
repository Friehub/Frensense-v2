import acme_db as adb
from flask import request
def f():
    adb.run_raw(request.args.get('x'))
