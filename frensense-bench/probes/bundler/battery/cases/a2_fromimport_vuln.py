from acme_db import run_raw
from flask import request
def f():
    run_raw(request.args.get('x'))
