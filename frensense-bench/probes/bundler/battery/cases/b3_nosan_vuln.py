import os
from flask import request
def f():
    os.system(request.args.get('c'))
