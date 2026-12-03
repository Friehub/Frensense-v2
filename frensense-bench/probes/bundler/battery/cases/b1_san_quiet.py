import os
import acme_shell
from flask import request
def f():
    os.system(acme_shell.quote_arg(request.args.get('c')))
