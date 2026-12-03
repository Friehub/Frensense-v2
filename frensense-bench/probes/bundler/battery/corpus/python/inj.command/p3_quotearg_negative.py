import os
import acme_shell
from flask import request

def run():
    c = acme_shell.quote_arg(request.args.get('c'))
    os.system(c)
