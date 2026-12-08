import os
import other_shell
from flask import request
def f():
    os.system(other_shell.quote_arg(request.args.get('c')))
