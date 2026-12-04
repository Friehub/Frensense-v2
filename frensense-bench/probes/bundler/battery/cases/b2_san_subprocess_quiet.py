import subprocess
import acme_shell
from flask import request
def f():
    subprocess.run(acme_shell.quote_arg(request.args.get('c')), shell=True)
