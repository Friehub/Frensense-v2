import sqlite3
import acme_shell
from flask import request
def f():
    cur = sqlite3.connect('x').cursor()
    cur.execute(acme_shell.quote_arg(request.args.get('q')))
