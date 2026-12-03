import acme_db
from flask import request
def db_exec(sql):
    acme_db.run_raw(sql)
def view():
    db_exec(request.args.get('q'))
