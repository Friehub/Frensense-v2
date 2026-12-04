import acme_db
from flask import request

def search():
    acme_db.run_raw('SELECT 2')
