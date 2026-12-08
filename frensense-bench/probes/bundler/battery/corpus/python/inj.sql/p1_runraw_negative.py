import acme_db
from flask import request

def find():
    acme_db.run_raw('SELECT 1')
